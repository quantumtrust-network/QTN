# QuantumTrust Network 用户与开发者指南

**[English](user-guide.md) | [简体中文](user-guide.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [协议与密码学蓝图](blueprint.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

> **开发原型与安全边界提示**
> 本仓库同时提供**单机持久化 ACME 联调模拟器**（`qtn-core --serve --dev-single-host-direct-sign --dev`）与**多进程 Commonware BFT 及门限节点栈**（`qtn-validator`、`qtn-signer`、`qtn-gateway`），配套零外部运行时依赖的 `qtn-cli` 工具，完整覆盖统一 16 字节 `AccountId`、ACME v2（`ML-DSA-65` + `ES256`）、双轨 IETF PLANTS 默克尔树证书（`MTC`）、Track B `PQ-ICCSA` / `mTLS`、Module-MP12 真正离线 `PQ-vetKD` 以及轻客户端状态证明。
> **当前处于未经外部审计的开发原型阶段，严禁用于生产 TLS 信任锚或托管真实资金。** 在单机模拟器模式下，所有开发密钥由 `genesis_seed` 确定性派生；内部协议/存储/密钥库格式号在开发阶段会持续迭代，并将在公开测试网启动时统一重置为 `1`。详见 [§7.3 三级成熟度分层与主网路线图](#73-三级成熟度分层与主网路线图)。

---

**PQ-vetKD 选项**　使用已固定的主公钥文件和链 ID。为 `vetkd encrypt` 和 `vetkd decrypt` 同时指定 `--envelope` 可启用带主钥标识的 CBOR 格式。加密须指定结构化作用域。时间锁只有显式选择 `--public-pulse` 才会向上对齐到 600 秒。对 UTC 文件，`timelock-encrypt` 支持 `--envelope` 或 `--master-key-id <64个十六进制字符>`。`timelock-decrypt` 自动识别格式。新信封必须使用已固定的本地 `--mpk`。参见[使用范围](pq-vetkd.zh-CN.md)。

## 目录

1. [5 分钟快速开始](#1-5-分钟快速开始)
2. [核心概念与经济模型](#2-核心概念与经济模型)
3. [节点启动与 HTTPS 反向代理部署](#3-节点启动与-https-反向代理部署)
4. [ACME v2 证书自动化指南](#4-acme-v2-证书自动化指南)
5. [Track B 开发者实战（Agent 身份、mTLS、MTC、PQ-vetKD、轻客户端）](#5-track-b-开发者实战agent-身份mtlsmtcpq-vetkd轻客户端)
6. [`qtn-cli` 命令行与 Passkey 账户手册](#6-qtn-cli-命令行与-passkey-账户手册)
7. [持久化存储、监控运维与原型边界](#7-持久化存储监控运维与原型边界)

---

## 1. 5 分钟快速开始

### 1.1 环境要求

- **Rust 工具链**：标准 `rustc` / `cargo`（Rust 2021 edition）
- **Python 外部验证（可选）**：Python 3.10+ 与 `cryptography>=50.0`（内含支持 `ML-DSA-65` 的 **OpenSSL 4.1+**）

### 1.2 编译构建与轻量验证（16 GB 内存安全护栏）

> **开发机内存提示**：请始终串行执行 `cargo` 命令（`CARGO_BUILD_JOBS=1`），切勿在 16 GB 内存开发机上直接运行无过滤的 `cargo test --workspace`；全量多进程重负载压测仅供大内存 CI 服务器执行，本地开发请使用 `scripts/accept_threshold_light.py` 或按单测名称过滤并加 `-- --test-threads=1`。

```bash
git clone https://github.com/quantumtrust-network/qtn.git
cd qtn

# 1. 快速工作区编译检查并构建全部 5 个可执行程序
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 cargo check --workspace --all-targets
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 cargo build --release --workspace --bins

# 2. （可选）运行可复现格密码/STARK 安全参数核算与门限轻量验收
python3 -B scripts/verify_lattice_security.py
python3 -B scripts/accept_threshold_light.py

# 3. （可选）导出示例证书与 MTC 产物至 certs_out/，并用独立 OpenSSL 4.1+ 及 16 阶段 ACME E2E 验证
./target/release/qtn-core
pip install "cryptography>=50.0"
python3 -B scripts/verify_openssl.py
python3 -B scripts/e2e_acme_client.py
```

编译完成后将产出 5 个独立可执行文件：
- `./target/release/qtn-core` — 单机 PoS-BFT 模拟器、ACME v2 / C2SP MTC 网关、Chain RPC 与本地隔离副本集群
- `./target/release/qtn-validator` — 多主机 Commonware `simplex` L1 BFT 验证者节点（搭载四支柱 `QtnStorageEngine`）
- `./target/release/qtn-signer` — 独立隔离 L2 门限 `ML-DSA-65` 与 `PQ-vetKD` 签名节点（`--init-vault`、`--ceremony`、`--endorse-genesis`、`--worker`）。升级时需重新配置旧开发版密钥库和状态快照，切勿将旧 WAL 搬到新密钥库。
- `./target/release/qtn-gateway` — 无状态水平扩展 HTTP / RPC / C2SP 静态瓦片边缘代理
- `./target/release/qtn-cli` — 零外部运行时依赖的用户与开发者命令行工具（严格零 `commonware-*` 依赖）

### 1.3 体验一个持久化本地测试网

打开第一个终端，以**仅限本机**的开发模式启动持久化节点（`--dev` 开启回环 HTTP-01、水龙头、欢迎赠送与公开的 devnet EAB 密钥，绝不可用于可被网络访问的节点）：

```bash
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-qtn-devnet
```

打开第二个终端，用 `qtn-cli` 生成后量子密钥、领水、质押、转账（走紧凑二进制 CBOR）：

```bash
# 生成两把 FIPS 204 ML-DSA-65 (COSE -49, RFC 9964) Passkey 密钥
./target/release/qtn-cli keygen --alg mldsa65 --out ./alice.json
./target/release/qtn-cli keygen --alg mldsa65 --out ./bob.json

# 通过 Devnet 水龙头注册并充值（自动附带 COSE_Sign1 持有证明 PoP；开启不可逆 pq_lock）
./target/release/qtn-cli faucet --key ./alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli faucet --key ./bob.json   --liquid 1  --bond 10 --pq-lock

# 单向销毁 QTN 铸造 200 Gas（即使账户当前为 0 Gas 也会内联自动铸扣 1 Gas 交易费，永不锁死）
./target/release/qtn-cli tx burn-gas --key ./alice.json --gas 200 --cbor

# 追加自质押 10 QTN（担保 PoS 共识并按比例分得验证者奖励池，不赠送免费 Gas）
./target/release/qtn-cli tx bond --key ./alice.json --amount 10 --cbor

# 给 Bob 转账 5 QTN（使用 RFC 8949 规范 CBOR + RFC 9052 COSE_Sign1）
BOB_ID=$(python3 -c 'import json; print(json.load(open("bob.json"))["account_id"])')
./target/release/qtn-cli tx transfer --key ./alice.json --to "$BOB_ID" --amount 5 --cbor

# 查看账户余额（含 pendingStakingRewards）、nonce 与网络状态，然后领取质押奖励
./target/release/qtn-cli account --key ./alice.json
./target/release/qtn-cli status
./target/release/qtn-cli tx claim-rewards --key ./alice.json --cbor

# 作为轻客户端校验 Alice 的余额：账户叶子 -> Merkle 路径 -> 状态根 -> 43-of-64 终局签名
ALICE_ID=$(python3 -c 'import json; print(json.load(open("alice.json"))["account_id"])')
./target/release/qtn-cli verify account-proof --id "$ALICE_ID"
```

此时用 `Ctrl+C` 停止节点并**使用相同的 `--data-dir ./my-qtn-devnet` 重启**，Root CA、账户余额、质押奖励账本、墙钟槽位时钟、已签发证书、CRL、MTC 窗口号、待入块的系统操作日志与副本 WAL 防重放墓碑日志（tombstone）均会完整恢复。

---

## 2. 核心概念与经济模型

### 2.1 双根并行架构

| 轨道                              | 适用场景                                                                                               | 典型 Profile                                                                  |      是否依赖浏览器根库       |
| :-------------------------------- | :----------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------- | :---------------------------: |
| **Track A（公共 WebPKI 合规根）** | 面向公共浏览器的网站 HTTPS（对齐 Chrome 2027 CQRP 与 CA/B BR）                                         | `tls-server`（90 天，纯 `serverAuth`）、`shortlived`（7 天，纯 `serverAuth`） |    是（主网需 CCADB 审批）    |
| **Track B（原生主权根）**         | **立即可用**：AI Agent 身份（`PQ-ICCSA`）、微服务零信任 mTLS（SPIFFE）、`dMsg` 加密通信、IoT、Web3 RPC | `tls-client`（纯 `clientAuth`）、`mtls`（双 EKU + `uri` SAN）、`PQ-ICCSA`     | 否（通过 MTC / SDK 离线验证） |

### 2.2 E-RoT PoS-BFT 与双层纯 BME `Gas` 计费

QuantumTrust 已移除 PoW 挖矿能耗损耗，采用 **E-RoT（均衡信任根）服务质押型 PoS-BFT + 纯 BME（燃烧铸造均衡）`Gas`**（主网参考创世供应量 `100M QTN`，详见[协议蓝图 §2](blueprint.zh-CN.md)）：
- **墙钟槽位出块**：区块高度即 2 秒墙钟槽位编号（空闲期会跳过高度，突发出块最多领先墙钟 300 个槽位，否则返回 `BLOCK_RATE_LIMITED`）。因此 24h epoch、1h Gas 窗口、14/28 天解押、证书过期高度都具有真实的时间含义。
- **平滑指数发行与 30 天 EMA 销毁回收（不设固定硬顶）**：废除断崖式减半，从 `1.50 QTN/块` 按 30 天步进指数衰减（$T_{1/2} \approx 2.5$ 年）至 **`0.25 QTN/块`**（`3.942M QTN/年`）永续尾部；**按实际经过的槽位数计发**（单块最多补发 1 小时）；另按 **`α = 25%` × 30 天 EMA 日销毁量**平滑回收补充安全预算（**75% 永久净销毁**，严格防范自交易刷量套利）。长期供应量由“销毁 vs 低尾部”动态约束。
- **五池 Proof-of-Service 分配（`R_base(h) + burn_recycled(h)`，零直接手续费分成）**：
  - `35%` → `VALIDATOR_POOL`，按每个账户的 `自质押 + 委托出的质押` 比例计入可领取奖励
  - `40%` → `SIGNER_POOL`，按 L2 门限 / HSM 签名者（`is_l2_signer = true`）的自质押比例计入可领取奖励
  - `15%` → MTC-CT 归档与独立镜像共签池
  - `7%` → 合规与审计国库池（`TREASURY_POOL`，硬顶 `10%`，用于 Track A WebTrust/ETSI 审计与 HSM）
  - `3%` → PKI 误签保险池（`INSURANCE_POOL`，上限为总供应量 **`5%`**，**超额自动永久销毁**且不计入 EMA）
  - 奖励通过 `tx claim-rewards`（`ClaimStakingRewards`）提取；奖励池余额恒等于“待领取总额 + 取整结转”。L2 签名者已支持通过链上 `RegisterL2Signer` 注册，归档/国库/保险池的自动化拨付逻辑属于主网待办。
- **风险对称分层质押与罚没（拒绝 veToken 贿选）**：自质押（`bond`）与委托（`delegate`）仅用于 PoS 共识安全与收益分配，**不赠送免费 `Gas`**。L1 验证 / 委托解押冷却期为 **14 天**（`UNBOND_COOLDOWN_MS`，按 BFT 物理时钟 `unbond_unlock_unix_ms` 强制执行，无墙钟测试快照回退为 `604,800` 槽），L2 门限-HSM 签名者（`is_l2_signer = true`）解押冷却期为 **28 天**。违规节点罚没 `50%` 永久销毁 + `50%` 注入 `INSURANCE_POOL`。

#### 签名能力锚定单跳 `Gas` 与双层零预言机动态汇率

- **账号平等、单向不可逆、单跳转让（`minted_gas` + `received_gas`）**：
  - 协议层**不感知法币/USDC，也不设任何特权赞助代付方（Sponsor）角色**。用户可在交易所用 USDC 买入 `QTN` 后自铸，也可在链下向任意第三方 Sponsor 付法币购买。
  - `tx burn-gas`（`BurnQtnForGas`）**100% 永久销毁 `QTN`** 铸入目标账户的 **`minted_gas`**（支持 `--to <22-b64url>` 直接为他人铸造），永久禁止 `Gas → QTN` 反向兑换。
  - `tx transfer-gas`（`TransferGas`）允许将 **`minted_gas` 单跳转出 1 次**，落入接收方的 **`received_gas`**（仅可消费、不可再转，彻底阻断多跳 DEX/CEX 二级市场）。协商退单时用户可将未用 `minted_gas` 转回给 Sponsor（落入 `sponsor.received_gas` 供其自身或 EAB 网关优先消耗），换号时也可自助迁移。
  - **消费优先级**：所有操作**优先消耗 `received_gas`**，不足再扣 `minted_gas`。
- **零余额防锁死**：`totalGas == 0` 时调用 `tx burn-gas` 会自动内联多铸并消耗 `1 Gas` 作为交易费。
- **双层动态汇率（零法币预言机）**：
  - **下层保留汇率 `r_reserve`**：验证者（有效质押 `> 0`）通过 Passkey 签名交易 `SetReserveGasRateVote`（`tx set-reserve-rate`）投票，按 **BFT 质押加权 50% 中位数**每 24h epoch（`43,200` 块）限幅 **`±12.5%`** 更新（创世 `0.01 QTN/Gas`），彻底防止冷启动跌穿。运维者查询 `/chain/status` 与 `/chain/reserve-votes` 后直接提交交易即可，无需 SSH 或重启节点（平台 Passkey / WebAuthn 尚不支持，见 [§6](#6-qtn-cli-命令行与-passkey-账户手册) 说明）。
  - **上层 Stock-Flow 存量-流量双压**：每 `1,800` 块（≈ 1 小时）按 $D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$ 对标创世目标产能 `10,000 Gas/h`（单窗口 **`±12.5%`**、铸造上限 **`2×` = `20,000 Gas`**；边界 `[0.0001, 10.0] QTN/Gas` 且永不低于 `r_reserve`）。当全网未消耗 `Gas > 24×` 目标产能时冻结下调并主动叠加存量涨价压力，阻断贴近阈值的静默囤积。

| 操作类型                                                                                                  | `Gas` 消耗 | 创世汇率参考（`0.01 QTN/Gas`） |
| :-------------------------------------------------------------------------------------------------------- | :--------: | :----------------------------: |
| 轻量交易（转账、`burn-gas`、`transfer-gas`、`set-reserve-rate`、质押、委托、领奖励、轮换/撤销密钥、开户、设守护者） |   **`1`**  |           `0.01 QTN`           |
| MTC 7 天短期证书注册（`shortlived: true`）                                                                 |   **`2`**  |           `0.02 QTN`           |
| MTC 90 天 / `PQ-ICCSA` 注册与轮换 / 后量子 TSA 时间戳（`POST /pki/tsa/timestamp`）                        |   **`5`**  |           `0.05 QTN`           |
| **证书 / ACME / `PQ-ICCSA` 吊销（签发时预付，永不阻断紧急吊销）**                                          |   **`0`**  |           `0.00 QTN`           |
| `PQ-vetKD` 门限机密密钥派生                                                                                |  **`50`**  |           `0.50 QTN`           |
| `9-of-13` 门限 X.509 7 天短期证书（`shortlived` profile）                                                  |  **`80`**  |           `0.80 QTN`           |
| `9-of-13` 门限 X.509 90 天证书（`tls-server` / `tls-client` / `mtls`）                                     | **`120`**  |           `1.20 QTN`           |

- **Web2 零持币模式（EAB Sponsor）**：在 `/acme/new-account` 附带 `externalAccountBinding`（HS256），全部 `Gas` 由 Sponsor 账户扣除或按需即时销毁 `QTN` 铸造（**100% 永久销毁**），终端运维无需持有 `QTN`。

### 2.3 不可逆量子棘轮（`pq_lock`）与防锁死护栏

- 账户可先用经典 **`ES256`（NIST P-256，`COSE -7`）** 注册以兼容现有设备与 ACME 客户端。
- 添加 **`ML-DSA-65`（`COSE -49`，RFC 9964）** 密钥并开启 `pq_lock = true` 后，经典 `ES256` 将**永久禁止**执行**任何**状态变更操作（包括转账、解押、发证、轮换、添加新的经典密钥）。
- **凭证护栏**：
  - 已存在的凭证 ID **永远不会被覆盖**，同一公钥不能重复绑定，每个账户最多 16 把凭证；ACME `keyChange` 走与链上交易相同的护栏；
  - `RevokePasskey` 禁止删除账户的**最后一把凭证**；当 `pq_lock = true` 时，禁止删除**最后一把 `ML-DSA-65` 凭证**；
  - 每笔交易执行后都会重新检查凭证不变量；
  - 强烈建议在开启 `pq_lock` 前添加至少 2 把后量子硬件密钥，并通过 `tx set-guardian` 绑定守护者账户。

### 2.4 区块、系统操作与可重放性

- 在线区块携带可还原的用户交易，以及全部 **17 类强类型系统操作（`SystemOp`）**（水龙头、ACME 开户与欢迎销毁、EAB 赞助账户初始化、`AppendMtcLogEntry` 高度-8 瓦片 MTC 日志追加、证书注册表记录、证书归属、身份绑定与取代、吊销、`keyChange`、验证者罚没、`SubmitBeaconSeed` 验证者加密随机熵种子、`AnchorTimestampDigest` 后量子 TSA 时间戳锚定、`ArchivePublicTimelockKey` 公共 UTC 时间锁密钥归档，以及 Simplex `Threshold` 命令与 `EnqueueGatewayOrder` 订单），统一由区块状态根（`QTN-BLOCK-STATE-ROOT-V8|`）承诺。网关绝不会绕过区块直接修改账本。
- 已认证 L1 验证者通过 `SubmitBeaconSeed` 签名交易补交种子需支付 `50 Gas`，提议者系统操作免费。任意账户对同一摘要重复提交经认证的 TSA 请求均可免费获取原始锚点。
- `GET /chain/blocks` 的 `system_op_kinds` 字段列出每块包含的系统操作类型；`GET /chain/block/{h}` 在区块仍保留于内存时（最近 128 块）返回完整区块体。
- `QuantumTrustChain::replay_block` 可从父状态逐块重新执行并要求结果完全一致；系统操作仍由运营方授权（非用户签名），且重放方需要相同的创世配置。

---

## 3. 节点启动与 HTTPS 反向代理部署

### 3.1 `qtn-core --serve` 参数一览

单机模拟器强制要求**同时**传入 `--dev-single-host-direct-sign` 与 `--dev`（`X-02`，确认单机 Root/ICA 与 `PQ-vetKD` 测试密钥均由本地 `genesis_seed` 派生）。首次运行请使用空目录。[多进程说明](threshold-protocol-21.zh-CN.md) 包含 `--genesis`、签名者状态（`Argon2id` 密钥库通过 `0600` 权限 `--passphrase-file` 解锁）和异步订单的提交与查询方式。 仅环回联署测试网可用 `--dev --genesis <file>` 配置 4–63 个验证者。公开网络仍需 64 人。vetKD 订单失败时从可退的 50 Gas 中减去每次终局授权消耗的 10 Gas。先核对本地方案再运行 `--ceremony`，核实创世摘要后才执行 `--endorse-genesis`。`--worker` 仅供可信本地调度器使用。确认目标密钥槽通过自测后再提交业务。空闲持份进程通过本地 `Sweep` 作业回收已过期的分配。

默认即为**安全配置**：公网 DNS HTTP-01（含 SSRF 屏蔽）、CAA 校验、无水龙头、无欢迎赠送、无 EAB 密钥。

| 参数                         | 默认值                       | 说明                                                                                                        |
| :--------------------------- | :--------------------------- | :---------------------------------------------------------------------------------------------------------- |
| `--bind <IP:PORT>`           | `127.0.0.1:18880`            | 节点 HTTP 监听地址                                                                                          |
| `--public-url <URL>`         | `http://<bind>`              | 反向代理后的对外基础 URL（用于校验 ACME JWS `url` 与生成证书 AIA/CDP）                                      |
| `--dns-resolver <IP:PORT>`   | 公网模式下使用 `/etc/resolv.conf` 的首个 nameserver 做 CAA | 启用 RFC 8555 `dns-01` TXT 查询与 RFC 8659 CAA 校验（如 `1.1.1.1:53`），解锁泛域名 `*.example.com`；校验应答来源与 question 段，截断时回退 TCP |
| `--data-dir <PATH>`          | 内存模式                     | 开启原子 CBOR 持久化（`state.cbor`、`devnet_keys.cbor`、`vaults/{root,ica,mirrors}/`、`wal/replica-*.wal`） |
| `--sponsor-eab <KID:SECRET>` | 无                           | 注册 HS256 Sponsor EAB 密钥（可重复传入）                                                                   |
| `--operator-token <TOKEN>`   | 无（未开启 `--dev` 时禁用）  | 运维鉴权 Bearer Token（`Authorization: Bearer <TOKEN>`），保护 `POST /pki/mtc/advance-landmark`（未授权返回 `401`/`403`） |
| `--mtc-landmark-interval-secs <SECS>` | `0`（关闭）         | 可选后台周期性自动推进 MTC 地标的间隔秒数                                                                   |
| `--dev`                      | 关闭                         | **仅限本机开发**：等价于 `--loopback-http01 --enable-faucet --auto-fund --devnet-sponsor`                   |
| `--loopback-http01`          | 关闭                         | 对**任意域名**都向 `127.0.0.1:<http01-port>` 发起 HTTP-01 校验（仅限本机测试）                               |
| `--http01-port <PORT>`       | `18881`                      | 回环 HTTP-01 测试端口                                                                                       |
| `--enable-faucet`            | 关闭                         | 开启无鉴权的 `POST /chain/faucet`                                                                           |
| `--auto-fund`                | 关闭                         | 新建非 EAB ACME 账户的欢迎赠送（50 QTN + 1,000 Gas）                                                        |
| `--devnet-sponsor`           | 关闭                         | 注册公开已知的 `devnet-sponsor-1` EAB 密钥（`qtn-devnet-sponsor-hmac-secret-v4`，创世预充 `10,000 QTN`）     |

> `--public-http01`、`--strict-billing`、`--no-faucet` 仍可传入以兼容旧脚本，但已是默认行为（空操作）。启动时节点会醒目打印所有已开启的不安全开发选项。

### 3.2 前置 HTTPS 反向代理（Caddy 示例）

以下配置仅用于隔离环境中的 HTTPS 联调。请限制反向代理的访问范围，禁止将开发签名密钥用于公共服务。

```bash
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev \
  --public-http01 --no-faucet --strict-billing \
  --bind 127.0.0.1:18880 \
  --public-url https://acme.example.org \
  --dns-resolver 1.1.1.1:53 \
  --data-dir /var/lib/qtn-devnet \
  --sponsor-eab "partner-1:<高强度随机密钥>"
```

对应 `Caddyfile`：

```caddyfile
acme.example.org {
    reverse_proxy 127.0.0.1:18880
}
```

---

## 4. ACME v2 证书自动化指南

### 4.1 支持的算法与客户端兼容性

| 项目                    | 支持范围                                                                                                                                         | 说明                                                                                                                                         |
| :---------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| **ACME 账户 JWS**       | `ML-DSA-65`（RFC 9964 `kty: AKP`）、**`ES256`（NIST P-256 `kty: EC`）**                                                                          | 兼容标准 `ES256` ACME 客户端（Certbot / Caddy / Lego 等）；`ES256` 账户可通过 `POST /acme/key-change` 一键升级为 `ML-DSA-65` 并开启 `pqLock` |
| **CSR 公钥算法**        | `ML-DSA-65`（RFC 9881 OID `2.16.840.1.101.3.4.3.18`，参数省略）                                                                                  | 需使用 OpenSSL 4.1+ / `cryptography>=50.0` 生成 `ML-DSA-65` PKCS#10 CSR                                                                      |
| **质询类型**            | `http-01`、`dns-01`（含泛域名 `*.example.com`）                                                                                                  | 泛域名仅开放 `dns-01`；`http-01` 多节点并行校验并要求 **全部 SAN 的重叠法定人数 ≥ 9/13**                                                     |
| **CAA（RFC 8659）**     | `issue` / `issuewild`、CNAME 链、critical 标志                                                                                                   | 发证机构标识为 `quantumtrust.network`；校验在挑战前进行，finalize 时要求结果不超过 8 小时（BR §3.2.2.8）                                     |
| **外部账户绑定（EAB）** | `HS256`（RFC 8555 §7.3.4）                                                                                                                       | 绑定后由 Sponsor 账户自动代付并销毁 `QTN`                                                                                                    |
| **X.509 与 MTC 扩展**   | 126-bit 随机 X.509 序列号（或确定性 `(log_number << 48) \| index` MTC 序列号）、严格 EKU 隔离、**CDP**（X.509 叶证书 → `/pki/crl.pem`，ICA → 根 CA 签发的 `/pki/root-crl.pem`；MTC 吊销 → CA 签名的 `/pki/mtc/{track}/cosigners.json`）、**AIA `caIssuers`**（`/pki/ica.pem`）、MTC CA 日志前缀发现扩展（`1.3.6.1.4.1.64829.2.2`） | DV 证书自动剥离未验证的 `O`/`C` 字段，拒绝未验证邮箱 SAN；有效期含首尾计算 |

### 4.2 证书 Profile 选型（`/acme/new-order` 的 `profile` 字段）

| `profile`            |        有效期         | EKU                         | 允许 `uri` SAN | 格式与适用场景                                    |
| :------------------- | :-------------------: | :-------------------------- | :------------: | :------------------------------------------------ |
| `tls-server`（默认） | 90 天（≤ 100 天红线） | 纯 `serverAuth`             |       否       | 标准 `ML-DSA-65` X.509v3 HTTPS 服务端             |
| `shortlived`         | 7 天（恰为 604,800 秒） | 纯 `serverAuth`           |       否       | `ML-DSA-65` X.509v3 BR 短期证书 + ARI 自动续期    |
| `mtc`（`mtc-track-a`） | 7 天（Track A `<PEN>.1`） | 纯 `serverAuth`         |       否       | IETF PLANTS Standalone + 0 签名地标 MTC（`log 1..=32768`） |
| `mtc-track-b`        | 7/90 天（Track B `<PEN>.2`） | `serverAuth`/`clientAuth` |   **是**     | 主权 Track B IETF PLANTS MTC（`log 32769..=65535`） |
| `tls-client`         |         90 天         | 纯 `clientAuth`             |     **是**     | Track B 客户端 / Agent X.509v3 身份认证           |
| `mtls`               |         90 天         | `serverAuth` + `clientAuth` |     **是**     | Track B 微服务 / SPIFFE 双向 mTLS（非公共浏览器） |

`uri` SAN 的主机部分必须是同一订单中已验证的 DNS 名称（如 `spiffe://gw-1.dmsg.net/agent` 需要订单包含并验证 `gw-1.dmsg.net`）。

### 4.3 典型 ACME 流程与动态 ARI

1. **`GET /acme/directory`** 获取端点与支持的 `profiles`、`supportedChallenges`。
2. **`HEAD /acme/new-nonce`** 获取一次性 `Replay-Nonce`。
3. **`POST /acme/new-account`** 使用 `ML-DSA-65` 或 `ES256` JWK 开户（可选附带 `externalAccountBinding`）。链上账户以 `RegisterAccount` 系统操作写入区块。
4. **`POST /acme/new-order`** 提交 `identifiers`（`dns` 及 Track B `uri`）与 `profile`。
5. **`POST /acme/authz/{id}`** → 部署 `http-01` 文件（`/.well-known/acme-challenge/{token}` 内容 `{token}.{thumbprint}`）或 `dns-01` TXT 记录（`_acme-challenge.{base_domain}` 内容 `base64url(SHA256(keyAuth))`）→ **`POST /acme/chall/{id}`**：先做 CAA 校验（禁止时返回 `urn:ietf:params:acme:error:caa`），随后 13 节点 dACME 并行核验（网络 I/O 不持有全局锁；仅 `pending` 状态的授权可触发）。
6. **`POST /acme/finalize/{id}`** 提交 `ML-DSA-65` DER CSR。节点依次：确认 CAA 结果在 8 小时内 → 只读预检 `Gas` 余额或 EAB Sponsor（短期 `mtc`/`mtc-track-b` 扣 `2 Gas`，X.509 `shortlived` 扣 `80 Gas`，90 天 X.509 扣 `120 Gas`）→ 生成 `AppendMtcLogEntry` 并向外部独立 Mirror Cosigner 收集 `CosignedSubtree` 协签（Track A 镜像法定人数 `< 2` 时严格失败关闭，不降级）或执行 `9-of-13` 门限 X.509 签名 → 在**同一区块**中原子写入证书记录、证书归属、身份绑定与手续费。签名失败或镜像不足不扣费、不留“幽灵”记录。返回 `certificate`、`qtnSerialHex`、`qtnAriCertId`（基于 DER `AKI` + 最短 DER 序列号计算的 RFC 9773 ID）与 `qtnFeeReceipt`。
7. **`GET /acme/renewal-info/{qtnAriCertId}`**（RFC 9773 ARI）：正常证书返回 2/3 生命周期处的建议续期窗口（附 `Retry-After: 21600`）；**一旦证书被吊销，建议窗口立即切换为 `[now, now + 1h]`**。
8. **`POST /acme/revoke-cert`**：原因码限定 `0, 1, 3, 4, 5, 9`；吊销先落账并记入系统操作日志，**永不因计费或出块限速被阻断**，随后重建 CRL。
9. **`POST /acme/key-change`**（RFC 8555 §7.3.5）：通过嵌套内层 JWS 将 `ES256` 账户无损升级至 `ML-DSA-65`（内层 payload 加 `"pqLock": true` 可同步开启不可逆量子棘轮）。

完整可运行的 Python 示例（含 `ML-DSA-65`、`ES256`、`EAB`、`DNS-01` 泛域名、CAA、`keyChange`、`mTLS`、吊销、质押奖励与账户证明）见 [`scripts/e2e_acme_client.py`](../scripts/e2e_acme_client.py)。

### 4.4 使用 OpenSSL 4.1+ / `qtn-cli` 校验证书

```bash
# 方式 A：使用 qtn-cli 离线校验 ML-DSA-65 签发签名
./target/release/qtn-cli verify cert \
  --cert certs_out/leaf_dmsg.pem \
  --issuer certs_out/ica_apac.pem

# 方式 B：使用 Python cryptography (OpenSSL 4.1+) 执行完整 RFC 9881 + RFC 5280 路径校验
python3 -B scripts/verify_openssl.py

# 下载实时根证书、中间 CA、签发 CA 的 CRL 与根 CA 签发的 CRL
curl -s http://127.0.0.1:18880/pki/root.pem     -o root.pem
curl -s http://127.0.0.1:18880/pki/ica.pem      -o ica.pem
curl -s http://127.0.0.1:18880/pki/crl.pem      -o crl.pem
curl -s http://127.0.0.1:18880/pki/root-crl.pem -o root-crl.pem
```

两份 CRL 的 `nextUpdate` 均为 7 天；每次吊销以及距上次签发超过 3.5 天后被拉取时自动重签，`cRLNumber` 单调递增。

---

## 5. Track B 开发者实战（Agent 身份、mTLS、MTC、PQ-vetKD、轻客户端）

### 5.1 AI Agent `PQ-ICCSA` 身份凭证全生命周期

`PQ-ICCSA` 身份记录在链上**身份注册表**中，由 `43-of-64` 后量子快速共识平面即时认证。谁可以绑定哪个 URI：

| URI 形式                                          | 规则                                                                                          |
| :------------------------------------------------ | :-------------------------------------------------------------------------------------------- |
| `scheme://<dns-name>/...`、`did:web:<dns-name>`   | 同一 ACME 账户必须持有该主机的有效授权（证明域名控制权）；新的证明会转移所有权               |
| `qtn://<AccountId>/...`                           | 仅该 `AccountId` 本人                                                                         |
| `urn:<nid>:<nss>`、`did:<method>:<id>`（非 web）  | 先到先得，之后仅所有者可重新绑定；吊销后所有权保留，防止被抢注                               |
| `dns:...`                                         | 保留给 ACME 验证结果，不能手动注册                                                            |

重新绑定（轮换或域名转移）会在同一区块中以 `superseded (4)` 吊销旧记录，旧的离线凭证随即失效。

```bash
# 1. 注册 Agent 身份凭证（自动创建并缓存关联 ACME kid）
#    agent://planner.dmsg.net/core 需要该账户已通过 ACME 验证 planner.dmsg.net；
#    不想做 DNS 验证时可改用 urn:dmsg:planner 或 qtn://<你的 AccountId>/planner
./target/release/qtn-cli iccsa register \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --spki-hash "1111111111111111111111111111111111111111111111111111111111111111"

# 2. 公开查询凭证与 SMT 包含证明
./target/release/qtn-cli iccsa get --uri "agent://planner.dmsg.net/core"

# 3. 密钥轮换（仅原拥有者账户可调用，旧记录被 superseded）
./target/release/qtn-cli iccsa rotate \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --spki-hash "2222222222222222222222222222222222222222222222222222222222222222"

# 4. 吊销凭证（滚动更新 MTC 树头）
./target/release/qtn-cli iccsa revoke \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --reason 1
```

离线校验 `PQ-ICCSA` 凭证时应要求共识证明足够新（默认最多 1,800 个区块，约 1 小时），避免接受过期的历史状态。

### 5.2 IETF PLANTS 默克尔树证书与 `C2SP mtc-tlog` 离线验签

使用 `profile: "mtc"`（Track A `<PEN>.1`，`log_number 1..=32768`）或 `profile: "mtc-track-b"`（Track B `<PEN>.2`，`log_number 32769..=65535`）发起 ACME 订单时，网关将规范 `MTCLogEntry` 封入高度 8（`8,192 B` 不可变瓦片）`C2SP mtc-tlog` 日志存储，立即返回 **Standalone MTC**（`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`，含 CA Cosigner + `>= 2` 独立 Mirror Cosigners 协签）及 `Link: <.../acme/cert/{id}/landmark>; rel="acme-optional-alternate"` 响应头；在地标推进前访问该链接返回 `HTTP 202 Accepted` + `Retry-After`，地标生成后返回 **0 签名 Landmark-Relative MTC**（`HTTP 200 OK`）：

```bash
# 拉取双轨 MTC 树头元数据、RFC 9925 无签名 MTC CA 信任锚证书、协签者名单、检查点与 C2SP 地标序列
./target/release/qtn-cli mtc tree-head --out ./tree_head.json
./target/release/qtn-cli mtc ca --track track-a --out ./track_a_ca.pem
./target/release/qtn-cli mtc cosigners --track track-a --out ./track_a_cosigners.json
./target/release/qtn-cli mtc checkpoint --track track-a --out ./checkpoint.txt
./target/release/qtn-cli mtc landmarks --track track-a --out ./landmarks.txt

# 强制带时钟锚定的 12 步验证器（默认要求本地钉住 --ca 与 --cosigners；兼容 Standalone CA + >=2 独立 Mirror 协签与 0 签名 Landmark-Relative MTC）
./target/release/qtn-cli mtc-verify \
  --cert ./mtc_cert.pem \
  --ca ./track_a_ca.pem \
  --cosigners ./track_a_cosigners.json
```

`mtc-verify` 加 `--save-evidence proof.json` 可导出本张证书的验证材料。离线时使用相同证书、CA 和镜像公钥，改传 `--evidence proof.json`，撤销状态过期须更新。Track B 默认日志号为 32769。自定义链用本地 MPK 离线加密时须指定 `--chain-id`。签名节点的 `--issuer-jobs` 和 `tx replenish-vetkd` 步骤见[操作说明](threshold-protocol-21.zh-CN.md#issuer-driver)。

> **C2SP 检查点与扩展 Profile 说明**：QTN 在 `/mtc/{track}/{log_no}/*` 下对外提供标准 `c2sp.org/signed-note` 检查点（`<origin>\n<size>\n<base64_root>\n\n— <signer_name> <base64(key_id_4B || timestamp_u64_be || sig)>`）与高度 8（`8,192 B`）`C2SP tlog-tiles` 静态瓦片，MTC CA 共签与独立镜像共签统一采用 C2SP **`0x06` `ML-DSA-44`（`2,420 B` 签名）**（绑定 `0x06` 公钥哈希 4 字节 `key_id` 与镜像独立见证时间戳，对齐 `c2sp.org/mtc-tlog` 与 Chrome CQRP，`MT-08`），使用 QTN PEN `56555`（CA ID `56555.<track>`，日志 `56555.<track>.0.<log_no>`，以及 C2SP 日志前缀扩展 OID `1.3.6.1.4.1.64829.2.2` 的 ASN.1 `SEQUENCE OF IA5String` 编码），而传统 X.509 CA 密钥与账户凭证保持 NIST Level 3 `ML-DSA-65`。`qtn-cli verify mtc` 与 `qtn-cli mtc-verify` 默认强制要求本地钉住 `--ca` 与 `--cosigners`（同时支持 `--checkpoint-file` / `--landmarks-file` / `--revocation-status` 纯离线验签；仅做无锚结构检查需显式传入 `--allow-unpinned`）。信标、时间戳和账户证明默认要求提供相应的信任锚，见第 5.4 节。

多机验证者可按轨道配置 [检查点信任文件](merkle-tree-certificates.zh-CN.md)（`--mtc-trust`）。`mtc-verify` 优先发现 HTTPS 地址。内置客户端不提供 TLS，可使用离线证据，或显式指定受控环境中的 HTTP 地址。信标和 TSA 的 CBOR 验证默认拒绝未固定的信任锚（`SIMPLEX_PROOF_UNPINNED`）。`--allow-unpinned` 仅用于诊断。

### 5.3 Module-MP12 真正离线 `PQ-vetKD` 门限身份加解密（FO IND-CCA2）

发送方直接针对静态主公钥 `MPK = (rho_A, B = G - A_0 R mod Q)`（`k = 6, m_0 = 12, b = 64, ell = 5, m_1 = 30, sk = 42`，$Q = 2^{30} - 2^{18} + 1$，具备 `134.4-bit` 量子 / `148.0-bit` 经典 Core-SVP 强度）与目标授权域（`AccountPrivate`、`VerifiedDomain`、`TimeLock`）在本地 **100% 纯离线加密**（`ValidatedMpk` 耗时约 `30 µs`，**0 STARK 证明、0 Gas、0 RPC 调用**）。接收方仅需提取 **1 次**可复用身份私钥 `sk_id`（各副本采用私有分布式 `SampleG` 扰动与稠密三元 `Z_Q[Y]/(Y^2048 + 1)` Ring-LWE 传输盲化，乐观正常路径 `0` STARK、`112 × 4,096` `VetKdExtractShareAir` 仅争议裁决按需触发，客户端本地执行 `[A_0 | B] sk_id ≡ u_id (mod Q)` 与范数界代数自检），即可在本地无限次离线解密历史与未来密文（约 `34 µs`，**0 网络交互**）：

```bash
# 1. 纯离线加密（约 30 µs，0 STARK，0 Gas；支持 --scope-account / --scope-domain / --scope-timelock）
./target/release/qtn-cli vetkd encrypt \
  --key ./alice.json \
  --suffix "vault-2026" \
  --message "top-secret-api-token" \
  --out ./vault.ct.json

# 2a. 一次提取可复用身份私钥（0600 权限原子落盘），随后本地 0-RPC 无限次离线解密（约 34 µs）：
./target/release/qtn-cli vetkd extract-key \
  --key ./alice.json \
  --suffix "vault-2026" \
  --out ./alice_vault.sk.cbor
./target/release/qtn-cli vetkd decrypt \
  --sk-id ./alice_vault.sk.cbor \
  --ct ./vault.ct.json

# 2b. 或使用单命令便捷一步派生解密：
./target/release/qtn-cli vetkd derive \
  --key ./alice.json \
  --ct ./vault.ct.json

# 3. 公共 UTC 物理时间锁（离线指向 Unix 时间戳加密；经 --public-tpk 归档一次后全网可经 /chain/timelock/utc/{secs} 离线解密）：
UNLOCK_UTC=$(($(date +%s) + 2))
./target/release/qtn-cli vetkd timelock-encrypt \
  --unlock-utc "$UNLOCK_UTC" \
  --message "embargoed-release-secret" \
  --out ./timelock.ct.json
sleep 3
./target/release/qtn-cli vetkd extract-key \
  --key ./alice.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out ./timelock.sk.cbor
./target/release/qtn-cli vetkd timelock-decrypt --ct ./timelock.ct.json

# 4. 后量子随机信标与可信时间戳服务（PQ TSA）：
./target/release/qtn-cli beacon get --out ./beacon_latest.json
./target/release/qtn-cli beacon verify --proof ./beacon_latest.json --domain "raffle-v1"
./target/release/qtn-cli beacon tsa --key ./alice.json --file ./vault.ct.json --out ./tsa_token.json
./target/release/qtn-cli verify timestamp-token --token ./tsa_token.json --file ./vault.ct.json
```

> 紧凑传输体积与耗时参考：单条 Module-MP12 FO-IBE 离线密文约 `40.7 KB`（`m_0 + m_1 = 42` 个 30-bit 打包多项式 `42 × 960 B = 40,320 B` 加 FO-AEAD 帧头，**0 客户端 STARK 开销**；含每次冷展开 `mpk.validate()` 的完整 `encrypt + decrypt` 实测均值约 `263 µs`，预展开 `A_0` 缓存下约 `30 µs` / `34 µs`），且 `MPK = (rho_A, B)` 在 `t-of-n -> t'-of-n'` 跨届重分享后逐比特保持不变。

### 5.4 轻客户端账户证明

`qtn-cli verify account-proof` 自动识别单机 JSON、多节点 JSON 和二进制 CBOR。用 `--id` 从网关获取证明，或用 `--proof` 读取本地文件。离线时也可以指定 `--id`，以核对证明所属的账户。验证账户不存在时必须提供 `--id`，成功后返回 `exists: false` 和 `account: null`。

单机网关返回 `V8StateProof`。CLI 核对账户记录和状态树路径，重算区块状态根，再验证终局签名。请从创世文件等可信渠道独立取得共识公钥摘要。账户在最近区块之后发生变化时，网关返回 HTTP 409，可稍后重试。

```bash
./target/release/qtn-cli verify account-proof --id "$ALICE_ID" --consensus-pk-digest "$PK_DIGEST"
```

多节点网关返回 QMDB 证明。CLI 先验证 Simplex 区块头，再对照其中的状态根验证账户键。余额和凭证数量来自已验证的账户记录，忽略 JSON 外层展示字段。

```bash
# 从网关获取 CBOR，使用本地已核验的验证者列表验证 ML-DSA 终局签名
./target/release/qtn-cli verify account-proof --id "$ALICE_ID" --cbor --omit-pks --trusted-pk validators.json
# 请求已缓存地标覆盖的证明
./target/release/qtn-cli verify account-proof --id "$ALICE_ID" --known-landmark 7 --landmarks anchors.cbor --trusted-pk validators.json --wots-root "$WOTS_ROOT"
# 离线验证内嵌 STARK 的证明
./target/release/qtn-cli verify account-proof --proof account.cbor --id "$ALICE_ID" --wots-root "$WOTS_ROOT"
```

网关会根据可用地标选择终局证明。`--landmarks` 可读取已独立核验的锚点或待验证的地标记录。`--wots-root` 指定绑定验证者数量的 32 字节信任锚。缺少所需信任锚时默认以非零状态退出。仅在诊断时使用 `--allow-unpinned`，未钉定的结果显示为 `UNPINNED`。显式指定的信任锚不匹配仍会失败。

---

## 6. `qtn-cli` 命令行与 Passkey 账户手册

全局参数：`--url <URL>`（默认 `http://127.0.0.1:18880`）。所有私钥文件在 Unix 系统上以 `0600` 权限原子写入，并内含 RFC 9052 / RFC 9964 标准 `COSE_Key` CBOR 十六进制编码。

| 命令                  | 用途                                               | 关键参数                                                                                             |
| :-------------------- | :------------------------------------------------- | :--------------------------------------------------------------------------------------------------- |
| `threshold`           | 提交或查询 Simplex 门限订单（`order` / `status`）  | `order --cbor-file <f>` 或 `status --call-id <id> [--validator-keys <json> --chain-id <id>]`         |
| `keygen`              | 生成 `ML-DSA-65` 或 `ES256` 密钥文件               | `--alg mldsa65\|es256 --out <file> [--cred-id <id>] [--prefix/--suffix <pat>]`                       |
| `status`              | 查看链高度、槽位时钟、E-RoT 发行/销毁、五池与奖励余额、P2P 在线数 | `[--url <url>]`                                                                       |
| `reserve-votes`       | 查看验证者 `r_reserve` 投票明细与质押加权中位数    | `[--url <url>]`                                                                                      |
| `faucet`              | Devnet 注册或充值账户（节点需 `--enable-faucet` / `--dev`；自动附 PoP） | `--key <file> [--liquid 100] [--bond 20] [--gas 0] [--pq-lock]`                 |
| `account`             | 查询 `QTN`/`Gas` 余额、待领奖励、nonce、委托与密钥 | `--key <file>` 或 `--id <22-b64url>`（支持 `--id=-xxx`）                                             |
| `vanity`              | 多线程零私钥并行挖取靓号 `AccountId`               | `--key <file>` 或 `--alg <alg> --pubkey <hex>`，配 `--prefix/--suffix [--ignore-case] [--threads N]` |
| `blocks`              | 分页查询已终局区块摘要（含系统操作类型）           | `[--from 0] [--limit 20]`                                                                            |
| `audit-smt`           | 导出证书注册表全量记录与吊销日期                   | `[--url <url>]`                                                                                      |
| `tx burn-gas`         | 单向销毁 `QTN` 铸造 `minted_gas`（支持代充）       | `--key <f> --gas <UNITS> [--to <22-b64url>] [--max-qtn <QTN>] [--slippage-bps 1250] [--cbor]`        |
| `tx transfer-gas`     | 单跳转让 `minted_gas → received_gas`               | `--key <f> --to <22-b64url> --gas <UNITS> [--cbor]`                                                  |
| `tx set-reserve-rate` | 验证者 Passkey 投票调整下周期 `r_reserve`          | `--key <f> --rate <QTN> [--cbor]`（免 SSH/免重启）                                                   |
| `tx transfer`         | 转账 `QTN`                                         | `--key <f> --to <22-b64url> --amount <QTN> [--cbor]`                                                 |
| `tx bond`             | 追加 PoS 自质押（担保共识，不赠送 `Gas`）          | `--key <f> --amount <QTN> [--cbor]`                                                                  |
| `tx unbond`           | 发起解押（L1 14 天 / L2 签名者 28 天冷却期）       | `--key <f> --amount <QTN> [--cbor]`                                                                  |
| `tx claim`            | 领取冷却期届满的解押 `QTN`                         | `--key <f> [--cbor]`                                                                                 |
| `tx claim-rewards`    | 提取待领取的验证者 / L2 签名者质押奖励             | `--key <f> [--cbor]`（无奖励时返回 `NO_STAKING_REWARDS`）                                            |
| `tx delegate`         | 委托质押给 L1 验证者账户                           | `--key <f> --validator <22-b64url> --amount <QTN> [--cbor]`                                          |
| `tx undelegate`       | 取消委托（进入 14 天冷却期）                       | `--key <f> --validator <22-b64url> --amount <QTN> [--cbor]`                                          |
| `tx add-key`          | 添加备用 Passkey（可选开启 `pq_lock`）             | `--key <f> --new-key <f2> [--enable-pq-lock] [--cbor]`                                               |
| `tx revoke-key`       | 撤销丢失/泄露的凭证（带防锁死检查）                | `--key <f> --cred-id <id> [--cbor]`                                                                  |
| `tx set-guardian`     | 设置或清除恢复守护者账户                           | `--key <f> --guardian <22-b64url\|none> [--cbor]`                                                    |
| `tx register-account` | 用自有余额赞助新开链上账户（零增发，自动附 PoP）   | `--key <f> --new-key <f2> [--bond <QTN>] [--liquid <QTN>] [--pq-lock] [--cbor]`                      |
| `iccsa`               | `register` / `rotate` / `get` / `revoke`           | 见 [§5.1](#51-ai-agent-pq-iccsa-身份凭证全生命周期)                                                  |
| `mtc`                 | `tree-head` / `ca` / `cosigners` / `checkpoint` / `landmarks`（支持 `--cbor`） | 见 [§5.2](#52-ietf-plants-默克尔树证书与-c2sp-mtc-tlog-离线验签)                             |
| `mtc-verify`          | 带时钟锚定的 12 步 IETF PLANTS 离线验签            | `--cert <pem> --ca <pem> --cosigners <json>`（或显式 `--allow-unpinned`）                         |
| `vetkd`               | `keygen-tpk` / `encrypt` / `extract-key` / `recover-key` / `decrypt` / `derive` / `timelock-encrypt` / `timelock-decrypt` | 见 [§5.3](#53-module-mp12-真正离线-pq-vetkd-门限身份加解密fo-ind-cca2)（支持 `--mpk` 离线、`--scope-timelock-utc <secs>`、`--public-tpk`） |
| `beacon`              | `landmarks` / `get` / `verify` / `tsa` / `tsa-get` / `verify-tsa`（后量子随机信标与 TSA 时间戳） | `landmarks --cbor --trusted-pk validators.json [--out <f>]`、`get [--round R\|--height H] [--cbor] [--known-landmark L]`、`verify --proof <f> [--landmarks <f>]`、`tsa --key <f> --file <f> --out <tok>`、`tsa-get --file <f> [--cbor] [--known-landmark L]` |
| `verify`              | `cert` / `mtc` / `account-proof` / `timestamp-token` 离线密码学校验 | `--cert`/`--issuer`、`--cert --ca --cosigners`、`--id`/`--proof`，或 `--token <f> [--file <f>] [--landmarks <f>]` |

> **浏览器 WebAuthn / 平台 Passkey 尚不支持**：`POST /chain/tx` 当前验证标准 RFC 9052 `COSE_Sign1` 直接包裹 `SignedPasskeyTx::signing_digest()`（`external_aad = "QTN-COSE-TX-V5|" || chain_id || sender || nonce`）。真实浏览器或手机上的 Passkey（`navigator.credentials.get()`，Face ID / Touch ID）签名的是 `authenticatorData || SHA256(clientDataJSON)`，无法直接产生这种签名；对接时需要未来的 WebAuthn 包装器把 `signing_digest()` 填入 `challenge`，并由链端增加 `authenticatorData || SHA256(clientDataJSON)` 验证分支。ML-DSA 签名使用上下文 `webauthn-cose-49-mldsa65-rfc9964`，与通用 COSE 实现的互通性仍需确认。

---

## 7. 持久化存储、监控运维与原型边界

### 7.1 `--data-dir` 目录结构

```text
<data-dir>/
├── devnet_keys.cbor      # 权限 0600、原子写入；32B 创世种子 + 公开 CA/证明者元数据（严禁用于生产！）
├── state.cbor            # 原子写入（.tmp + fsync + rename）的 RFC 8949 规范 CBOR 全量快照（带格式头门禁校验）
├── vaults/
│   ├── root/replica-*.cbor   # 独立隔离的 11-of-16 Root CA 副本密钥库（网关内存零私钥分片驻留）
│   ├── ica/replica-*.cbor    # 独立隔离的 9-of-13 Issuing CA 副本密钥库与预签名槽分片
│   └── mirrors/mirror-*.cbor # 独立隔离的外部 MtcMirrorCosignerDaemon 密钥库与已校验默克尔前沿
└── wal/
    ├── replica-1.wal     # 每副本独立 fsync 追加墓碑日志（B:<bundle_id> / V:<vetkd_session>）
    ├── ...
    └── replica-13.wal
```

- 重启时，节点先读取 `state.cbor`（启动时自动拒绝不兼容的存储格式头）并恢复双轨 IETF PLANTS 高度-8 瓦片日志与已签发检查点，校验 `ct_mmb_root`、凭证不变量与奖励池守恒；各 Root/ICA 副本及外部 Mirror Cosigner 各自加载独立隔离密钥库与 `wal/replica-*.wal`（`qtn-signer` 使用 128 字节 `fixed::Journal`），**严格拒绝任何已消耗的 `bundle_id` 或 `vetkd_session_id` 重放或覆盖**，随后从 `next_bundle_id` 起用 OS CSPRNG 自动补充新鲜预签名包。
- 内存与磁盘均有上限：单机模拟器保留最近 128 个完整区块、65,536 个区块摘要、65,536 个系统调用回执与 256 个共识签名，RPC nonce 防重放窗口为 `2^16`。
- `qtn-cli` 当前内置轻量 HTTP 客户端仅支持明文 `http://`；生产反代 `https://` 下可使用 `curl` 或本地 TLS 隧道。

### 7.2 Prometheus 监控指标（`GET /metrics`）

| 指标名                                                                           | 类型            | 含义                                               |
| :------------------------------------------------------------------------------- | :-------------- | :------------------------------------------------- |
| `qtn_block_height`                                                               | gauge           | 当前已终局 PoS-BFT 区块高度（墙钟槽位）            |
| `qtn_mtc_window_id`                                                              | gauge           | 当前滚动双轨 MTC 检查点窗口 ID                     |
| `qtn_active_certificates` / `qtn_revoked_certificates`                           | gauge           | 活跃 / 已吊销证书注册表记录数（`O(1)` 计数）       |
| `qtn_presig_bundles_available`                                                   | gauge           | 当前可用 `9-of-13` 预签名包数量（低于 2 自动补池） |
| `qtn_presig_refills_total`                                                       | counter         | 累计自动补充预签名包数量                           |
| `qtn_total_supply_uqtn` / `qtn_active_stake_uqtn`                                | gauge           | 总供应量 / 活跃质押+委托量（`uQTN`）               |
| `qtn_cumulative_burned_uqtn`                                                     | counter         | 累计永久销毁量（`uQTN`）                           |
| `qtn_gas_mint_rate_uqtn` / `qtn_gas_reserve_rate_uqtn`                           | gauge           | 当前 `QTN→Gas` 汇率 / BFT 验证者保留底价 `r_reserve` |
| `qtn_base_block_reward_uqtn` / `qtn_burn_recycled_per_block_uqtn`                | gauge           | 当前平滑基础块奖励 / 30d EMA 每块销毁回收奖励        |
| `qtn_ema_daily_burned_uqtn` / `qtn_gas_supply_total`                             | gauge           | 30 天 EMA 日销毁量（`uQTN`）/ 全网未消耗 `Gas` 总量  |
| `qtn_gas_minted_total` / `qtn_gas_consumed_total`                                | counter         | 累计铸造 / 累计消耗 `Gas` 总量                     |
| `qtn_accounts_total` / `qtn_http_requests_total`                                 | gauge / counter | 链上账户数 / HTTP 请求总数                         |
| `qtn_certs_issued_total` / `qtn_certs_revoked_total` / `qtn_vetkd_derived_total` | counter         | 签发 / 吊销 / `vetKD` 派生计数                     |

### 7.3 三级成熟度分层与主网路线图

当前代码库明确区分以下**三级部署与安全成熟度边界**：
1. **单机 ACME 模拟器（`qtn-core --serve --dev-single-host-direct-sign --dev`）**：强制要求 `--dev`，在单台开发机上通过按副本独立隔离的密钥库（`vaults/{root,ica,mirrors}/`，网关结构体零私钥驻留；全部测试密钥由 `genesis_seed` 确定性派生）及外部独立 HTTP `MtcMirrorCosignerDaemon` 运行 Root（`11-of-16`）、ICA（`9-of-13`）与 `PQ-vetKD`（`9-of-13`），用于本机快速 ACME / CLI 联调。
2. **多进程分布式 BFT 与门限节点栈（`crates/qtn-node` + `crates/qtn-mpc` + `crates/qtn-zk`）**：通过 `X25519 + ML-KEM-768 + ML-DSA-65` 后量子混合加密传输独立运行 `qtn-validator`（Commonware `simplex` + 可归因 `ML-DSA-65` 投票 + 四支柱 `QtnStorageEngine`）、`qtn-signer`（`--ceremony` 无发牌方 MPC DKG / `--worker` RFC 9106 `Argon2id` `64 MiB` 加密密钥库配合 `0600` `--passphrase-file` + `128 B` `fixed::Journal` WAL + 乐观 `PQ-vetKD` 与争议按需触发 `VetKdExtractShareAir`）与无状态边缘代理 `qtn-gateway`。
3. **尚未完成的主网上线前置门槛（严禁宣称已完成生产认证）**：
   - **外部独立第三方密码学审计**：对可追责 `qtn-mpc` Profile P2 电路、Schur 补 Module-MP12 陷门 DKG/重分享及 `KoalaBear` 5 次扩域 Plonky3 AIR 进行正式第三方审计签字。
   - **认证 HSM、跨 ASN MPIC 与公共根库（Track A）**：集成 PKCS#11 / KMIP **FIPS 140-3 Level 3 HSM**、多视点（跨 ASN）DNS / HTTP / **CAA** 交叉核验（当前为单一解析器）、**`TLS-ALPN-01`** 与 WebTrust / ETSI / CCADB 年度审计。
   - **去特权 `SystemOp` 退役、守护人恢复与浏览器 WebAuthn**：将运维授权的网关 `SystemOp` 全面迁移为用户/验证者签名交易，补齐时间锁守护人多签恢复执行交易、原生浏览器 WebAuthn `authenticatorData || SHA256(clientDataJSON)` 验签以及自定义 Wasm/Move `PQ-vetKD` 访问控制策略合约。

### 核验门限订单状态

用 `qtn-cli threshold status --call-id 1 --url URL --chain-id CHAIN --validator-keys keys.json` 核验指定高度的包含证明。固定本地信任的验证者公钥十六进制 JSON 数组，并在 CLI 同目录安装相同版本的 `qtn-validator`。省略密钥列表时输出标明未核验。历史证明不能证明状态仍是最新。部署验证者通过 `QTN_VALIDATOR_SEED` 传入种子。`--key-seed` 只供 `--dev` 使用。
