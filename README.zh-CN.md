<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="brand/wordmark-light.svg">
    <img alt="QuantumTrust Network" src="brand/wordmark-dark.svg" width="440">
  </picture>
</p>

# QuantumTrust Network (`QTN`)

**[English](README.md) | [简体中文](README.zh-CN.md)** · [官方网站 (`quantumtrust.network`)](https://quantumtrust.network) · [白皮书](docs/whitepaper.zh-CN.md) · [用户与开发者指南](docs/user-guide.zh-CN.md) · [协议蓝图](docs/blueprint.zh-CN.md) · [治理与权责](docs/governance-and-roles.zh-CN.md) · [API 参考](docs/api-reference.md)

**信任交给门限，而非单点密钥库。**（*Trust a quorum, not a key vault.*）
QuantumTrust Network 是开源的后量子证书颁发与机密密钥派生区块链原型，采用 Apache-2.0 许可证。

> [门限协议 21](docs/threshold-protocol-21.zh-CN.md) 采用存储格式 15，需使用新分区。各委员会须先通过链上自测。独立持份进程已支持分布式仪式和本地调度，生产签名仍未启用。

---

## 为什么需要 QuantumTrust？

今天互联网的数字信任面临两大核心隐患：
1. **量子破解倒计时**：现有的 RSA 与椭圆曲线（`P-256`）证书在量子计算面前不再安全——Chrome 已推出仅接受默克尔树证书的 [Chrome 抗量子根计划（`CQRP`）](https://googlechrome.github.io/chromerootprogram/cqrp/policy/)（不再将传统后量子 X.509 根纳入根库），并同步在 Chrome 根计划中推进 **`2027-03-15`** 自动化签发与纯 `serverAuth` 隔离要求。
2. **单点密钥库风险与握手膨胀**：传统 CA 将根签名权限集中在单一机构的硬件密钥库（HSM Key Vault）中，一旦被入侵或违规签发便会导致全局信任崩塌；而如果只是简单地把传统 X.509 证书链换成后量子签名，每次 HTTPS 握手体积会暴涨至 `15–25 KB`。

**QuantumTrust Network（`QTN`）** 从底层同时解决这两个问题：

- **门限协同签发（`11-of-16` 法定多数，告别单点密钥库）** — 将符合 NIST 标准的 **`ML-DSA-65`（FIPS 204）** 后量子根密钥拆分为 16 个独立分片，必须满 11 个节点达成一致才能签发；每次签发、密钥轮换与吊销都封入可逐块重放审计的 PoS-BFT 区块链。
- **不足 `1 KB` 的极速证明与永久免费吊销** — 采用默克尔树证书（MTC），即使全网活跃证书达到 **1 亿张**，握手包含证明依然 **`< 1 KB`（约 `960 B`）**。紧急吊销成本在发证时已预付（**恒为 `0 Gas`**），私钥一旦泄露随时可立即免费吊销，绝不因余额不足受阻。
- **零改造兼容现有工具 + 单向后量子锁（`pq_lock`）** — 原生兼容标准 **RFC 8555 ACME v2** 客户端（如 Certbot、Caddy、Traefik、Kubernetes `cert-manager`）。支持先以传统 `ES256` 平滑接入，升级至 `ML-DSA-65` 后一键开启不可逆 `pq_lock`，永久关闭经典算法降级风险。
- **双轨并行信任根（今天即可用 + 面向浏览器合规）** — **Track B（主权原生根）** 无需等待浏览器排期，今天即可用于 AI Agent 跨网身份（`PQ-ICCSA`）、微服务 `mTLS`、加密工作台（`dMsg 端密`）与无托管机密密钥派生（`PQ-vetKD`）；**Track A（公共 WebPKI 根）** 从创世块起内置浏览器根库合规红线（`<= 100 天` 有效期、8 小时新鲜 `CAA`、动态 ARI）。
- **可持续的使用燃料模型（`QTN` → `Gas`）** — 质押 `QTN` 为网络提供安全担保，用户（或通过 ACME EAB 代付法币账单的云服务商）销毁 `QTN` 铸造不可炒作的单跳 **`Gas`** 服务积分（每笔销毁 `75%` 永久通缩，`25%` 平滑奖励服务节点）。

> **当前阶段声明 — 多主机公开测试网候选版（`v0.5.0`，RFC-001 M1–M4 全量完工）**：本仓库现已完整交付单机持久化 Devnet 原型（`qtn-core` + `qtn-cli` + 40 个 HTTP 接口）、**Commonware 多主机 BFT 协议栈**（`crates/qtn-node`：独立 `qtn-validator`、隔离 `qtn-signer`、无状态 `qtn-gateway` 及 64 L1 + 13 L2 确定性拜占庭混沌仿真器）、**Plonky3 STARK 证明子系统**（`crates/qtn-zk`：`ReshareDealAir`、`ReshareAccAir`、`SignDisputeAir`、紧致 `VetKdCiphertextAir` 及 43-of-64 `FinalityAggregateAir`），以及**零硬件信任 Profile P2 纯 Rust MPC**（`crates/qtn-mpc`：无发牌方 DKG、Shamir + edaBits 离线 Nonce MPC 与私有 MPC 拒绝判定）。**在完成外部独立密码学审计前，请勿将 `v0.5.0` 直接用于主网或托管真实资金**——独立第三方密码学审计、多网络视角（Multi-ASN）域名核验与认证 FIPS 140-3 Level 3 HSM / CCADB 合规仍是明确的主网上线前置门槛，详见 [RFC-001](docs/multi-node-architecture-rfc.zh-CN.md)、[白皮书 §10–11](docs/whitepaper.zh-CN.md) 与 [协议蓝图 §5](docs/blueprint.zh-CN.md)。

---

## 3 分钟快速体验

本机节点需要标准 Rust 编译环境（`cargo` / `rustc`）。

在 macOS 或 Linux 上做[协议 21 轻量验收](docs/threshold-protocol-21.zh-CN.md#轻量验收)，单独运行 `python3 -B scripts/accept_threshold_light.py` 即可。请勿与下方的发布构建同时运行。全量测试、分布式 DKG 与跨机验收留给专用机器。

```bash
# 1. 编译全部 5 个工作区二进制程序
cargo build --release --workspace --bins

# 2. 启动持久化本机开发测试节点（终端 1）
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev --data-dir ./my-qtn-devnet

# 3. 生成后量子 ML-DSA-65 账户、铸造 Gas 并体验轻客户端状态校验（终端 2）
./target/release/qtn-cli keygen --alg mldsa65 --out ./alice.json
./target/release/qtn-cli faucet --key ./alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli tx burn-gas --key ./alice.json --gas 200 --cbor
./target/release/qtn-cli account --key ./alice.json
./target/release/qtn-cli verify account-proof --id <ACCOUNT_ID>  # 替换为上方输出的 accountId
```

可选：运行 Profile P2 MPC 自检、可复现格密码/STARK 安全估算、独立 OpenSSL 4.1+ 证书链核验与 16 阶段 ACME v2 端到端实机测试（后两项需 `pip install "cryptography>=50.0"`）：

```bash
./target/release/qtn-signer --mpc-self-test    # 3-of-5 Profile P2 无发牌方 DKG + 离线 Nonce MPC + 私有拒绝判定自检
python3 -B scripts/verify_lattice_security.py  # 可复现 Core-SVP MLWE、PQ-vetKD 淹没余量与 Plonky3 STARK 审计脚本
./target/release/qtn-core                      # 导出示例后量子证书链与 MTC 产物至 certs_out/
python3 -B scripts/verify_openssl.py           # 使用外部 OpenSSL 4.1+ 独立核验 X.509v3 与 CRL
python3 -B scripts/e2e_acme_client.py          # 运行含冷重启恢复的 16 阶段实机 ACME v2 测试套件
```

---

## 仓库目录与核心子库

```text
qtn/
├── crates/
│   ├── qtn-zk/         # Plonky3 STARK（ReshareDeal/Acc、SignDispute、VetKdCiphertext、FinalityAggregate）与 ML-KEM-768 分发
│   ├── qtn-core/       # PoS-BFT 账本内核、格密码门限组件、紧致 ZK PQ-vetKD 与 39 路由 ACME v2 / RPC 节点
│   ├── qtn-mpc/        # 纯 Rust arXiv:2601.20917 Profile P2 MPC（无发牌方 DKG、Shamir+edaBits 离线 Nonce 与私有拒绝判定）
│   ├── qtn-node/       # Commonware Simplex ML-DSA-65 共识、混合后量子 P2P、四支柱 QtnStorageEngine、三进程二进制与混沌仿真器
│   └── qtn-cli/        # 零外部运行时依赖 CLI（密钥、Gas、质押、ICCSA、vetKD 与离线轻客户端校验）
├── apps/web/           # https://quantumtrust.network 中英文零依赖静态官网
├── sdks/               # 多语言客户端与离线轻客户端校验 SDK 目录（规划中）
├── brand/              # 官方 SVG/PNG 标志、图标、OG 社交分享卡片与设计变量
├── scripts/            # 格密码/STARK 审计脚本、OpenSSL 4.1+ 校验器、16 阶段 ACME E2E 与发布版本核验脚本
├── .github/workflows/  # CI、crates.io Trusted Publishing 与多平台二进制发布工作流
└── docs/               # 中英文白皮书、协议蓝图、RFC-001/RFC-002、多主体治理与开发者手册
```

| 子库 | 二进制产物 | 职责与核心特性 | 说明文档 |
| :--- | :--- | :--- | :--- |
| **`qtn-zk`** | — | Plonky3（`0.8.0`）Goldilocks + Poseidon2 零知识 STARK 电路（`ReshareDealAir`、`ReshareAccAir`、`SignDisputeAir`、紧致 `VetKdCiphertextAir`、43-of-64 `FinalityAggregateAir`）与确定性 FIPS 203 `ML-KEM-768` 密文分发 | [README](crates/qtn-zk/README.md) |
| **`qtn-core`** | `qtn-core` | E-RoT PoS-BFT 主权账本内核（`STORAGE_SCHEMA_VERSION = 15`、`V8` 三根承诺与增量 `StateDelta`）、`AccountId`、Passkey `COSE_Sign1`、纯 BME `Gas`、门限 `ML-DSA-65` CA、紧致 ZK 绑定 `PQ-vetKD`、路径压缩 Patricia SMT-CT/MTC 与 39 路由 HTTP 网关 | [README](crates/qtn-core/README.md) |
| **`qtn-mpc`** | — | 纯 Rust `arXiv:2601.20917` Profile P2 零硬件信任 MPC：常数时间 SWAR `GF(2^8)` Shamir 与 RS 校验子检错、无发牌方 `mod 9` DKG、`edaBit` 离线 Nonce MPC（`mod 2γ₁` 与盲化 `HighBits`）及私有 MPC 拒绝判定（`opened_z_slots == 1`） | [README](crates/qtn-mpc/README.md) |
| **`qtn-node`** | `qtn-validator`、`qtn-signer`、`qtn-gateway` | 多主机 Commonware `simplex` 共识（`ML-DSA-65`、`Rayon` 并行）、混合后量子 `X25519 + ML-KEM-768 + ML-DSA-65` P2P、四支柱 `QtnStorageEngine`（`QMDB Current` + `MMB` + `Archive`）、128 B `fixed::Journal` 签名 WAL、零盲签本地 TBS 与 64+13 + `storage::faulty` 混沌仿真器 | [README](crates/qtn-node/README.md) |
| **`qtn-cli`** | `qtn-cli` | 零外部运行时依赖命令行工具，支持密钥生成、并行靓号 `AccountId` 挖矿、`COSE_Sign1` 交易、`PQ-ICCSA`、MTC、`PQ-vetKD` 与离线轻客户端证明校验 | [README](crates/qtn-cli/README.md) |

---

## 文档导航

| 文档名称 | 适合读者与核心内容 | 阅读链接 |
| :--- | :--- | :--- |
| **项目白皮书（Whitepaper）** | 整体愿景、五大设计原则、双根架构、代币经济与四阶段主网路线图 | [简体中文](docs/whitepaper.zh-CN.md) · [English](docs/whitepaper.md) |
| **用户与开发者指南** | 节点部署、HTTPS 反向代理、ACME v2 自动续期、`qtn-cli` 与 Track B 实战 | [简体中文](docs/user-guide.zh-CN.md) · [English](docs/user-guide.md) |
| **协议、密码学与经济蓝图** | 格密码参数安全估算、V8 状态根、纯 BME 整数公式与信任边界说明 | [简体中文](docs/blueprint.zh-CN.md) · [English](docs/blueprint.md) |
| **多节点架构与轮换 RFC（RFC-001）** | Commonware 多机 BFT、Plonky3 可追责 ZK-VSR 轮换与 Profile P2 离线 MPC 规范 | [简体中文](docs/multi-node-architecture-rfc.zh-CN.md) · [English](docs/multi-node-architecture-rfc.md) |
| **门限协议 21** | 订单、授权、证明校验、恢复与发布条件 | [简体中文](docs/threshold-protocol-21.zh-CN.md) · [English](docs/threshold-protocol-21.md) |
| **零包袱存储引擎重构 RFC（RFC-002）** | 四支柱 `QMDB Current`（`p64k` + `mmb::Family`）、`BlockArchive`、`BackwardFold` `MMB`、投机 `MerkleizedBatch` 与 128 B `fixed::Journal` WAL | [简体中文](docs/storage-architecture-rfc.zh-CN.md) · [English](docs/storage-architecture-rfc.md) |
| **生态治理与多主体权责规范** | 基金会、验证者、门限签名商、代付商与订户等九大主体权责与法律衔接 | [简体中文](docs/governance-and-roles.zh-CN.md) · [English](docs/governance-and-roles.md) |
| **统一 `AccountId` 设计规范** | 16 字节 / 22 字符 Base64URL 双射编码、开户 PoP 与 15 倍单置换靓号挖矿 | [简体中文](docs/account-id-design.zh-CN.md) · [English](docs/account-id-design.md) |
| **API 与二进制编码参考** | 全部 40 个 HTTP 接口、JWS / `COSE_Sign1` 鉴权与 RFC 8610 CBOR CDDL | [English](docs/api-reference.md) |

## 开源协议

本项目基于 [Apache-2.0](LICENSE) 开源许可发布。
签发机构标识：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` · DNS CAA：`0 issue "quantumtrust.network"`
