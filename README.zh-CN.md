<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="brand/wordmark-light.svg">
    <img alt="QuantumTrust Network" src="brand/wordmark-dark.svg" width="440">
  </picture>
</p>

# QuantumTrust Network (`QTN`)

**[English](README.md) | [简体中文](README.zh-CN.md)** · [官方网站 (`quantumtrust.network`)](https://quantumtrust.network) · [白皮书](docs/whitepaper.zh-CN.md) · [门限签名 ML-DSA-65](docs/threshold-mldsa65.zh-CN.md) · [PQ-vetKD](docs/pq-vetkd.zh-CN.md) · [MTC 证书](docs/merkle-tree-certificates.zh-CN.md) · [L1 默克尔树区块 (MTB)](docs/merkle-tree-blocks.zh-CN.md) · [可信时间与随机信标](docs/trusted-time-and-randomness-beacon.zh-CN.md) · [用户与开发者指南](docs/user-guide.zh-CN.md) · [协议蓝图](docs/blueprint.zh-CN.md) · [治理与权责](docs/governance-and-roles.zh-CN.md) · [API 参考](docs/api-reference.md)

**信任交给门限，而非单点密钥库。**（*Trust a quorum, not a key vault.*）
QuantumTrust Network 是开源的后量子证书颁发与机密密钥派生区块链原型，采用 Apache-2.0 许可证。

> [Simplex 门限协议](docs/threshold-protocol-21.zh-CN.md) 在测试网前活跃开发阶段需使用全新存储分区（公开测试网正式启动时，线上协议、存储 Schema 与签名金库版本号将统一重置为 `1`）。各委员会须先通过链上自测。请严格区分三个成熟度层级：*（1）* 单机 `--dev-single-host-direct-sign --dev` 开发网仿真（所有模拟器密钥均由本地 `genesis_seed` 派生）、*（2）* 独立多进程 `qtn-signer` 持份者（`--ceremony` / `--worker`，采用 `Argon2id` 加密金库与 `--passphrase-file`）与外置独立 `ML-DSA-44` 镜像共签服务、*（3）* 主网生产就绪（以前置外部独立密码学审计、多 ASN MPIC 与认证 FIPS 140-3 Level 3 HSM / CCADB 合规为门控）。

---

> 多机部署为 ICA 和根分别启动 `qtn-signer --driver --issuer-jobs`，单独运行 vetKD 与 StrongBeacon 驱动器。为每个持份者配置 `mpc_peers` 以启用直连采样。升级时需重新配置旧开发版金库。[签发任务和补池说明](docs/threshold-protocol-21.zh-CN.md#issuer-driver)列出输入与恢复步骤。MTC 可通过 [`--save-evidence` 和 `--evidence`](docs/merkle-tree-certificates.zh-CN.md) 导出并离线验证。

## 为什么需要 QuantumTrust？

今天互联网的数字信任面临两大核心隐患：
1. **量子破解倒计时**：现有的 RSA 与椭圆曲线（`P-256`）证书在量子计算面前不再安全——Chrome 已推出仅接受默克尔树证书的 [Chrome 抗量子根计划（`CQRP`）](https://googlechrome.github.io/chromerootprogram/cqrp/policy/)（不再将传统后量子 X.509 根纳入根库），并同步在 Chrome 根计划中推进 **`2027-03-15`** 自动化签发与纯 `serverAuth` 隔离要求。
2. **单点密钥库风险与树头权力集中**：虽然业界正通过 IETF PLANTS 默克尔树证书等标准化解后量子签名在传输层的握手开销，但传统 CA 与云端 KMS 仍将根签名权限与主解密密钥集中在单一机构的硬件密钥库（HSM Key Vault）中——当海量证书凝聚于同一棵默克尔树头时，单点失守或违规签发的全局风险反而更加集中。

**QuantumTrust Network（`QTN`）** 从底层同时解决这两个问题：

- **门限协同签发（`11-of-16` 法定多数，告别单点密钥库）** — 将符合 NIST 标准的 **`ML-DSA-65`（FIPS 204）** 后量子根密钥拆分为 16 个独立分片，必须满 11 个节点达成一致才能签发；每次签发、密钥轮换与吊销都封入可逐块重放审计的 PoS-BFT 区块链。
- **不足 `1 KB` 的 IETF PLANTS 标准证明与永久免费吊销** — 遵循 **`draft-ietf-plants-merkle-tree-certs`** 标准实现默克尔树证书（QTN PEN `56555` 下的 RFC 9925 无签名 CA 信任锚 `id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38` 及 C2SP `1.3.6.1.4.1.64829.2.2` `SEQUENCE OF IA5String` 日志前缀扩展、`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone 与 0 签名 Landmark-Relative 证书，以及 C2SP `0x06` `ML-DSA-44` `c2sp.org/signed-note` 检查点与高度 8 `8,192 B` `C2SP tlog-tiles` 静态瓦片），将后量子证书证明控制在 **`< 1 KB`**，Landmark 验签低于 `2 µs` 并采用 $O(\log R)$ 二分吊销查询。紧急吊销成本在发证时已预付（**恒为 `0 Gas`**），随时可立即免费吊销。
- **零改造兼容现有工具 + 单向后量子锁（`pq_lock`）** — 原生兼容标准 **RFC 8555 ACME v2** 客户端（如 Certbot、Caddy、Traefik、Kubernetes `cert-manager`）。支持先以传统 `ES256` 平滑接入，升级至 `ML-DSA-65` 后一键开启不可逆 `pq_lock`，永久关闭经典算法降级风险。
- **双轨并行信任根（今天即可用 + 面向浏览器合规）** — **Track B（主权原生根）** 无需等待浏览器排期，今天即可用于 AI Agent 跨网身份（`PQ-ICCSA`）、微服务 `mTLS`、加密工作台（`dMsg 端密`）与无托管机密密钥派生（`PQ-vetKD`）；**Track A（公共 WebPKI 根）** 从创世块起内置浏览器根库合规红线（`<= 100 天` 有效期、8 小时新鲜 `CAA`、动态 ARI）。
- **可持续的使用燃料模型（`QTN` → `Gas`）** — 质押 `QTN` 为网络提供安全担保，用户（或通过 ACME EAB 代付法币账单的云服务商）销毁 `QTN` 铸造不可炒作的单跳 **`Gas`** 服务积分（每笔销毁 `75%` 永久通缩，`25%` 平滑奖励服务节点）。

> **当前阶段声明 — 多主机公开测试网候选版（核心子系统、RFC-001/RFC-002、BFT 可信时钟 / 后量子随机信标与 RFC-004 L1 默克尔树区块 `MTB` 完工）**：本仓库现已交付单机持久化 Devnet 模拟器（`qtn-core --serve --dev-single-host-direct-sign --dev` + `qtn-cli`）、**Commonware 多主机 BFT 协议栈**（`crates/qtn-node`：独立 `qtn-validator`、`Argon2id` 加密隔离 `qtn-signer`、带长连接池与批量路由的无状态 `qtn-gateway`、**L1 默克尔树区块（`MTB`）** `1,024` 笔/块单遍三态 `MapSavepoint` + 锁外 Rayon 并行 `ChainAuthSnapshot` 预验签、全链路统一高度-8 RFC 9162 `L1HeaderTiledLog`、外科手术式后量子分离见证 + 24h `PrunableAuthArchive` 与永久 `LandmarkAnchorStore`、按 `sender` 哈希确定的主备静默去重 `CH_MEMPOOL_BATCH` 微批 + `CompactProposal` + `RoundRobin` 投票空窗期预构建 `PrebuiltNextProposal`、有界单调 BFT 物理时钟 + 无状态种子 `RANDAO`、高度 8 `C2SP mtc-tlog` `MtcTiledLogStore` 及拜占庭 + `storage::faulty` 混沌仿真器）、**Plonky3 `KoalaBear` 5 次扩域 + SIMD LogUp STARK 证明引擎**（`crates/qtn-zk`：罚没、换届重分享与双层非对称 43-of-64 `FinalityAggregateAir` 地标终局证明统一采用 58-query **`>= 131.8 bits` 无条件 Proven Johnson-Bound**，并配套 `MlDsaKoalaAir` 与仅争议按需触发的 `112 × 4,096` `VetKdExtractShareAir`）、**Module-MP12 真正离线 FO-IBE `PQ-vetKD` 与零偏置后量子随机信标**（`ValidatedMpk` `~30 µs` 0-STARK 纯离线加密、私有分布式 `SampleG` + 稠密三元 `RLWE-2048` 传输盲化 + 乐观路径 0-STARK 代数提取自检、`~34 µs` 可无限复用离线解密，支持 `AccountPrivate`、`VerifiedDomain`、`TimeLock`、`TimeLockUnixSec` 公共 UTC 时间锁，以及零偏置 `StrongBeacon` 与 `< 1 KB` 0 签名地标锚定原生 CBOR 随机信标 / 后量子可信时间戳 `/pki/tsa/timestamp` 证明），以及**统一主动安全位切片 MPC**（`crates/qtn-mpc` + `bitsliced_mpc.rs`：`vmull_p64`/`pclmulqdq` $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ DN07/BBCG+19/BGIN19 引擎、1-RTT 双向后量子 AEAD 流、完整 256-bit `EchoTranscriptHasher` 门禁、沉默节点 `ExcludeSilent` 自动隔离重试与零 `z` 泄露争议裁决）。**在完成外部独立密码学审计前，请勿将当前测试网前原型直接用于主网或托管真实资金**——独立第三方密码学审计、多网络视角（Multi-ASN）域名核验与认证 FIPS 140-3 Level 3 HSM / CCADB 合规仍是明确的主网上线前置门槛，详见 [RFC-001](docs/multi-node-architecture-rfc.zh-CN.md)、[白皮书 §10–11](docs/whitepaper.zh-CN.md) 与 [协议蓝图 §5](docs/blueprint.zh-CN.md)。

---

## 3 分钟快速体验

本机节点需要标准 Rust 编译环境（`cargo` / `rustc`）。

在 macOS 或 Linux 上做[门限协议轻量验收](docs/threshold-protocol-21.zh-CN.md#轻量验收)，单独运行 `python3 -B scripts/accept_threshold_light.py` 即可。请勿与下方的发布构建同时运行。全量测试、分布式 DKG 与跨机验收留给专用机器。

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

本机开发节点的示例在未指定信任锚时会返回 `UNPINNED` 并以非零状态退出。多节点账户证明支持 JSON 和 CBOR，可信验证者列表、WOTS 根与缓存地标的用法见[用户指南第 5.4 节](docs/user-guide.zh-CN.md#54-轻客户端账户证明)。

可选：运行 Profile P2 MPC 自检、可复现格密码/STARK 安全估算、独立 OpenSSL 4.1+ 证书链核验与 16 阶段 ACME v2 端到端实机测试（后两项需 `pip install "cryptography>=50.0"`）：

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --profile ci -p qtn-node --features simulation --bin qtn-signer -- --mpc-self-test    # 3-of-5 Profile P2 无发牌方 DKG + 离线 Nonce MPC + 私有拒绝判定自检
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
│   ├── qtn-zk/         # Plonky3 KoalaBear 5 次扩域 + SIMD LogUp STARK（MlDsaKoala、ReshareDeal/Acc、SignDispute、VetKdExtractShare、FinalityAggregate）
│   ├── qtn-core/       # 零拷贝 Overlay PoS-BFT 内核、Module-MP12 离线 PQ-vetKD、IETF PLANTS MTC 与 ACME/C2SP 网关
│   ├── qtn-mpc/        # 硬件 GF(2^128) + 1-RTT 后量子 AEAD + ESC daBit 可归责门限 ML-DSA-65 与 MP12 陷门 DKG/重分享
│   ├── qtn-node/       # Commonware Simplex ML-DSA-65 共识、混合后量子 P2P、四支柱 QtnStorageEngine + MtcTiledLogStore 与混沌仿真器
│   └── qtn-cli/        # 零外部运行时依赖 CLI（零 commonware-* 依赖：密钥、Gas、质押、PLANTS MTC 验签与离线 PQ-vetKD）
├── apps/web/           # https://quantumtrust.network 中英文零依赖静态官网
├── sdks/               # 多语言客户端与离线轻客户端校验 SDK 目录（规划中）
├── brand/              # 官方 SVG/PNG 标志、图标、OG 社交分享卡片与设计变量
├── scripts/            # 格密码/KoalaBear STARK 审计脚本、OpenSSL 4.1+ 校验器、实机 ACME/MTC/vetKD 与多节点集群 E2E
├── .github/workflows/  # CI、crates.io Trusted Publishing 与多平台二进制发布工作流
└── docs/               # 中英文白皮书、协议蓝图、RFC-001/RFC-002、多主体治理与开发者手册
```

| 子库 | 二进制产物 | 职责与核心特性 | 说明文档 |
| :--- | :--- | :--- | :--- |
| **`qtn-zk`** | — | Plonky3 31-bit `KoalaBear` 5 次扩域 + `Poseidon2KoalaBear<16>` + SIMD LogUp STARK 电路（`MlDsaKoalaAir`、`ReshareDealAir`、`ReshareAccAir`、`SignDisputeAir`、`112 × 4,096` `VetKdExtractShareAir`、43-of-64 `FinalityAggregateAir`、扁平 STARK 证明信封）与确定性 FIPS 203 `ML-KEM-768` 分发 | [README](crates/qtn-zk/README.md) |
| **`qtn-core`** | `qtn-core` | E-RoT PoS-BFT 主权账本内核（零全表拷贝 `OverlayMap` / `CertRegistryOverlay`、区块三根承诺）、`AccountId`、Passkey `COSE_Sign1`、纯 BME `Gas`、门限 `ML-DSA-65` CA、Module-MP12 离线 FO-IBE `PQ-vetKD`、IETF PLANTS 双轨 MTC、外置独立镜像共签服务与 ACME/C2SP HTTP 网关 | [README](crates/qtn-core/README.md) |
| **`qtn-mpc`** | — | 硬件加速可归责纯 Rust MPC：`vmull_p64` / `_mm_clmulepi64_si128` `GF(2^128)` SPDZ MAC 与 128 路位切片比较器、1-RTT 双向 `ML-KEM-768 + ML-DSA-65` `ChaCha20-Poly1305` 持久流 + `EchoTranscriptHasher`、ESC `daBit`、无偏 20-bit FIPS 204 16 槽预签名包（整包 `~97%` 命中率）、`ExcludeSilent` 沉默隔离重试及 Module-MP12 陷门 DKG/重分享 | [README](crates/qtn-mpc/README.md) |
| **`qtn-node`** | `qtn-validator`、`qtn-signer`、`qtn-gateway` | 多主机 Commonware `simplex` 共识（`ML-DSA-65`、`Rayon` 并行、`1,024` 笔/块单遍 `MapSavepoint` + `CH_MEMPOOL_BATCH` 主备去重微批 + `CompactProposal`）、混合后量子 `X25519 + ML-KEM-768 + ML-DSA-65` P2P、四支柱 `QtnStorageEngine`（`QMDB Current` + 统一高度-8 RFC 9162 `L1HeaderTiledLog` + 高度 8 `C2SP mtc-tlog` `MtcTiledLogStore` + `ColdCanonicalArchive` / 24h `PrunableAuthArchive` / `LandmarkAnchorStore`）、128 B `fixed::Journal` 签名 WAL、独立 `MtcMirrorCosignerNode` 与拜占庭 + `storage::faulty` 混沌仿真器 | [README](crates/qtn-node/README.md) 可选的 [WOTS 配置](docs/multi-node-architecture-rfc.zh-CN.md) 由创世投票确认。 |
| **`qtn-cli`** | `qtn-cli` | 零外部运行时依赖命令行工具（严格零 `commonware-*` 依赖），支持密钥生成、并行靓号 `AccountId` 挖矿、`COSE_Sign1` 交易、`PQ-ICCSA`、带时钟 12 步 PLANTS `mtc-verify`、后量子随机信标 `beacon` 与 TSA 时间戳验真、离线 Module-MP12 `PQ-vetKD`（`keygen-tpk`/`encrypt`/`extract-key`/`recover-key`/`decrypt`/`derive`/`timelock-encrypt`/`timelock-decrypt`）与轻客户端证明校验 | [README](crates/qtn-cli/README.md) |

验证者使用 [`--mtc-trust`](docs/merkle-tree-certificates.zh-CN.md) 固定每条轨道的检查点密钥。网关支持带有 [三层终局认证](docs/merkle-tree-blocks.zh-CN.md) 的账户和状态证明。

---

## 文档导航

| 文档名称 | 适合读者与核心内容 | 阅读链接 |
| :--- | :--- | :--- |
| **项目白皮书（Whitepaper）** | 整体愿景、五大设计原则、双根架构、代币经济与四阶段主网路线图 | [简体中文](docs/whitepaper.zh-CN.md) · [English](docs/whitepaper.md) |
| **门限签名 `ML-DSA-65` 指南** | 面向普通读者：无发牌方 DKG、16 槽离线预处理、密态拒绝采样与可追责换届 | [简体中文](docs/threshold-mldsa65.zh-CN.md) · [English](docs/threshold-mldsa65.md) |
| **`PQ-vetKD` 密钥派生指南** | 面向普通读者：`~30 µs` 纯离线身份加密、盲化提取、时间锁与代数自检 | [简体中文](docs/pq-vetkd.zh-CN.md) · [English](docs/pq-vetkd.md) |
| **`MTC` 默克尔树证书指南** | 面向普通读者：不足 `1 KB` 的 IETF PLANTS 证明、双形态签发与 `C2SP` 静态瓦片 | [简体中文](docs/merkle-tree-certificates.zh-CN.md) · [English](docs/merkle-tree-certificates.md) |
| **L1 默克尔树区块（`MTB`）指南** | 面向普通读者：后量子分离见证、`1,024` 笔/块紧凑提案、`< 1 KB` 零签名地标证明与高度-8 `C2SP` 历史瓦片 | [简体中文](docs/merkle-tree-blocks.zh-CN.md) · [English](docs/merkle-tree-blocks.md) |
| **可信时间与后量子随机信标指南** | 面向普通读者：BFT 有界单调物理时钟、`FastBeacon` + 零偏置 `StrongBeacon`、公共 UTC 时间锁、时间戳幂等重试与时钟监控 | [简体中文](docs/trusted-time-and-randomness-beacon.zh-CN.md) · [English](docs/trusted-time-and-randomness-beacon.md) |
| **用户与开发者指南** | 节点部署、HTTPS 反向代理、ACME v2 自动续期、`qtn-cli` 与 Track B 实战 | [简体中文](docs/user-guide.zh-CN.md) · [English](docs/user-guide.md) |
| **协议、密码学与经济蓝图** | 格密码参数安全估算、三根状态承诺、纯 BME 整数公式与信任边界说明 | [简体中文](docs/blueprint.zh-CN.md) · [English](docs/blueprint.md) |
| **多节点架构与轮换 RFC（RFC-001）** | Commonware 多机 BFT、Plonky3 可追责 ZK-VSR 轮换与 Profile P2 离线 MPC 规范 | [简体中文](docs/multi-node-architecture-rfc.zh-CN.md) · [English](docs/multi-node-architecture-rfc.md) |
| **Simplex 门限协议** | 订单、授权、证明校验、恢复与发布条件 | [简体中文](docs/threshold-protocol-21.zh-CN.md) · [English](docs/threshold-protocol-21.md) |
| **零包袱存储引擎重构 RFC（RFC-002）** | 四支柱 `QMDB Current`（`p64k` + `mmb::Family`）、`ColdCanonicalArchive` + 24h `PrunableAuthArchive` + `LandmarkAnchorStore`、高度-8 RFC 9162 `L1HeaderTiledLog`、投机 `MerkleizedBatch` 与 128 B `fixed::Journal` WAL | [简体中文](docs/storage-architecture-rfc.zh-CN.md) · [English](docs/storage-architecture-rfc.md) |
| **生态治理与多主体权责规范** | 基金会、验证者、门限签名商、代付商与订户等九大主体权责与法律衔接 | [简体中文](docs/governance-and-roles.zh-CN.md) · [English](docs/governance-and-roles.md) |
| **统一 `AccountId` 设计规范** | 16 字节 / 22 字符 Base64URL 双射编码、开户 PoP 与 15 倍单置换靓号挖矿 | [简体中文](docs/account-id-design.zh-CN.md) · [English](docs/account-id-design.md) |
| **API 与二进制编码参考** | 全部 49 个网关 HTTP 接口（及 7 个 Simplex 门限接口）、JWS / `COSE_Sign1` 鉴权与 RFC 8610 CBOR CDDL | [English](docs/api-reference.md) |

## 开源协议

本项目基于 [Apache-2.0](LICENSE) 开源许可发布。
签发机构标识：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` · DNS CAA：`0 issue "quantumtrust.network"`
