# `MTC` 默克尔树证书技术指南：不到 `1 KB` 的抗量子 HTTPS 证书（通俗读本）

> **语言**: [English](merkle-tree-certificates.md) | 简体中文 · **关联文档**: [技术白皮书](whitepaper.zh-CN.md) · [门限签名 ML-DSA-65 指南](threshold-mldsa65.zh-CN.md) · [PQ-vetKD 指南](pq-vetkd.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [存储架构 RFC-002](storage-architecture-rfc.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md)

本文面向前端/后端工程师、运维架构师与普通技术读者，通俗讲解 **MTC（Merkle Tree Certificates，默克尔树证书）**：为什么传统 X.509 证书一旦换成抗量子算法就会让网页握手体积暴涨数倍，以及 QuantumTrust Network 如何遵循 **IETF PLANTS 标准**（`draft-ietf-plants-merkle-tree-certs`）与 **`C2SP tlog-tiles`**，把抗量子证书证明压缩到 **不足 `1 KB`**、验签耗时压到 **不足 `2 微秒`**。

---

## 1. 现实危机：传统 X.509 遇上后量子算法的“握手体积爆炸”

今天你每次在浏览器里打开一个 `https://` 网页，服务器在建立 TLS 加密连接的第一步都要发给你一串数字签名：

1. 网站自己的**公钥** + **中间签发 CA 的签名**；
2. **中间签发 CA 的公钥** + **根 CA 的签名**；
3. 通常还要附带 **2 到 3 个证书透明度（`CT`）日志的签名时间戳（`SCT`）**，向浏览器证明这张证书已经公开备案、不是暗箱签发的假证书。

在传统椭圆曲线 `ECDSA` 时代，一个签名只有 `64 字节`、公钥只有 `32–65 字节`，整套证书链加起来才 **`3–4 KB`**，刚好能塞进 TCP / QUIC 协议的首个初始拥塞窗口（约 `14 KB`）里，一次往返就能瞬间打开网页。

**可一旦升级到 NIST 抗量子签名标准 `ML-DSA-65`，麻烦来了**：

- 一把 `ML-DSA-65` 公钥高达 **`1,952 字节`**（膨胀约 30 倍）；
- 一个 `ML-DSA-65` 签名高达 **`3,309 字节`**（膨胀约 50 倍）；
- 如果沿用“叶证书 + 中间 CA + 多个 CT 签名”的老路，单次 TLS 握手发送的证书数据会瞬间暴涨到 **`15–25 KB`**！这直接撑爆了 TCP 初始窗口，导致移动弱网下多出额外网络往返（RTT）、UDP/QUIC 分片丢包，甚至被老旧防火墙直接掐断连接。

正是为了跨过这道“体积悬崖”，**Google Chrome 抗量子根计划（`CQRP`）**明确规定：**公网抗量子根库只接收默克尔树证书（`MTC`），不再接纳传统多级签名链形态的后量子 X.509 证书**。

---

## 2. MTC 的核心巧思：用“一棵共享哈希树”替代“逐张盖章”

默克尔树证书（`MTC`）提出了一个极其漂亮的问题：

> *“既然现代浏览器本来就会定期同步公开透明日志，为什么还要让 CA 在每一张网站证书上都单独盖一个 `3,309 字节` 的大印章？”*

MTC 把“逐张盖章”彻底改造成了**“集中入树、共享树根、只带路径”**：

1. **证书作为叶子追加进树**：当 `example.com` 通过自动化多视角域名核验（`dACME`）后，CA 不再单独给它生成一枚 3.3 KB 的签名，而是把它的核心身份记录（`MTCLogEntry`：域名列表、网站公钥、起止有效期 `[not_before, not_after]`、序列号）作为一片新叶子，追加进一棵**只增不删的二叉 SHA-256 默克尔树**。
2. **周期性共签“地标树根”（Landmark / Checkpoint）**：每隔固定周期，CA 共签者与**至少 2 家完全独立的外部镜像共签机构（Mirror Cosigners）**各自核对这棵树确实只做了合法追加、没有分叉作弊，然后共同在子树根上盖章（生成检查点 / 地标 **Landmark**）。浏览器和操作系统通过后台更新预先同步这些只有几十字节的地标树根哈希。
3. **握手只带 `< 1 KB` 的哈希路径**：当用户访问 `example.com` 时，服务器发出的 X.509 证书里**包含 `0` 个非对称密码签名**！它的签名字段（`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`）里只装着从自己这片叶子通向地标树根的一串 **32 字节 SHA-256 兄弟节点哈希**：
   - 窗口内有 `1,000` 张证书：$10 \times 32\text{ B} = 320\text{ 字节}$
   - 窗口内有 `1,000,000` 张证书：$20 \times 32\text{ B} = 640\text{ 字节}$
   - 哪怕树里装了**十亿张**证书，证明体积依然**不到 `1 KB`**（实测 `~300–812 字节`）！
4. **验签快如闪电（`< 2 µs`）**：浏览器拿到证书后，只需算十几二十次 SHA-256 哈希，核对结果等于本地已知的地标树根即可——在现代 CPU 上耗时仅 **`~1.69 微秒`**，比校验一串格密码签名快出两个数量级！

```mermaid
flowchart TB
    subgraph Tree["只增不删的高度-8 瓦片化 SHA-256 默克尔树"]
        R["Landmark 地标子树根\n(由 CA + >=2 家独立镜像机构共签，浏览器后台预同步)"]
        N0["中间节点哈希"] --- N1["兄弟子树哈希 (32 B)"]
        L0["其他域名证书"] --- L1["example.com\n(MTCLogEntry 叶子)"]
        R --- N0
        R --- N1
        N0 --- L0
        N0 --- L1
    end

    L1 -->|"仅携带路径 [Hash(左邻), 兄弟哈希]\n(~300-812 字节，0 个公钥签名！)"| TLS["TLS 1.3 极速握手\n验签仅需 ~1.69 微秒"]
```

---

## 3. 两种签发形态无缝衔接：秒级立即可用 vs. 零签名极致瘦身

很多工程师看到这里会马上追问：*“如果地标（Landmark）是周期性推进的，我刚扩容一台新服务器申请证书，难道要干等下一个地标发布才能上线提供 HTTPS 服务吗？”*

**完全不用等。** QuantumTrust 严格按照 IETF PLANTS 规范，在标准 **RFC 8555 ACME v2** 流程上同时提供两种互补证书形态：

| 证书形态 | ACME 获取方式 | 证明字段（`id-alg-mtcProof`）里装了什么 | 体积与验签耗时 | 适用时机 |
| :--- | :--- | :--- | :--- | :--- |
| **1. Standalone MTC（独立自包含证书）** | 订单 `finalize` 完成后访问 `GET /acme/cert/{id}` **秒级立即返回**（`200 OK`），响应头附带 `Link: <.../acme/cert/{id}/landmark>; rel="acme-optional-alternate"` | 通向当前最新树头的默克尔路径 **+** `CA + >= 2` 家独立镜像共签者在 `"subtree/v1\n\0"` 上的 `ML-DSA` 共签 | 完整 DER 约 `10.3–12.3 KB`（依然显著小于传统后量子多级签名链 + SCT！） | **第 0 秒即刻上线**：新业务启动无需等待任何地标周期 |
| **2. Landmark-Relative MTC（0 签名地标相对证书）** | 后台轮询 `GET /acme/cert/{id}/landmark`：地标未覆盖前返回 `202 Accepted` + `Retry-After`；一旦地标推进覆盖该叶子，立即返回 `200 OK` PEM | **0 个签名！** 仅含覆盖目标叶子的左或右子树区间 `[start, end)` + 若干个 32 字节 SHA-256 兄弟哈希 | 证明仅 **`~300–812 B`（`< 1 KB`）** · 完整证书 DER **`~2.4 KB`** · 验签 **`~1.69 µs`** | **稳态极致性能**：ACME 客户端拿到 `200 OK` 后在后台热替换，享受亚千字节极速握手 |

---

## 4. QuantumTrust 的四大工程架构亮点

### 4.1 双轨物理隔离（`Track A` 公网 Web vs. `Track B` 企业与智能体）

浏览器根证书计划有一条铁律：受公网浏览器无条件信任的网站 HTTPS 证书树（纯 `serverAuth`），绝不允许混入企业内部 mTLS 客户端证书或自定义 URI 身份。QuantumTrust 在 IANA 私营企业号（`PEN`）`56555` 下实施了**物理双树与独立信任锚 ID 隔离**（CA ID 为 `56555.<track>`，日志 ID 为 `56555.<track>.0.<log_number>`；另注：`1.3.6.1.4.1.64829.2.2` 是 C2SP `mtc-tlog` 规范定义的日志前缀 X.509 扩展 OID）：

| 轨道 | 信任锚前缀（`TrustAnchorId`） | 日志代际号 `log_number` | 允许签发的业务与 ACME Profile | 独立镜像共签门禁 |
| :--- | :--- | :--- | :--- | :--- |
| **`Track A`** *（公网 Web HTTPS 专轨）* | `56555.1`（日志 `56555.1.0.<log_number>`） | `1 ..= 32,768`（`0x0001..=0x8000`） | 纯 `id-kp-serverAuth` 公网域名/IP 证书（`mtcServer` 45 天、`mtcShortlived` 7 天；硬上限 47 天） | **严格失败关闭（Fail-Closed）**：必须凑齐 `CA + >= 2` 家独立外部镜像共签，缺一不可 |
| **`Track B`** *（企业 mTLS 与智能体专轨）* | `56555.2`（日志 `56555.2.0.<log_number>`） | `32,769 ..= 65,535`（`0x8001..=0xFFFF`） | `clientAuth` 双向认证、微服务网格、自主 AI 智能体 URI SAN 身份 | 遵循 Track B 治理策略，与公网浏览器根信任锚物理隔离 |

同时，每张 MTC 证书都拥有**确定性编码的 64 位序列号**：
$$\text{serial} = (\text{log\_number} \ll 48) \;\mid\; \text{leaf\_index} \quad (\ge 2^{48})$$
任何验证器一眼看到序列号，就能直接拆出它属于哪一代日志（`log_number`）以及树上的第几号叶子（`leaf_index`），不存在任何碰撞或歧义。

### 4.2 原生适配全球 CDN 的静态瓦片架构（`C2SP tlog-tiles`）

如果全网几十亿客户端都去戳验证节点的动态数据库查证明，任何 RPC 集群都会被冲垮。`MtcTiledLogStore`（`crates/qtn-node/src/mtc_tiled_store.rs`）把整棵默克尔树切成了**高度为 8 的固定大小不可变静态文件瓦片**（每块满瓦片含 $256 \times 32\text{ B} = 8{,}192\text{ 字节}$）：

- 通过标准 `C2SP tlog-tiles` 静态路径对外暴露：
  - `/mtc/{track}/{log_no}/checkpoint`（标准 `c2sp.org/signed-note` 签名文本）
  - `/mtc/{track}/{log_no}/landmarks`
  - `/mtc/{track}/{log_no}/tile/{level}/{index...}`（永久强缓存 `Cache-Control: public, max-age=31536000, immutable`）
  - `/mtc/{track}/{log_no}/tile/entries/{index...}`
- 任何普通对象存储（S3 / R2）、Nginx 或静态 CDN 都能以接近零成本镜像全网证书透明树。
- **多机磁盘瓦片持久化与 `O(Δ)` 零拷贝回滚**：在多机 `qtn-validator` 节点中，内存链以 `frontier_only` 模式运行（内存仅保留 `O(log N)` 前沿哈希），完整叶子条目与高度-8 瓦片全部直落 `QtnStorageEngine.mtc_tiles`（`MtcTiledLogStore`），配合投机批 `O(Δ)` 回滚与多机显式检查点发布接口（`POST /rpc/mtc/{track}/publish-checkpoint`）。

验证者发布检查点前，运营者需用 `qtn-validator --mtc-trust FILE` 为每条轨道指定本地可信 JSON 文件。文件包含 `track`（`track-a` 或 `track-b`）、`caDerHex`（CA 证书 DER 的十六进制编码）和与 `cosigners.json` 同格式的 `mirrorCosigners` 数组。请通过独立渠道核实这些密钥和机构归属。未配置的轨道拒绝外部发布。晋升地标时，CA 和各见证者必须对同一个日志、树大小和根签名。按去除首尾空白并转为小写的机构名去重，A 轨至少两家，B 轨至少一家。

发布检查点时，验证者根据前后树大小重算覆盖区间，分别核验整树和每个非空覆盖子树的 CA 与独立镜像会签。各组签名按共签者 ID 严格升序排列。覆盖子树的签名时间戳为零，空区间不得附签名。整树见证时间与 CA 时间最多相差 300 秒。

- **按代退休**。Track A 最长 47 天，Track B 最长 90 天。旧代次在 `now_unix > max_not_after_unix` 后才可退休。先持久化退休区间并移出服务目录，再后台删除，重启时重试。清理成本取决于目录和文件数量。历史日志有独立的保留周期。正常投机回滚按增量处理，磁盘截断仍需按瓦片流式扫描保留前缀。

### 4.3 RFC 9925 无签名 MTC CA 信任锚

因为在 MTC 体系中，密码学信任直接来自共签检查点与 TLS 握手协商的 `TrustAnchorId`（`draft-ietf-tls-trust-anchor-ids`），`GET /pki/mtc/{track}/ca.pem` 输出严格遵循 **RFC 9925** 的无签名 MTC CA 锚证书（携带 `id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38` 与符合 `c2sp.org/mtc-tlog` 的 ASN.1 `SEQUENCE OF IA5String` 日志前缀发现扩展 `1.3.6.1.4.1.64829.2.2`）。

---

## 5. 带时钟锚定的 12 步离线验证与永久免费（`0 Gas`）紧急吊销

如果一个验证器只算哈希路径、不看系统时间与吊销状态，就会把“曾经入树但已过期或已被黑客盗用吊销”的旧证书误判为合法。

QuantumTrust 的离线验证器（`crates/qtn-core/src/mtc_plants/verify.rs` 中的 `verify_mtc_certificate` 及命令行 `qtn-cli mtc-verify`）强制执行**绑定真实时钟的 12 步闭环核验**：

1. 校验 X.509v3 内外层算法标识一致为 `id-alg-mtcProof`（`1.3.6.1.5.5.7.6.67`），并核对 Track A / Track B 的 EKU 与 SAN 合规边界；
2. 校验当前真实时间 `not_before <= validation_unix_secs <= not_after` 且总有效期未超标；
3. 校验由 CA 签名的吊销与退役状态源（`GET /pki/mtc/{track}/cosigners.json`，签名域 `"QTN-MTC-REVOCATION-STATUS-V3\n\0"`），强制要求该状态源处于新鲜有效窗口内（`status_issued_at <= validation_unix_secs <= status_expires_at`）；
4. 对有序区间列表 `revokedSerials`（`RevokedSerialRange`）和 `retiredSerialRanges` 执行 $O(\log R)$ 二分查找，命中已吊销或已退役代际立即拒绝；
5. 直接从待验 X.509 `TBS` 证书正文中确定性重建 `MTCLogEntry` 叶子字节（确保证书上的每一个字段都无法篡改）；
6. 沿默克尔兄弟哈希重算子树根，并校验：
   - **0 签名地标模式**：计算出的根与本地钉住的可信 Landmark `(0, end, root_hash)` 逐字节完全相等；或
   - **Standalone 自包含模式**：通过 `CA Cosigner` **加** `>= 2` 家不同可信镜像共签机构的标准 `ML-DSA-44` 签名（单签名 `2,420 B`，对齐 `c2sp.org/mtc-tlog` 与 Chrome CQRP，采用 C2SP `0x06` `signed-note` 4 字节公钥绑定 `key_id = SHA-256(name || "\n" || 0x06 || pk)[..4]` 并校验镜像见证时间戳与吊销有效窗）在 `"subtree/v1\n\0"` 上的独立验签。

针对完全断网环境，`qtn-cli mtc-verify` 还支持直接传入本地 `--checkpoint-file`、`--landmarks-file` 与 `--revocation-status` 文件，在零 HTTP 请求下执行同等严格的信任钉扎与新鲜度检查。

**紧急吊销永久 `0 Gas`**：私钥泄露后的紧急吊销属于全网公共安全基础设施，绝不应因运维人员账户里没钱买代币而被卡住。`POST /acme/revoke-cert` 在协议层永久免收 `Gas`，吊销一经确认即同步写入签名吊销源，并自动将 RFC 9773 ACME 续期信息（`GET /acme/renewal-info/{certID}`）标记为 `replaced: true`，驱动自动化运维客户端在数分钟内完成无感换证。

---

## 6. 本地一分钟动手体验与代码地图

你可以在本地启动开发节点，亲手体验“通过标准 ACME v2 签发抗量子 MTC 证书 $\rightarrow$ 查看 `C2SP` 签名检查点 $\rightarrow$ 运行 12 步离线严格核验”的完整流程：

```bash
# 1. 在终端 1 启动本地单机开发节点（默认监听 127.0.0.1:18880）
cargo run --release -p qtn-core -- --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-dev

# 2. 在终端 2 运行实机 ACME v2 + PLANTS MTC 签发与 Landmark 升级测试套件
#    （也可将任意标准 RFC 8555 ACME v2 客户端指向 http://127.0.0.1:18880/acme/directory）
python3 -B scripts/e2e_acme_client.py

# 3. 拉取 Track A 的 RFC 9925 无签名 MTC CA、共签/吊销源与标准 C2SP 检查点
cargo run --release -p qtn-cli -- mtc tree-head
cargo run --release -p qtn-cli -- mtc ca --track track-a --out /tmp/track_a_ca.pem
cargo run --release -p qtn-cli -- mtc cosigners --track track-a --out /tmp/track_a_cosigners.json
cargo run --release -p qtn-cli -- mtc checkpoint --track track-a --log 1
cargo run --release -p qtn-cli -- mtc landmarks --track track-a --log 1

# 4. 用该网关已签发的证书导出验证材料。CA 和镜像公钥需事先独立核对。
qtn-cli mtc-verify --cert issued.pem --ca /tmp/track_a_ca.pem \
  --cosigners /tmp/track_a_cosigners.json --save-evidence /tmp/issued.json
qtn-cli mtc-verify --cert issued.pem --ca /tmp/track_a_ca.pem \
  --cosigners /tmp/track_a_cosigners.json --evidence /tmp/issued.json \
  --url http://127.0.0.1:1
```

`--evidence` 全程离线，仍校验签名、当前时间与撤销状态的新鲜度。材料过期后须重新导出。Standalone 只需要撤销状态，Landmark 还保存同代签名检查点及目标区间的一致性证明。原始 `mtc landmarks --out` 保存 C2SP 文本，`--landmarks-file` 读取带证明的 JSON。双轨缺省日志号为 1 和 32769，轮换后用 `--log` 指定代次。

多机部署由日志运营方收集镜像签名并调用验证节点的发布接口。需要同步分配地标时加 `?landmark=1`。若返回 `CHECKPOINT_COMMITTED_LANDMARK_PENDING`，检查点已提交，重投相同请求即可补办。部署时核对 ACME 端与瓦片端的轨道、代次、树大小及根。

### 核心代码模块地图

| 代码路径 | 职责说明 |
| :--- | :--- |
| [`crates/qtn-core/src/mtc_plants/`](../crates/qtn-core/src/mtc_plants/) | IETF PLANTS 核心实现：`TrustAnchorId`、`MTCLogEntry`、RFC 9925 无签名 CA 构造器、Standalone 与 Landmark-Relative `id-alg-mtcProof` X.509 编码器、高度-8 瓦片树算法以及 12 步离线验证器 `verify.rs` |
| [`crates/qtn-node/src/mtc_tiled_store.rs`](../crates/qtn-node/src/mtc_tiled_store.rs) | 持久化双轨 `C2SP tlog-tiles` 存储引擎（`8,192 B` 不可变瓦片）、`MtcDualTrackFrontier` 投机承诺、多代际日志轮换与 后台退役目录清理 |
| [`crates/qtn-core/src/acme_server.rs`](../crates/qtn-core/src/acme_server.rs) | 标准 RFC 8555 ACME v2 网关路由、`202 -> 200` `/acme/cert/{id}/landmark` 升级轮询、`/mtc/{track}/{log_no}/*` 静态瓦片服务与 CA 签名 `cosigners.json` 吊销状态源 |

---

## 7. 当前原型边界与主网入根前置条件

QuantumTrust 清晰区分“仓库内已交付的协议代码能力”与“进入公网主流浏览器根库所需的外部生态合规门禁”（当前项目处于活跃开发阶段，线上协议、存储 Schema 与签名密钥库等内部版本号将在公开测试网启动时统一重置为 `1`）：

1. **跨机构独立第三方镜像共签运营**：在本地开发网与单机模拟器中，镜像共签密钥由本地进程模拟以便跑通端到端测试；在公开测试网与主网上，Track A 的 Mirror Cosigners 必须由**法律实体、机房网络与运维权限完全独立的外部第三方机构**运营，先独立拉取瓦片验证追加一致性证明后再签署 `"subtree/v1\n\0"`。
2. **主流浏览器 TLS `trust_anchors` 握手互通联调**：随着 Chromium、BoringSSL 与 Rustls 对 `draft-ietf-plants-merkle-tree-certs` 及 `draft-ietf-tls-trust-anchor-ids` 标准草案的持续跟进，与上游浏览器真实 TLS 握手的跨实现互通测试将持续推进。
3. **硬件 HSM 托管与浏览器根库合规审计**：Track A 公网根证书上线前须完成 FIPS 140-3 Level 3 认证硬件加密机（HSM）托管、WebTrust / ETSI 国际 CA 审计，并正式通过 Chrome 抗量子根计划（`CQRP`）/ CCADB 入根审核。
