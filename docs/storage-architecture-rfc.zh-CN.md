# RFC-002：基于 Commonware `QMDB Current`、`MMB` 与 `Archive` 的零历史包袱存储引擎重构规范

**[English](storage-architecture-rfc.md) | [简体中文](storage-architecture-rfc.zh-CN.md)** · [RFC-001 多节点架构](multi-node-architecture-rfc.zh-CN.md) · [白皮书](whitepaper.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [API 参考](api-reference.md)

- **状态**：已全量落地实施（PR-1 ~ PR-4 及 `RFC-004` L1 默克尔树区块 `L1HeaderTiledLog` 与冷热分层 `ColdCanonicalArchive` / `PrunableAuthArchive` / `LandmarkAnchorStore` 全部完成并通过确定性 `storage::faulty` 页撕裂测试）
- **适用基线**：`qtn-core` / `qtn-node`（基于 `commonware-*`；公开测试网启动时存储与密钥库内部版本号将统一重置为 `1`）
- **核心模块**：`crates/qtn-core/src/state_delta.rs`、`crates/qtn-core/src/mtc_plants/`、`crates/qtn-node/src/mtc_tiled_store.rs`、`crates/qtn-node/src/storage_engine.rs`、`crates/qtn-node/src/consensus_node.rs`、`crates/qtn-node/src/validator_rpc.rs`、`crates/qtn-node/src/signer_vault.rs`

## 1. 背景与重构目标

在早期多主机原型中，`QtnQmdbMmrStore` 已跑通基于 `commonware-storage` 的落盘与冷启动闭环，但存在六项结构性瓶颈：

1. **每块 $O(|\text{State}|)$ 全量重写放大**：每次提交区块遍历全链状态表重复写入 `QMDB`，且未按周期调用 `prune` 回收已失效日志段。
2. **`4 MiB` 单键值硬上限停机隐患**：单键 `snapshot_checkpoint_key` 与 `ct_leaf_index_key` 随账户与证书规模线性膨胀，超过上限即导致节点停机。
3. **缺乏当前活跃性与不存在性证明，且内存双树冗余**：`qmdb::any` 无法直接证明证书当前仍处于 `Active` 或身份 URI 当前未被注册（`Exclusion`），同时 `qtn-core` 在内存中重复维护全量重算的 `merkle.rs`（`accounts_root`）与每叶子展开 256 层的 `SparseMerklePkiTree`。
4. **状态树被大体积区块归档污染**：包含完整 `QtnSimplexBlock` 与 `~142 KB`（`43-of-64 ML-DSA-65`）终局聚合证书的记录混入状态树，既拖慢状态哈希，又需额外维护 `simplex_digest -> height` 二级索引。
5. **未启用 `MMB` 右深折叠与多核并行策略**：固定使用 `mmr::Family`（`ForwardFold`）与单线程 `Sequential`，未利用 Commonware 的 `mmb::Family`（`BackwardFold`）与 `Rayon` 多核并行策略。
6. **跨引擎崩溃窗口错位与裸文本 WAL 脱离混沌仿真**：多组件独立刷盘缺乏统一权威提交点，`qtn-signer` 使用 `std::fs::OpenOptions` 裸文本 WAL，无法接入 `deterministic::Runner` 的 `storage::faulty` 半页撕裂压测。

本规范采用 **Clean-Slate 零历史包袱一步到位架构**：解耦四支柱存储引擎、切换增量 `StateDelta` 驱动、升级 `qmdb::current` + `mmb::Family`（三根承诺）、打通 `Strategy` 多核泛化，并建立跨四支柱与 L2 Nonce WAL 的严格断电恢复协议。

## 2. 四支柱存储拓扑架构（4-Pillar Storage Topology）

`QtnStorageEngine<E, S>` 同时对运行时上下文 `E: commonware_storage::Context + Spawner + Supervisor` 与并行策略 `S: commonware_parallel::Strategy` 泛型化（生产进程 `qtn-validator` 注入 `commonware_parallel::Rayon`，确定性混沌仿真器 `chaos_sim` 注入 `commonware_parallel::Sequential`）。

```mermaid
flowchart TB
    Exec["QuantumTrustChain::prepare_simplex_block"] -->|"增量 StateDelta + 投机批次"| Engine["QtnStorageEngine<E, S>"]

    subgraph Pillars["Commonware 四支柱持久化层"]
        direction TB
        P1["Pillar 1: 高度-8 RFC 9162 L1HeaderTiledLog + FixedJournal & 双轨 MtcTiledLogStore + Journal (ct_mmb_root)"]
        P2["Pillar 2: ColdCanonicalArchive (StoredCanonicalBlock) + 24h PrunableAuthArchive + 永久 LandmarkAnchorStore"]
        P3["Pillar 3: QtnStateDb (qmdb::current::ordered::variable::partitioned::p64k over mmb::Family)"]
        P4["Pillar 4: HeadMeta (metadata::Metadata 双 Blob 乒乓 + CRC32)"]
    end

    Engine -->|"Step 1 & 2: 追加区块头哈希与新增 CT 叶并 sync"| P1
    Engine -->|"Step 3: 按 height + simplex_digest 双索引落盘区块与终局证书并 sync"| P2
    Engine -->|"Step 4: 应用投机 MerkleizedBatch + WalCommitMeta 并 commit (★ 权威提交点)"| P3
    Engine -->|"Step 5: 乒乓更新 CommitAnchor 镜像并按 sync_boundary 周期 prune + db.sync()"| P4
```

### 2.1 四大持久化组件职责划分

| 支柱组件 | Commonware 具体类型 | 承载数据 | 核心读写与证明特征 |
| :--- | :--- | :--- | :--- |
| **`QtnStateDb`** | `qmdb::current::ordered::variable::partitioned::p64k::Db<mmb::Family, E, FixedBytes<32>, Vec<u8>, Sha256, EightCap, 32, S>` | 全部活跃可变账本状态（17 个 `QTN-STATE-V8` 命名空间） | 纯追加日志 + `32 B`（256-bit，嫁接高度 `h = 8`）活跃位图嫁接；`65,536` 分区（`P = 2`，约 3,300 万键内联无溢写）；单根 `QtnStateDb::root()` 同时产出 `KeyValueProof` 与 `ExclusionProof`。 |
| **`ColdCanonicalArchive` + `PrunableAuthArchive`** | `archive::prunable::Archive` / `archive::immutable::Archive`（`zstd` 级别 `3`）+ 永久追加式 `LandmarkAnchorStore`（`journal::contiguous::variable::Journal`；`HeadMeta` `META_PREFIX_LANDMARK = 4` 仅保存热窗口裁剪水位） | `ColdCanonicalArchive` 存放外科手术式后量子分离见证后的紧凑 `StoredCanonicalBlock`（体积缩减 `92–96%`）；`PrunableAuthArchive` 仅保留最近 24 小时热窗口（`AUTH_HOT_RETENTION_BLOCKS = 43,200`）内的 `MlDsa65Certificate` 与 `DetachedWitnessBundle`；永久 `L1LandmarkRecord`（58-query `Stark` 或 `QuorumCert`）锚定冷追块与 `< 1 KB` 0 签名地标证明 | 零 Compaction 写放大，按 `height` 与 `simplex_digest` 双索引并受 Window-A 可见性屏障保护；落后超 24 小时的节点通过 `BatchFinalityAuth::LandmarkAnchored` + 无见证 `replay_canonical_block` 无死锁追平。 |
| **`L1HeaderTiledLog`（`parent_header_log_root`）** | 高度-8（`8,192 B` 不可变瓦片）RFC 9162 `L1HeaderTiledLog` + `journal::contiguous::fixed::Journal<E, FixedBytes<32>>`（彻底取代原 `BlockMmb`） | 按高度递增的 32 字节终局区块头叶哈希 `mtc_leaf_hash(b"QTN-L1-HDR|" \|\| SimplexHeader.simplex_digest())`（`leaf_idx = H - 1`） | 单树大一统：跨代祖先终局证明（`< 1.1 KB` `SimplexAncestryProof`）、`< 1 KB` 0 签名地标证明、`/chain/tlog/tile/*` 静态瓦片与 `qtn-cli` 离线校验（`< 2 µs`，严格零 `commonware-*` 依赖）共享同一套纯 SHA-256 RFC 9162 代码。 |
| **`MtcTiledLogStore`（`ct_mmb_root`）** | 高度-8（`8,192 B` 不可变瓦片）`C2SP mtc-tlog` 双轨日志存储 + `journal::contiguous::variable::Journal<E, Vec<u8>>`（按 `leaf_ordinal` 定序） | 按块内执行顺序追加的 `AppendedMtcEntry`（`Track A log 1..=32768` 与 `Track B log 32769..=65535` 规范 `MTCLogEntry` 流） | 投机期 `3,104 B` `Copy` `MtcDualTrackFrontier` 实现单机网关与 Simplex 共识 `ct_mmb_root` 逐比特统一；原生提供 `AnchoredMtcInclusionProof`、`C2SP tlog-tiles` 静态瓦片服务与按代退休、后台删除目录。 |
| **`HeadMeta`** | `metadata::Metadata<E, U64, Vec<u8>>` | `U64(0, 0)` `GenesisStaticAnchor`（含 `ica_transcript_pk_sha256`）、`U64(1, 0)` `CommitAnchor` 镜像、`U64(2, 0)` 创世 Simplex 摘要与 `PersistedEngineMtcAux`（多代际 MTC 检查点、地标、轮换与已裁剪退役区间快照） | Left/Right 双 Blob 乒乓覆写 + `CRC32` 校验。 |

`GET /chain/tlog/landmarks` 默认返回最近 8 个地标，按 ID 升序排列。使用 `?after=0` 从头读取，每页最多 8 条。下一页的 `after` 取上一页的最后一个 ID，空页表示结束。CLI 自动翻页。

`HeadMeta` 在 `U64(3,0)` 读取旧版单值锚点。新写入超过 1 MiB 时，该键保存 `MAUX` 和大端 32 位总长度，分块从 `U64(3,1)` 开始，每块最多 1 MiB，总计最多 64 MiB，同步时一并清除多余旧块。恢复先把 MTC 日志物理尾部截至已提交序号，再从锚点重放后缀。核对两轨叶数与根后才更新共同标记。每代 `append.wal` 按帧读取。密钥库元数据 `U64(0,6)` 保存待链上确认的加密补池快照，签名转录可选键 8 保存 epoch 门限。

### 2.2 已退役的旧结构与三根区块头收敛

- 彻底删除 `crates/qtn-core/src/merkle.rs`（旧 `accounts_root`）以及 `storage_engine.rs` 中的 `snapshot_checkpoint_key`、`ct_leaf_index_key`、`simplex_digest_key`、`block_body_key`、`archived_ct_keys`。
- 物理删除 `crates/qtn-core/src/smt_ct.rs` 与 `crates/qtn-core/src/mtc_cqrp.rs`，将原 256 层稀疏默克尔树全面切换为 `crates/qtn-core/src/mtc_plants/`（`draft-ietf-plants-merkle-tree-certs`）、零全表拷贝 `OverlayMap` / `CertRegistryOverlay` 与高度-8（`8,192 B` 不可变瓦片）`C2SP mtc-tlog` 双轨 `MtcTiledLogStore`。
- 区块头升级为 `QTN-BLOCK-STATE-ROOT-V8|`，直接承诺 `(state_root, block_mmb_root, ct_mmb_root)` 三大根；`qtn-cli` 保持零 `commonware-*` 依赖。

## 3. `QtnStateDb` 17 命名空间规范与 `p64k` 分区均衡

所有键统一采用 **域分离 SHA-256 摘要 `FixedBytes<32>`**：`Sha256("QTN-STATE-V8|<NS>|" || canonical_id)`，前两字节在 `0x0000..=0xFFFF`（`65,536` 分区）均匀分布，可在 Commonware 每分区 `512` 键溢写阈值内内联容纳约 `3,300` 万键；同时值编码携带标签与规范键原像，支持 `QtnStateDb::stream_range(..)` 无损流式反序列化与防原像串改校验。

| 逻辑域标签 (`<NS>`) | 键原像 (`canonical_id`) | 值结构 | 轻客户端证明语义 |
| :--- | :--- | :--- | :--- |
| `GLOBAL` | 空串 `b""` | 大小有界的 `GlobalEconomicsState`（高度、时间戳、供应量、销毁/罚没累计、双层 `GasRateState`、`EmissionEmaState`、奖励舍入余数） | 以每块 $O(1)$ 写开销证明全网实时经济学状态与动态汇率 |
| `ACCT` | `AccountId`（`16 B`） | `PasskeyAccountState` | `KeyValueProof` 证明账户余额/质押/Gas/凭证；`ExclusionProof` 证明账户未注册 |
| `DELEG` | `delegator (16B) \|\| validator (16B)` | `u64`（归零时执行 `delete`） | 证明特定委托份额或无委托 |
| `RVOTE` | `validator_account (16B)` | `u64`（归零或移除时 `delete`） | 证明验证者当前 `r_reserve` 底价选票 |
| `CERT` | `cert_smt_key(issuer_ski, serial_be)`（`32 B`） | `PersistedCertState { owner, record, revocation_date }` | 单键统一证书状态与归属：`KeyValueProof` 证明当前 `Active` 或 `Revoked`；`ExclusionProof` 证明序列号从未签发 |
| `IDENT` | `uri.as_bytes()` | `IdentityRegistration` | 证明身份 URI 当前绑定状态或未注册 |
| `DACME` | `attestation_digest`（`32 B`） | `u64`（`expires_at_height`，到期即物理 `delete`） | 防单次 `dACME` 凭据重放并自动回收活跃集 |
| `SIGNER` | `AccountId`（`16 B`） | `L2SignerRegistration` | 证明 L2 门限签名者认证公钥与 `ML-KEM-768` 公钥 |
| `COMM` | `[slot_tag]`（`1 B`：`Root` / `Ica` / `VetKd`） | `CommitteeEpochState` | 证明三大门限委员会当前 Epoch 成员与 Poseidon2 份额承诺 |
| `VK` | `0x01 ‖ K` | `MasterBudget` | 可选的 K₀ 额度投影，与 GLOBAL 计数及在途订单核对。 |
| `SLASH` | `tag (1B) \|\| bundle_id (8B) \|\| slot_idx (4B) \|\| culprit (16B)` | `[1u8]` | 防同一欺诈证据重复裁决罚没 |
| `REWARD` | `AccountId`（`16 B`） | `PendingAccountRewards { validator_uqtn, signer_uqtn }`（均归零时 `delete`） | 证明账户待领取验证者/L2 签名者质押奖励 |
| `SYSCALL` | `call_id`（`8 B` 大端） | `PendingThresholdSyscall`（完成后 `delete`） | 证明进行中的终局后门限签名 / `PQ-vetKD` 系统调用 |
| `RECEIPT` | `call_id`（`8 B` 大端） | `SyscallReceipt` | 证明已落盘的异步门限签名 / `PQ-vetKD` 回执 |
| `SYSOP` | `seq`（`8 B` 大端） | `SystemOp`（打包入块后 `delete`） | 持久化排队待封块的网关系统操作 |
| `THIST` | 记录 ID（`32 B`） | `0x0f` + `Record` | 保留委员会、决定和罚没证据 |
| `BBUF` | `round (8B 大端) \|\| validator (16B)` | `0x10` + `BeaconSeedCommitmentRecord`（`StrongBeacon` 轮次揭盲结算同块立即 `delete`） | 提交轮次、贡献者、高度和规范密文的 SHA3-256 摘要（结算后支持 `ExclusionProof` 验证零状态膨胀） |
| `BEACON` | 子前缀 + `round (8B)` / `unlock_secs (8B)` / `digest (32B)` / `height ÷ 32 (8B)` | `0x11` + `BeaconNamespaceEntry`（`StrongBeaconRecord` / `PublicTimelockKeyRecord` 含 `29,568 B` 22-bit 紧凑私钥 / `TimestampAnchorRecord` / `DacmeCheckpoint`） | 保存 StrongBeacon 轮次输出、已归档公共 UTC 时间锁密钥、后量子 TSA 时间戳锚点和有期限的 dACME 抽样检查点 |

在线验证者校验分离的种子见证，并保留密文至结算。重启时从热归档恢复未结算密文，逐项核对 QMDB 承诺。裁剪边界避开进行中的轮次。经认证的冷回放从最终化结算块头读取输出及有序罚没名单，并复核冻结种子根、密钥摘要、贡献者数量和账本根。公共 UTC 密钥永久保存在 `BEACON`。dACME 每 32 个高度在 `BEACON` 下独立保存一个抽样检查点，记录区间首个已最终化块的高度、两层信标和候选节点编号。所有见证池都保留覆盖 14,400 块有效期的检查点，最多 451 个。最后一个可用签发高度过期后，通过 `StateDelta` 删除整个区间的检查点。

## 4. 增量 `StateDelta` 与投机 `MerkleizedBatch` 共识流水线

1. **两阶段执行与投机预备（`Automaton::propose` / `Automaton::verify` / `FinalizedBatch`）**：
   - `QuantumTrustChain::prepare_simplex_block` 通过 $O(|\text{BlockMutations}|)$ 写穿 `DirtyStateTracker` 执行交易与 `SystemOp`（零块前状态全量克隆），生成精确增量 `StateDelta`，并按执行顺序保留同块内多次 CT 变更（如同块签发+吊销双叶子）。
   - `QtnStorageEngine::prepare_speculative_block` 在已提交 `QtnStateDb` 头（或未落盘父分叉投机批次 `parent_batch.new_batch()`）上写入 `StateDelta::to_kv_writes()` 与确定性 `WalCommitMeta`，单次并行 `merkleize` 直接产出精确的 `(state_root, block_mmb_root, ct_mmb_root)` 注入区块头；验块失败或弃块时立即经 `SpeculativeDiscard` 释放未封批次。
   - `FinalizedBatch` 补齐在触发级联前通过 `preverify_ready_children_of` 对已缓冲的子块完成投机预验证，且存储模式禁止静默回退至 standalone `None` 承诺。
2. **零重算终局提交（`Reporter::report`）**：
   - 收到 `Simplex` 终局证书后，`commit_block` 直接应用已缓存的 `MerkleizedBatch`（零二次执行、零二次 Merkle 哈希），自动淘汰同高度或更低高度的分叉兄弟投机批次。

## 5. 五步原子提交序列与 Window A / B / C 崩溃对齐恢复

### 5.1 五步有序刷盘与权威提交点

1. 在修改日志前核对 CT 根和同高度残留的冷热归档记录。提交任务直接从已验证区块移出见证，只编码一次冷区块。
2. 将 Simplex 摘要追加到全局区块头日志，将 MTC 条目顺序写入 `mtc_journal`。节点托管模式依靠该日志恢复尾部，在封口、轮换和发布检查点时保存双轨快照。独立网关继续同步自己的 `append.wal`。
3. 写入冷区块与热鉴权记录。并发同步区块头日志、发生变化的 MTC 日志和归档。所有同步成功后才能继续。
4. 提交包含 `WalCommitMeta` 的 `QtnStateDb` 批次。这是区块的权威持久化点。
5. 每 16 块、提交队列空闲或正常关闭时同步 `HeadMeta`。按 `prune_interval_blocks` 裁剪并执行 `db.sync()`。封口、检查点和维护仍可产生额外的同步写入。

每封口 256 个区块头，节点原子替换 `l1_headers/frontier.cbor` 和高层未满瓦片的 `frontier.tails`。启动时先用高层尾部重算峰值，再核对 `HeadMeta` 对应高度的根，最后按 QMDB 的提交叶数补齐日志。提示文件丢失、超前或损坏时从头重放。若完整重放也无法匹配已提交根，节点会拒绝启动。

### 5.2 冷启动崩溃对齐矩阵

| 崩溃窗口 | 磁盘特征 | `QtnStorageEngine::open` 与 `commit_block` 确定性恢复动作 |
| :--- | :--- | :--- |
| **Window A** | QMDB 提交前中断，任一归档可能领先 | 日志截断到已提交叶数。重试时对比冷区块、终局摘要、见证和证书。冲突返回 `WINDOW_A_ARCHIVE_MISMATCH` 或 `WINDOW_A_HOT_AUTH_MISMATCH`，不推进高度。 |
| **Window B** | QMDB 已提交而 `HeadMeta` 落后 | 按已提交序号重放 MTC 日志后缀，从 `WalCommitMeta` 和该高度的归档恢复提交锚点并同步。 |
| **Window C**（Step 5 `prune` 中途崩溃） | 日志剪枝水位已推进，旧段文件删除中断 | Commonware `authenticated::Journal::init` 自动续扫清理中断删除的残留 Blob。 |

## 6. L2 `qtn-signer` 定长帧 Nonce WAL 与双 Blob 加密密钥库

`crates/qtn-node/src/signer_vault.rs`（`IsolatedSignerVault<E>` / `SignerVault<E>`）全面迁入 Commonware 存储抽象：
- **128 字节 WAL 帧**采用大端序。字节 0–3 为帧版本号（公开测试网启动时重置为 `1`）、类型、密钥槽和标志。字节 4–31 为届次、主编号、子操作号、16 槽累积位图（`qtn_zk::threshold::SLOTS = 16`）和 4 个保留字节。字节 32–127 为密钥标识、请求摘要和绑定摘要。页校验另计。释放前执行追加与同步，同步失败停用密钥库。重启核验持久化高水位并烧掉未完成的预留。详见[Simplex 门限协议](threshold-protocol-21.zh-CN.md)。门限历史在内存中使用共享树节点的有序映射，导入时从认证记录重建到期索引。Metadata 分开加密存放最多 32 包 nonce 和 1,024 批投递种子。工作接口核验投诉签名后仅揭示指定收件人的种子。经验证的检查点清理过期记录。换届原子替换经校验的 ML-KEM 密钥对并清除旧记录。备份擦除仍需独立处理。Simplex 门限协议的加密密钥库键 11 保存 DKG 上下文，日志类型 11–16 分别记录自测投票、尝试投票、离线启动、预处理、创世联署和仅发送者的批次推进。在线库存保存在内存，重启作废。密钥库键 (0,3–5) 保存加密旧份额、待决轮换编号和日志最高届次。前缀 19 保存认证后的分配期限。关闭时回收剩余槽位，投诉材料按独立期限处理。
- **双 Blob 乒乓加密密钥库**：`ChaCha20-Poly1305` + 内存困难型 RFC 9106 `Argon2id`（`64 MiB`, `t = 3`, `p = 1`）加密的密钥库密文（通过 `0600` 权限 `--passphrase-file` 或 `--passphrase-stdin` 解锁；公开测试网启动时密钥库格式版本号将重置为 `1`）存入位于 `0700` 权限 `--vault-dir`（Unix）下的 `Metadata<E, U64, Vec<u8>>`；`IsolatedSignerVault::create` 拒绝覆盖已存在密钥库（`VAULT_ALREADY_EXISTS`），`rotate_epoch` 保证轮换并 `Zeroize` 旧份额具备断电原子性，且存储写故障时优雅中毒（`SIGNER_VAULT_POISONED`）而不 panic。
- 现役和暂存届的 nonce 库存独立存放在 `nonce_stock` 分区。WAL 同步后在内存中移除已消费槽，重启先重放日志再使用库存。元数据同步时更新日志水位，可检测低于该水位的截断，无法发现仅回滚水位之后记录的情形。`dispute_seeds` 分区使用 17 字节键，包含批次标签、完整届次和包编号。每个信封认证完整头摘要和投递路径。未过期的种子跨届保留。vetKD 以完整会话编号索引并核验完整决策摘要。旧开发版密钥库需重新配置。
- `VetKdSession` 的 `sub_slot` 保存主密钥全局使用序号，`bitmap` 保存届内真实槽号。两者独立防重放。密钥库先同步 WAL，再解密 `vetkd_slots` 中的目标记录。旧布局的 49 字节键包含前缀、届次、槽号和扰动承诺，公开掩码偏移量参与 AEAD 认证。静态密钥库缓存本届 Schur 因子份额和有序叶子摘要，NTT 缓存只在内存中存在。返回份额前同步保存交付路径与决定、差值、交互记录、输出摘要。重启从日志和绑定恢复占用状态。已派生槽至少保留到尝试截止高度再加 1,800 块挑战期和 300 块响应期。未交付槽按已认证的分配进度和尝试有效期清理。已退休届的密钥会擦除，换届前须处理仍在争议期的交付。
- 导入多钥时，49 字节键依次包含类型、两个大端 64 位坐标和完整的 32 字节 K。类型 43–47 分别标识槽、份额头、交付绑定、退役墓碑和分配进度。元数据的 32 MiB 解码上限适用于单个值。各主钥共用一条 WAL，按 `(K, session_id)` 计数并防止重放。旧会话使用独立命名空间。
- 槽和份额头使用届内密钥。绑定和分配进度使用独立的持久密钥。检查点按各 `(K, epoch)` 首次确认的分配前缀清理未绑定槽，须严格超过尝试有效期。超过 `retain_through` 才能在同一次同步中移除交付绑定和对应槽。核验外部退役决定后，按 K 检查各届保留期，清理所有届次的记录并写入墓碑。WAL 中的消费记录仍然有效。多钥跨届交接暂未开放，退役只承诺逻辑删除。

验证者在打开存储前检查目录标记。标记绑定版本、存储格式、创世摘要和节点公钥。非空目录缺少标记或标记不匹配时拒绝启动。请保留原目录。

## 7. 可验证 RPC 路由与生产调优参数

`qtn-validator` 暴露 `--page-cache-mb <MB>`（默认 `256`，即 `16 KiB × 16,384` 页 SLRU 共享缓存）、`--archive-mode`（永久保留全历史 `ImmutableArchive`）与 `--threads <N>`（`commonware_parallel::Rayon` 线程池与 `QtnStateDb` `init_concurrency`），并在 `validator_rpc.rs` 提供 **自验证锚定证明载荷**（`proof_format: "qmdb-current-v8"`，同步携带 `anchor_height`、`block_summary`、`certified_digest_hex`、`certificate_hex` 与 `simplex_block_cbor_hex`；无状态 `qtn-gateway` 经 `/chain/*` 自动故障转移代理）：

- `GET /rpc/account/{id}/proof`（网关：`/chain/account/{id}/proof`）：返回自验证账户 `QtnStateDb` `KeyValueProof`（存在时附解码账户状态）或 `ExclusionProof`（未注册）。
- `GET /rpc/cert/{smt_key_hex}/proof`（网关：`/chain/cert/{smt_key_hex}/proof`）：返回自验证证书 `KeyValueProof`（直接证明当前为 `active` 或 `revoked`）或 `ExclusionProof`（证明 `never_issued`）。
- `GET /rpc/state/proof/{state_key_hex}`（网关：`/chain/state/proof/{state_key_hex}`）：任意 32 字节 `QTN-STATE-V8` 状态键的通用存在/不存在自验证证明。
- `GET /rpc/randomness/{latest,{height},round/{round}}`（网关：`/chain/randomness/*`）：自验证后量子 `drand` 级随机信标载荷（经 `NS_GLOBAL` 锚定的实时 `FastBeacon` 与经 `NS_BEACON` 锚定的零偏置 `StrongBeaconRecord`）。
- `GET /rpc/timelock/utc/{unlock_unix_secs}`（网关：`/chain/timelock/utc/{unlock_unix_secs}`）：受 BFT 物理时钟门控的公共 UTC 时间锁密钥查询（到点前返回 `425 Too Early` + `Retry-After`；`PublicTimelockKeyRecord` 归档入 `NS_BEACON` 后返回 `200 OK` + `Cache-Control: public, max-age=31536000, immutable`）。
- `GET /rpc/mmb/block/{leaf_idx}/proof`（网关：`/chain/mmb/block/{leaf_idx}/proof`）：自验证区块头 `BlockMmb`（`BackwardFold`）包含证明（对任意历史块 `leaf_idx + 1 < anchor_height`，使用 `historical_proof` 直接锚定至终局头块已签名承诺的 `block_mmb_root`）。
- `GET /rpc/mmb/ct/{track}/{leaf_idx}/proof`（网关：`/chain/mmb/ct/{track}/{leaf_idx}/proof`）：自验证按轨 `AnchoredMtcInclusionProof`（RFC 9162 / IETF PLANTS §4.4 子树包含证明 + 姊妹轨道树头 + `historical_generations_digest`），直接锚定校验终局区块头的 `ct_mmb_root`；同时 `GET /rpc/mtc/{track}/{log_no}/*`（网关：`/mtc/{track}/{log_no}/*`）提供 `c2sp.org/signed-note` 检查点、地标、一致性证明与 `8,192 B` 不可变瓦片（区分 `immutable` 与 `no-store` `Cache-Control` 响应头）。
