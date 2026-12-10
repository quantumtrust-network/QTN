# RFC-002：基于 Commonware `QMDB Current`、`MMB` 与 `Archive` 的零历史包袱存储引擎重构规范

**[English](storage-architecture-rfc.md) | [简体中文](storage-architecture-rfc.zh-CN.md)** · [RFC-001 多节点架构](multi-node-architecture-rfc.zh-CN.md) · [白皮书](whitepaper.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [API 参考](api-reference.md)

- **状态**：已全量落地实施（PR-1 ~ PR-4 全部完成并通过确定性 `storage::faulty` 页撕裂测试）
- **适用基线**：`qtn-core` / `qtn-node` `v0.5.0`（`STORAGE_SCHEMA_VERSION = 11`，基于 `commonware-* = "2026.11.0"`）
- **核心模块**：`crates/qtn-core/src/state_delta.rs`、`crates/qtn-core/src/smt_ct.rs`、`crates/qtn-node/src/storage_engine.rs`、`crates/qtn-node/src/consensus_node.rs`、`crates/qtn-node/src/validator_rpc.rs`、`crates/qtn-node/src/signer_vault.rs`

## 1. 背景与重构目标

在早期多主机原型中，`QtnQmdbMmrStore` 已跑通基于 `commonware-storage` 的落盘与冷启动闭环，但存在六项结构性瓶颈：

1. **每块 $O(|\text{State}|)$ 全量重写放大**：每次提交区块遍历全链状态表重复写入 `QMDB`，且未按周期调用 `prune` 回收已失效日志段。
2. **`4 MiB` 单键值硬上限停机隐患**：单键 `snapshot_checkpoint_key` 与 `ct_leaf_index_key` 随账户与证书规模线性膨胀，超过上限即导致节点停机。
3. **缺乏当前活跃性与不存在性证明，且内存双树冗余**：`qmdb::any` 无法直接证明证书当前仍处于 `Active` 或身份 URI 当前未被注册（`Exclusion`），同时 `qtn-core` 在内存中重复维护全量重算的 `merkle.rs`（`accounts_root`）与每叶子展开 256 层的 `SparseMerklePkiTree`。
4. **状态树被大体积区块归档污染**：包含完整 `QtnSimplexBlock` 与 `~142 KB`（`43-of-64 ML-DSA-65`）终局聚合证书的记录混入状态树，既拖慢状态哈希，又需额外维护 `simplex_digest -> height` 二级索引。
5. **未启用 `MMB` 右深折叠与多核并行策略**：固定使用 `mmr::Family`（`ForwardFold`）与单线程 `Sequential`，未利用 Commonware `2026.11.0` 的 `mmb::Family`（`BackwardFold`）与 `Rayon` 多核并行策略。
6. **跨引擎崩溃窗口错位与裸文本 WAL 脱离混沌仿真**：多组件独立刷盘缺乏统一权威提交点，`qtn-signer` 使用 `std::fs::OpenOptions` 裸文本 WAL，无法接入 `deterministic::Runner` 的 `storage::faulty` 半页撕裂压测。

本规范采用 **Clean-Slate 零历史包袱一步到位架构**：解耦四支柱存储引擎、切换增量 `StateDelta` 驱动、升级 `qmdb::current` + `mmb::Family`（`V8` 三根承诺）、打通 `Strategy` 多核泛化，并建立跨四支柱与 L2 Nonce WAL 的严格断电恢复协议。

## 2. 四支柱存储拓扑架构（4-Pillar Storage Topology）

`QtnStorageEngine<E, S>` 同时对运行时上下文 `E: commonware_storage::Context + Spawner + Supervisor` 与并行策略 `S: commonware_parallel::Strategy` 泛型化（生产进程 `qtn-validator` 注入 `commonware_parallel::Rayon`，确定性混沌仿真器 `chaos_sim` 注入 `commonware_parallel::Sequential`）。

```mermaid
flowchart TB
    Exec["QuantumTrustChain::prepare_simplex_block"] -->|"增量 StateDelta + 投机批次"| Engine["QtnStorageEngine<E, S>"]

    subgraph Pillars["Commonware 2026.11.0 四支柱持久化层"]
        direction TB
        P1["Pillar 1: BlockMmb & CtMmb (mmb::full::Mmb + BackwardFold)"]
        P2["Pillar 2: BlockArchive (archive::prunable / immutable + zstd level 3)"]
        P3["Pillar 3: QtnStateDb (qmdb::current::ordered::variable::partitioned::p256 over mmb::Family)"]
        P4["Pillar 4: HeadMeta (metadata::Metadata 双 Blob 乒乓 + CRC32)"]
    end

    Engine -->|"Step 1 & 2: 追加区块头哈希与新增 CT 叶并 sync"| P1
    Engine -->|"Step 3: 按 height + simplex_digest 双索引落盘区块与终局证书并 sync"| P2
    Engine -->|"Step 4: 应用投机 MerkleizedBatch + WalCommitMeta 并 commit (★ 权威提交点)"| P3
    Engine -->|"Step 5: 乒乓更新 CommitAnchor 镜像并按 sync_boundary 周期 prune"| P4
```

### 2.1 四大持久化组件职责划分

| 支柱组件 | Commonware `2026.11.0` 具体类型 | 承载数据 | 核心读写与证明特征 |
| :--- | :--- | :--- | :--- |
| **`QtnStateDb`** | `qmdb::current::ordered::variable::partitioned::p256::Db<mmb::Family, E, FixedBytes<32>, Vec<u8>, Sha256, EightCap, 32, S>` | 全部活跃可变账本状态（10 个 `QTN-STATE-V8` 命名空间） | 纯追加日志 + `32 B`（256-bit，嫁接高度 `h = 8`）活跃位图嫁接；单根 `QtnStateDb::root()` 同时产出 `KeyValueProof` 与 `ExclusionProof`。 |
| **`BlockArchive`** | 验证节点：`archive::prunable::Archive<EightCap, E, FixedBytes<32>, StoredBlockRecord>`（28 天窗口 `1,209,600` 块）；归档节点：`archive::immutable::Archive<...>`（`--archive-mode`） | 不可变历史区块归档（`FinalizedBlockSummary` + 完整 `QtnSimplexBlock` + `MlDsa65Certificate`） | 零 Compaction 写放大，`zstd` 级别 `3` 压缩；原生支持 `Identifier::Index(height)` 与 `Identifier::Key(&simplex_digest)` 单跳查询及 `next_gap` / `missing_items` 缺口发现。 |
| **`BlockMmb`** | `mmb::full::Mmb<E, Sha256Digest, S>`（`StandardHasher::<Sha256>::new(Bagging::BackwardFold)`） | 按高度递增的 32 字节区块 `header_hash`（`leaf_idx = H - 1`） | 提供任意历史区块头的简洁 `MMB` 包含证明，右深折叠显著缩短近期活跃区块路径。 |
| **`CtMmb`** | `mmb::full::Mmb<E, Sha256Digest, S>`（`StandardHasher::<Sha256>::new(Bagging::BackwardFold)`） | 按块内执行顺序追加的 `CtCertRecord::canonical_bytes()` 透明日志流 | 面向滚动透明窗口，原生支持 `inactive_peaks` 旧峰折叠验证。 |
| **`HeadMeta`** | `metadata::Metadata<E, U64, Vec<u8>>` | `U64(0, 0)` 一次性创世锚点 `GenesisStaticAnchor` 与 `U64(1, 0)` 跨支柱进度镜像 `CommitAnchor` | Left/Right 双 Blob 乒乓覆写 + `CRC32` 校验，单次原子页写低于 `4 KiB`。 |

### 2.2 已退役的旧结构与 `V8` 区块头收敛

- 彻底删除 `crates/qtn-core/src/merkle.rs`（旧 `V7 accounts_root`）以及 `storage_engine.rs` 中的 `snapshot_checkpoint_key`、`ct_leaf_index_key`、`simplex_digest_key`、`block_body_key`、`archived_ct_keys`。
- 将 `crates/qtn-core/src/smt_ct.rs` 中的 256 层展开节点表重构为路径压缩二进制 Patricia 基数树（`PatriciaNode`，总节点数 $\le 2N - 1$），保持 `root()` 与 `CompressedSmtProof` 位级兼容。
- 区块头升级为 `QTN-BLOCK-STATE-ROOT-V8|`，直接承诺 `(state_root, block_mmb_root, ct_mmb_root)` 三大根；`qtn-cli` 保持零 `commonware-*` 依赖。

## 3. `QtnStateDb` 10 命名空间规范与 `p256` 分区均衡

所有键统一采用 **域分离 SHA-256 摘要 `FixedBytes<32>`**：`Sha256("QTN-STATE-V8|<NS>|" || canonical_id)`，首字节在 `0x00..=0xFF` 均匀分布以避免 `p256` 分区倾斜；同时值编码携带标签与规范键原像，支持 `QtnStateDb::stream_range(..)` 无损流式反序列化与防原像串改校验。

| 逻辑域标签 (`<NS>`) | 键原像 (`canonical_id`) | 值结构 | 轻客户端证明语义 |
| :--- | :--- | :--- | :--- |
| `GLOBAL` | 空串 `b""` | `GlobalEconomicsState`（高度、时间戳、供应量、销毁/罚没累计、双层 `GasRateState`、`EmissionEmaState`、`StakingRewardLedger` 等） | 证明全网实时经济学状态与动态汇率 |
| `ACCT` | `AccountId`（`16 B`） | `PasskeyAccountState` | `KeyValueProof` 证明账户余额/质押/Gas/凭证；`ExclusionProof` 证明账户未注册 |
| `DELEG` | `delegator (16B) \|\| validator (16B)` | `u64`（归零时执行 `delete`） | 证明特定委托份额或无委托 |
| `RVOTE` | `validator_account (16B)` | `u64`（归零或移除时 `delete`） | 证明验证者当前 `r_reserve` 底价选票 |
| `CERT` | `cert_smt_key(issuer_ski, serial_be)`（`32 B`） | `PersistedCertState { owner, record, revocation_date }` | 单键统一证书状态与归属：`KeyValueProof` 证明当前 `Active` 或 `Revoked`；`ExclusionProof` 证明序列号从未签发 |
| `IDENT` | `uri.as_bytes()` | `IdentityRegistration` | 证明身份 URI 当前绑定状态或未注册 |
| `DACME` | `attestation_digest`（`32 B`） | `u64`（`expires_at_height`，到期即物理 `delete`） | 防单次 `dACME` 凭据重放并自动回收活跃集 |
| `SIGNER` | `AccountId`（`16 B`） | `L2SignerRegistration` | 证明 L2 门限签名者认证公钥与 `ML-KEM-768` 公钥 |
| `COMM` | `[slot_tag]`（`1 B`：`Root` / `Ica` / `VetKd`） | `CommitteeEpochState` | 证明三大门限委员会当前 Epoch 成员与 Poseidon2 份额承诺 |
| `SLASH` | `tag (1B) \|\| bundle_id (8B) \|\| slot_idx (4B) \|\| culprit (16B)` | `[1u8]` | 防同一欺诈证据重复裁决罚没 |

## 4. 增量 `StateDelta` 与投机 `MerkleizedBatch` 共识流水线

1. **两阶段执行与投机预备（`Automaton::propose` / `Automaton::verify`）**：
   - `QuantumTrustChain::prepare_simplex_block` 执行交易与 `SystemOp`，通过写穿脏集收集精确 `StateDelta`。
   - `QtnStorageEngine::prepare_speculative_block` 在已提交 `QtnStateDb` 头（或未落盘父分叉投机批次 `parent_batch.new_batch()`）上写入 `StateDelta::to_kv_writes()` 与确定性 `WalCommitMeta`，单次并行 `merkleize` 直接产出精确的 `(state_root, block_mmb_root, ct_mmb_root)` 注入区块头并完成注册。
2. **零重算终局提交（`Reporter::report`）**：
   - 收到 `Simplex` 终局证书后，`commit_block` 直接应用已缓存的 `MerkleizedBatch`（零二次执行、零二次 Merkle 哈希），自动淘汰同高度或更低高度的分叉兄弟投机批次。

## 5. 五步原子提交序列与 Window A / B / C 崩溃对齐恢复

### 5.1 五步有序刷盘与权威提交点

1. **`BlockMmb` 刷盘**：追加本块 `header_hash`（`leaf_idx = H - 1`）并 `sync().await`。
2. **`CtMmb` 刷盘**：若 `delta.appended_ct_records` 非空，追加 `canonical_bytes()` 并 `sync().await`。
3. **`BlockArchive` 刷盘**：以 `(height, FixedBytes<32>(simplex_digest))` 双索引写入 `StoredBlockRecord` 并 `sync().await`。
4. **`QtnStateDb` 提交（★ 唯一权威 WAL 提交点）**：应用携带 `WalCommitMeta { height, block_mmb_leaves, ct_mmb_leaves, ct_mmb_root }` 的 `MerkleizedBatch` 并执行 `commit().await`。一旦此步完成，高度 $H$ 永久生效。
5. **`HeadMeta` 镜像与安全边界剪枝**：更新 `HeadMeta` 中的 `CommitAnchor` 并 `sync().await`；每隔 `prune_interval_blocks`（生产默认 `1,024` 块）调用 `db.prune(db.sync_boundary()).await`（严格遵守 `mmb::Family` 延迟合并结算上界）及 `prunable_archive.prune(H - retention_blocks).await`。

### 5.2 冷启动崩溃对齐矩阵

| 崩溃窗口 | 磁盘特征 | `QtnStorageEngine::open` 确定性恢复动作 |
| :--- | :--- | :--- |
| **Window A**（Step 1–3 间崩溃，未达 Step 4） | `QtnStateDb` 仍停在 $H-1$，`BlockMmb` / `CtMmb` 已多出未提交叶子 | 以 `QtnStateDb::get_metadata()` 为权威，通过 `Mmb::init_at_most(..., MmbLocation::new(wal_meta.*_mmb_leaves))` 自动截断超出 $H-1$ 的未提交尾部叶子。 |
| **Window B**（Step 4 已落盘，Step 5 `HeadMeta::sync` 前崩溃） | `QtnStateDb`、`BlockArchive`、`BlockMmb`、`CtMmb` 均已在 $H$，仅 `HeadMeta` 滞后在 $H-1$ | 从 `WalCommitMeta(H)` 与 `BlockArchive::get(Index(H))` 重建完整 `CommitAnchor(H)` 并前滚 `HeadMeta::sync`，**零数据回退**。 |
| **Window C**（Step 5 `prune` 中途崩溃） | 日志剪枝水位已推进，旧段文件删除中断 | Commonware `2026.11.0` `authenticated::Journal::init` 自动续扫清理中断删除的残留 Blob。 |

## 6. L2 `qtn-signer` 定长帧 Nonce WAL 与双 Blob 加密金库

`crates/qtn-node/src/signer_vault.rs`（`IsolatedSignerVault<E>` / `SignerVault<E>`）全面迁入 Commonware 存储抽象：
- **29 字节定长帧 WAL**：`journal::contiguous::fixed::Journal<E, ConsumedNonceFrame>`（`FixedSize::SIZE = 29`：`kind: u8` + `key_slot: u8` + `epoch: u64` + `primary_id: u64` + `sub_slot: u32` + `reserved_tag: [u8; 7]`，由 `fixed::Journal` 自动保护页/帧级 `CRC32`）。释放任何门限签名分片或 `PQ-vetKD` 份额前强制完成 `append` + `sync`，崩溃重启自动剔除半写损坏帧并永久保留已落盘墓碑，确保 **零 Nonce 重用**。
- **双 Blob 乒乓加密金库**：`ChaCha20-Poly1305` + `100,000` 轮 SHA3-256 KDF 加密的 `QTNVLT01` 金库密文存入 `Metadata<E, U64, Vec<u8>>`，保证 `rotate_epoch` 更新密钥份额并 `Zeroize` 旧份额具备断电原子性。

## 7. 可验证 RPC 路由与生产调优参数

`qtn-validator` 新增 CLI 参数 `--page-cache-mb <MB>`（默认 `256`，即 `16 KiB × 16,384` 页 SLRU 共享缓存）、`--archive-mode`（永久保留全历史 `ImmutableArchive`）与 `--threads <N>`（`commonware_parallel::Rayon` 工作线程数），并在 `validator_rpc.rs` 中提供以下可验证证明端点：

- `GET /rpc/account/{id}/proof`：返回账户 `QtnStateDb` `KeyValueProof`（存在时附解码账户状态）或 `ExclusionProof`（未注册）。
- `GET /rpc/cert/{smt_key_hex}/proof`：返回证书 `KeyValueProof`（直接证明当前为 `active` 或 `revoked`）或 `ExclusionProof`（证明 `never_issued`）。
- `GET /rpc/state/proof/{state_key_hex}`：任意 32 字节 `QTN-STATE-V8` 状态键的通用存在/不存在证明。
- `GET /rpc/mmb/block/{leaf_idx}/proof`：高度 `leaf_idx + 1` 的区块头 `BlockMmb`（`BackwardFold`）包含证明。
- `GET /rpc/mmb/ct/{leaf_idx}/proof?inactive_peaks=N`：透明日志叶子 `CtMmb` 包含证明。
