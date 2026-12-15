# Simplex 门限协议

**[English](threshold-protocol-21.md) | [简体中文](threshold-protocol-21.zh-CN.md)** · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [API 与线格式](api-reference.md#6-simplex-threshold-protocol) · [存储](storage-architecture-rfc.zh-CN.md)

本文说明 Simplex 门限协议的当前开发实现。在测试网前活跃开发阶段，节点启动时会严格拒绝不兼容的旧盘格式（新建网络请使用独立链标识、新密钥与空存储分区，并将密钥与消费日志配对保管）。公开测试网正式启动时，线上协议、存储 Schema 与签名金库载荷的版本号将统一重置为 `1`。

## 执行与授权

1. 提交 Passkey 交易，或提交携带签名请求的 `GatewayOrder`。代付账户另签消费上限、请求摘要和截止高度。ICA 叶证书 90 天收费 120 Gas，7 天收费 80 Gas。派生收费 50 Gas，撤销免费。
2. 区块分配调用编号并设定 150 个区块的有效期。X.509 序列号绑定链、签发密钥、提议者随机熵和调用编号。DNS 服务器证书的每个 SAN 都须取得独立 dACME 注册表中的法定人数见证。签名创世网络的见证须绑定观察时间。CAA 检查在 8 小时后失效。`QTPR` 仅证明该订单已在所附的中间 SMT 根下预登记。验证当前效力还要核验成功回执和最新状态。
3. Simplex 先执行普通交易，再按调用编号处理门限命令。每个旧订单每块至多执行一条命令。撤销优先于交付，截止槽可接受仍有效的成功回执。跳过截止槽时在下一块过期。失败或过期后，实际扣款账户一次性收回可退部分的 `received_gas`，不赎回 QTN。每个调用者最多有一笔在途 vetKD 订单。每次终局授权从预付额中消耗 10 Gas，未授权退 50 Gas，授权一次后失败退 40 Gas，五次用尽不退。派生成功的总价仍为 50 Gas。
4. 持份者向固定的 64 个验证者取得至少 43 份互异的新鲜签名报告，核验终局完整载荷、祖先链和同根状态证明。开放胜出槽需要重新授权。截止槽停止新的秘密操作，交付时账本再次核验。
5. 签名创世网络的 CRL 订单固定签发者、排序后的撤销列表、时间和编号。签名清单以入队高度为截止点。新撤销立即生效，当前清单完成后在同块安排下一份。未签发订单关闭时保留序列号和取消原因，不写入公开撤销列表。ICA 与根分开用钥。发布须有当前有效的锁和签名。

## 份额处理

| 阶段 | 核验方式 |
| --- | --- |
| ICA 与根 | 门限分别为 9/13 和 11/16。每包 16 槽（`qtn_zk::threshold::SLOTS = 16`，下标 `0..15`），账本校验签名清单、覆盖一致的投递回执与唯一执行锁。后续批次沿用锁定的发送者和 MPC 成员。 |
| 私有拒绝采样 | 收件人核验 STARK、密文路径和解封结果的承诺。参考电路使用认证打开、三元组牺牲和跨域位。开放前需要全体 `OpenWinner` 许可。独立 FIPS 204 验签后，至少门限数量的 `ReleaseAck` 绑定最终结果。 |
| vetKD | 每次授权都消耗一次主密钥用量，中止不退。上限为 2²⁰。尝试号 0–4 占用会话编号的高字节。签名者核验扰动池容量界（`slot_id < capacity`）、运行主动安全不经意 `SampleG`（`mp12_mpc.rs`, `sample_g_draws = 1`）并投递稠密三元 Ring-LWE 传输盲化份额（乐观正常路径 `0` STARK，交付后挑战争议按需触发 `58` 查询 Proven Johnson-Bound `112 × 4,096` `VetKdExtractShareAir`，单帧上限 `<= 384 KiB`），见证者核验 36 对掩码并签发聚合回执。L1 核验见证签名与系数规范性。 |
| 归责 | 缺失消息、正常拒绝采样、超时均免罚。历史记录将签名头、投递重演、证明不匹配和成对争议绑定到事发届。成对争议只揭示该次会话种子及其派生证明。 |

首次授权有 30 个区块。正常拒绝经全员联署并终局后，下一微批重新获得最多 30 个区块，受原订单和授权截止高度限制。签名者 WAL 使用 128 字节帧。写入或同步失败停用金库。重启将未完成的预留视为已消费。换届激活使旧尝试失效，沿用同一主公钥时继承累计用量。

## 评审后的执行规则

- 每名 MPC 参与者均须签署 `LockSelection`，绑定发送者、成员及回执根。仅凭 `DeliveryReady` 无权改组。缺席时可由委员会法定人数提前关闭尝试，下轮必须重新授权并使用新材料。投递沉默、交点不一致和轮换超时不能单独证明欺诈。
- 签名原文与历史输入均可复核时，成员签署的坏编码、错误证明形状、份额或 nonce 承诺不符可归责。`InvalidVetKdShareProof` 另验证订单输入摘要和输出。举报人换字节、错锚或验证器内部出错均不能处罚。成对版本与届次独立。
- Track A 只允许 DNS 服务器证书。Track B 的客户端 TLS 可仅含 URI，双用途 mTLS 仍需 DNS。每个 DNS SAN、SPIFFE 或 did:web 主机均需独立的域名证明。qtn:// 限本人，标识字节及路径保留大小写。签名端核对同根身份包含或排除证明，交付时条件更新并以原因 4 撤销原绑定。邮箱控制权未验证时拒绝签发。
- 入池先取不可变快照，锁外验证，写回时复核快照。转发者不能替代签名。已验回执优先于待关闭命令。提案在字节上限内合并试算最多 32 条命令和 8 笔网关订单，冲突时有界拆分。每个订单每块仍最多一个决定。
- 历史表与到期索引共享不可变树节点，按 `(until, id)` 增量清理。金库按槽和收件人加密，WAL 同步后方可消费。已预留包重启作废。争议种子仅响应有签名、路径匹配的投诉，随终局检查点到期或换届清理。磁盘旧副本和备份的物理擦除仍需验证。

## 复审逐项结论

| 编号 | 结论 | 处理与边界 |
| --- | --- | --- |
| I-01 | 部分采纳 | 完整签名和历史输入能证明坏编码、承诺错位和 vetKD 坏份额。拒绝仅因未答复投诉而罚没。 |
| I-02 | 部分采纳 | 补充确切名单联署，保留全员开放、拒绝确认与换届加入许可。VSS 交点冲突记录涉及的两方，不能单凭冲突认定发牌人。仍可能中止。 |
| I-03 | 部分解决 | 按层合并开口并盲化 MAC 检查，成功路径有九方在线测试。未达到 45 轮目标，真实离线生产仍是限制。 |
| I-04 | 已处理 | 按终局授权消耗预付额，限制同一调用者并发，保存成对版本。回放测试覆盖一次授权后退 40 Gas。 |
| I-05 | 已处理 | 取消未签发预登记，保留原原因。按入队高度固定撤销快照并单调发布。 |
| I-06 | 部分采纳 | 锁外预检，回执优先，有界合并提案。操作本身必须有签名，允许中继。L1 仍逐批终局。 |
| I-07 | 部分解决 | 异步客户端 TLS 和 mTLS 支持 URI，绑定身份版本。未接入邮箱验证，拒绝 S/MIME 和非空邮箱列表。 |
| I-08 | 已处理 | 按独立块并行，续期受原订单限制。按行轮换检查固定字的范围。 |
| I-09 | 已处理 | 换届同步替换密钥对。按槽持久化 nonce，按收件人保存争议种子。完整 MPC 三元组库存仍在内存。 |
| I-10 | 已处理 | 显式环回网络可加载 4–63 人联署创世。测试分别核验 3/4 和 43/64。 |
| I-11 | 已处理 | `rpds` 持久化红黑树支持共享快照，导入时重建过期索引。其他账本对象仍可能复制。 |
| I-12 | 已处理 | 用基数为 p 的指数分解求扩域逆元，覆盖非零高次项，拒绝零。 |

协议背景可查阅 [MASCOT 中的 MAC 检查](https://eprint.iacr.org/2016/505.pdf#page=8) 和 [RFC 5280 的 CRL 定义](https://www.rfc-editor.org/rfc/rfc5280.html#section-5)。预付额度、快照截止高度和超时策略均是本开发网的设计选择。

## 实现与验收范围

| RFC 阶段 | 当前可验证的行为 | 验证边界 |
| --- | --- | --- |
| A0 故障处理 | 同轮保留各端点错误，局部拒绝后更换材料，超时免罚 | 本地错误会终止尝试 |
| A1 证明 | 绑定证明、份额证明、成对派生和定向投递重演 | 单次参数检查尚不能给出整个密钥寿命的安全界 |
| A2 主动 MPC | 逐持份者 VSS、认证打开、牺牲检查、跨域位、分布式 DKG 与 16 槽生成路径（`qtn_mpc::active` 工作进程参考后端与 `qtn_mpc::{offline,online}` 位切片仿真引擎并存） | 收敛至单一诚实多数恶意安全位切片引擎、完整包预处理耗时与跨主机真实签发仍待验收 |
| A3 协议状态 | 订单、执行锁、回执、到期退款、CRL 与历史证据 | 异步签发覆盖服务器、客户端与双用途 TLS。邮箱控制权证明尚未接入 |
| A4 存储 | 四支柱存储、持久化日志、双轨 PLANTS MTC 瓦片存储与检查点持久化、终局高水位、按条目存储的历史与冷启动 | 已测加密材料重启与过期，仍需逐步断电测试 |
| A5 多进程 | 联署创世、独立签名进程、同根证明、链上自测、派生交付与重启 | 环回网络覆盖 4 个验证者和 13 名 vetKD 成员。未通过跨主机验收 |
| A6 发布 | 独立验签门槛、开发模式隔离和测试脚本 | 旧参考路径退役以替代流程通过验收为前提，外部复核尚未完成 |

### 参考电路资源

在 `qtn_mpc::active` 工作进程参考电路（`signer_worker.rs`）中，每个评估槽至少使用 1,280 个输入掩码、100,096 个 daBit 和 510,731 个二进制三元组。每次跨域转换拒绝一个采样候选，额外消耗 23 个 daBit 和 23 个三元组。`ResourcePlan::for_batch` 给出指定批宽与重采样余量下的数量。库存耗尽中止本次执行，不开放被拒绝的响应。

该参考 `active` 电路的九方在线测试使用进程内私有通道、固定公开预处理向量和一次性测试密钥，实际执行带签名的通信、按层打开、盲化 MAC 检查、全员开放许可与独立 FIPS 204 验签。单次 release 样本用时 18.16 秒，记录 1,237 次传输层交换。此数不含分布式预处理和真实 RTT，不作为多机吞吐承诺。非零 MAC 残差在打开前乘一次性秘密随机域元素。盲化因子为零带来的额外漏检项、跨查询累计界与单一诚实多数位切片主动引擎收敛仍需后续完成。

### 证明样本（`KoalaBear` 5 次扩域基线）

2026-12-14 在 Apple M1 Pro（`aarch64-apple-darwin`、`+neon,+aes`、`RAYON_NUM_THREADS=8`、`-- --test-threads=1`）上将 `crates/qtn-zk` 迁至 31-bit `KoalaBear` 5 次扩域（$|\mathbb{F}_{p^5}| \approx 2^{154.94}$）+ SIMD LogUp + `HidingFriPcs`（`log_blowup = 4, num_queries = 30, query_pow_bits = 16`）后的 3 次串行 `--release` 实测中位数。主迹/子迹生成（`trace_gen`）与完整 ZK FRI 端到端证明（`full_prove`）分开统计。

| 电路与规模配置 | 填充行数 | 证明体积 | `trace_gen`（毫秒） | `full_prove`（秒） | `verify`（毫秒） | 单次复合可靠性（FRI 猜想口径） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SignAndShareAir (B=2)` · `n=5, t=3` | 4,096 | ~240 KB | 6.79 | 0.624 | 7.32 | 128.89 bits |
| `SignAndShareAir (B=2)` · ICA（`n=13, t=9`） | 8,192 | ~255 KB | 12.50 | 1.490 | 8.10 | 128.89 bits |
| `SignAndShareAir (B=2)` · Root（`n=16, t=11`） | 8,192 | ~255 KB | 13.59 | 1.347 | 8.35 | 128.89 bits |
| `VetKdExtractShareAir`（`112 列`，Module-MP12，`58` Q） | 4,096 | <= 384 KiB 信封 | — | ~0.6–1.5（估） | ~8–15 | 131.70b Johnson / 134.12b 猜想 |
| `ReshareDealAir` / `ReshareAccAir` | 4,096–8,192 | <= 512 KiB 上限 | — | — | — | 129.35 bits |
| `SignDisputeAir`（仅争议触发） | 4,096 | <= 512 KiB 上限 | 0（正常路径） | — | — | 128.93 bits |
| `PairSeedDeriveAir` | 128 | ~122 KB | — | — | — | 134.45 bits |
| `FinalityAggregateAir`（`43-of-64`） | 4,096 | — | — | — | — | 133.46 bits |

## 持份者复审修订

- 消费 nonce 前先检查签名上下文、槽位路径与传输公钥。逐份认证验证者报告，从多个来源核验终局及同根证明。每次挑战有总时限，已验证的终局高度不得回退。每名实际投票者、发送者及 MPC 参与者都须满足当前质押要求。
- 每个签名批次只建立一次证据锚点，锁定不续期。单份证明上限为 512 KiB，含输入与签名的证据封装上限为 768 KiB。重演材料全部认证后，错误密文长度按打开失败处理。验证器内部错误不能作为罚没依据。
- 拒绝之后，`Prepare` 核对已终局的后继批次、原参与组和剩余加密槽位。`Close` 只回收指定包。空闲持份者可用 `Sweep` 推进检查点。即使从未发送份额，已分配的包也会到期。重启会废弃中断的分配。
- 用 `StageRotation` 输入本地加密的新届材料。按身份公钥匹配新名单，允许替补和编号变化。新加入的签名成员还需提供密封的委员会转录本。可用 `--successor-peers` 固定新届对端。用 `Candidate` 指定轮换并运行自测，普通任务仍使用现役届。启动时或收到 `ReconcileRotation` 后，根据终局状态切换或中止。分别保存两届的 nonce 和分配记录，先同步废弃包的消费日志，再删除对应材料。未过期的争议种子单独保存。
- 换届交易、证明与 KEM 附加认证数据绑定同一轮换标识。重演成功仅说明密文有效，无法证明投递。此时中止、使用新材料重试，接收者免罚。发牌者签署的错误开口可单独归责。vetKD 换届须保留规范的配对根和版本。
- 法定人数只统计不低于持久化检查点且不高于已认证目标的报告。64 人中至少 43 人符合范围，至少 22 人完全匹配目标高度和摘要。并发抓取最多四个证明，失败来源在后续挑战中降序处理。
- 创世与派生的候选投票不永久锁定。签名分配前先持久化包和授权的独占绑定，须取得清单成员中的门限份额票。按密钥槽、公钥标识和执行届记录已用包号，每组最多 4096 个相互分离的闭区间，允许补齐间隙和跨届复用编号。胜出开放和批次拒绝仍须全体 MPC 成员同意。
- 后续批次参与者先完成 `Prepare` 再消费 nonce。`DeliveryReady` 只能追加一致的发送者。开放票不足保留胜出槽。成员失活时，其余有资格者可对当前尝试签署关闭票。vetKD 使用 `CloseVetKd`。投诉答复以历史批次为锚，在原订单截止槽前可跨批次、关闭或换届执行。对同一发送者同一派生决定的坏证明、错误掩码和双签合并计罚。
- 跳过截止槽后先退款，再计费并处理交易。截止槽仍可交付，不能开启新尝试。签名创世的 Simplex 回放只接受门限命令与授权网关订单。每个密钥槽每块最多发起一笔自测。失败回执记录实际扣款人。

## 分布式仪式与签名进程

1. 每个成员在自己的空目录执行 `qtn-signer --init-vault`。只交换节点编号、认证公钥、传输公钥和地址。所有成员核对同一份规范 CBOR `Network`。`Plan.width = 0` 要求届内全员参加 DKG，`key` 为新仪式标识。非零宽度要求已经装入对应签发密钥，`key` 为签发密钥标识，`number` 为递增包号。参考[可运行示例](../crates/qtn-node/examples/offline_ceremony.rs)。
2. 在各自机器上执行 `--ceremony PLAN.cbor --vault-dir DIR`。双向 ML-KEM 随机量和 ML-DSA 身份签名绑定本次连接。帧按方向使用独立的 ChaCha20-Poly1305 密钥、递增轮号和转录本上下文。升次投递再按接收者加密。先完成双向认证，首轮 MPC 前同步启动日志，揭示联合挑战前同步冻结根。vetKD 双方先承诺各自贡献，再定向交换开口。所有参与者核对折叠、多项式关系和每份绑定证明。每个节点只把自己的份额和必要的委员会内部数据写入金库。
3. 在独立核对创世摘要后执行 `--endorse-genesis FILE --expect-digest HEX --vault-dir DIR`。持份者匹配本地仪式、所有同槽密钥、承诺和配对根，持久化单一选择并输出 `GenesisMember` 票。验证者和在线工作进程仍须核验完整 `PublicGenesis` 和各角色联署。
4. 使用 `--worker --vault-dir DIR --chain-id ID --genesis FILE --validators PK@IP:PORT,...`，签名 MPC 另需本地 `--mpc-peers PEERS.cbor`。仅明确指定 `--dev` 才允许 4–63 个环回验证者。通过[私有管道](api-reference.md#63-local-holder-interface)派发任务。每个节点独立向固定验证者请求签名报告并核验终局和同根证明。长时间证明生成后再次取证。调度端只能看到签署的结果和定向密文。
5. 创世与换届均通过 `call_id = 0` 的 `AuthorizeCommitteeSelfTest` 入队，使用正常分配的正编号执行。测试固定链、槽、目标届、名单、挑战、轮换标识和序号。ML-DSA 签署专用上下文中的挑战，vetKD 使用一次性公开测试传输密钥并验证解密结果。测试不扣用户 Gas，每次 vetKD 授权照常计数。首测成功激活该槽，换届成功仅产生回执。激活交易还须复核冻结目标，消耗回执后切换。
6. 签名每批先用 `Prepare` 为确定的 MPC 名单生成独立库存。`Allocate` 核实本地加密的 16 个槽（`SLOTS = 16`）。`Send` 与 `Receive` 后先联署 `ApproveLock`，等链上锁定再执行 `Evaluate`。仅持有全员开放票才可 `Release`。`Answer` 校验投诉人签名及保留路径，只回应一个收件者。库存、中间结果和待开放胜出槽均在内存中，重启作废。`Discard` 不撤销消费日志。

纯算术采样采用[公开随机平方的方法](https://www.daimi.au.dk/~ivan/mpc.pdf#page=70)。生成短秘密时只公开随机平方与候选拒绝标志，拒绝零平方和大于 8 的四位候选。每个离线 nonce 槽在重采样前需要 25,600 个算术位、35,328 个跨域位和 198,144 个二进制三元组。校正公式测试覆盖全部 8,380,417 个余数，九方测试另检查电路边界值。该实现与全程使用跨域位的采样基线不同，仍需独立论证。

<a id="issuer-driver"></a>

### 签发方与提取进程

每个角色单独运行一个协调器。每份 JSON 配置列出本地 worker 的 `node_id`、`vault_dir`、`passphrase_file`、`genesis`、`chain_id`、`validators`，签名另需 `mpc_peers`。各进程独占自己的金库。配置文件使用不同的可写路径，重启时保留旁边的 `.driver` 待提交目录。

```sh
qtn-signer --driver --validator-rpc "$RPC" --worker-specs vetkd.json
qtn-signer --driver --validator-rpc "$RPC" --worker-specs ica.json --slot ica --issuer-jobs ica/
qtn-signer --driver --validator-rpc "$RPC" --worker-specs root.json --slot root --issuer-jobs root/
```

离线调度方在分配前提供规范 CBOR [`IssuerJob`](../crates/qtn-node/src/worker_rpc.rs)，文件名为 `<call_id>-<attempt>.cbor`，首次尝试编号为 0。使用已确认订单的 `authorization(&roster, &manifest).authorization_id`、人数恰好等于门限且已排序的持有者名单、16 个公开槽叶子，以及该订单需要的 dACME 见证或冻结的 CRL 条目。保留文件直到本次尝试结束。签发方先完成在用的库存，下一次分配时优先处理 CRL。最后一批全拒绝会关闭尝试，下一次须提供新包和新文件。worker 重启后无法恢复易失 MPC 状态，继续失败时协调器请求关闭。已预留的包不得重用。候选换届自测另用 `Candidate` 协调。

订单 150 块和尝试 30 块的上限均按区块高度计。协调器每轮核对已终局订单，阶段未变时隔 5 秒重投同一份命令。HTTP 202 仅表示入队。vetKD 在 Begin 前持久化空标记，部分消耗后不得重跑。worker 失败时按订单和决策取消，关闭后使用新材料。QSSU 的元数据保存版本低 4 位和 16 位接收者编号，保留原有发布构建的承诺编码。

<a id="pool-replenish"></a>

### 为当前 vetKD 委员会补池

1. 从 `GET /rpc/threshold/pending` 读取 `vetkd_epoch`、`vetkd_capacity`、`vetkd_epoch_remaining_slots`。在没有提取或换届进行的维护窗口内停止占用这组金库的驱动器。新容量填累计总数。
2. 全体在任成员分别使用各自的本地参数运行同一操作。示例把容量从 64 增至 68。

```sh
qtn-signer --worker --vault-dir "$VAULT" --passphrase-file "$PASS" \
  --genesis "$GENESIS" --chain-id "$CHAIN" --validators "$PINS" \
  --mpc-peers peers.cbor --replenish-vetkd 68 > pool.cbor
```

3. 各节点重新解码快照、检查第一个新增槽、暂存加密候选金库，互相确认就绪后才对承诺表签名。中途失败时全员按相同参数重跑，完整的暂存结果可以继续使用。不要同时提交竞争提案。全部成功后选取一份输出，用 `qtn-cli tx replenish-vetkd --key operator.json --cbor-file pool.cbor --url "$GATEWAY"` 签名提交。
4. 等待终局状态显示新容量，再重启驱动器，核对下一笔回执。worker 按已验证的链上状态比对本地和委员会承诺，一致后才提升暂存金库。此前旧库继续有效。旧槽的证明材料保留至换届退休，供争议使用。内部快照和加密后的单值均有 32 MiB 上限，接近上限时应安排换届。主密钥累计使用上限独立计算。

## 证明误差估算

`python3 -B scripts/verify_lattice_security.py` 在 `KoalaBear` 5 次扩域（$|\mathbb{F}_{p^5}| \approx 2^{154.94}$）Plonky3 参数下同时分别核算双口径误差（`ZK-01`、`R2-ZK-01`）：涉及链上罚没、换届重分享、在线份额绑定与争议态 vetKD 的 STARK（`ZkSignDisputeProofV4`、`SignDisputeAir`、`SignAndShareAir`、`ReshareDealAir`、`ReshareAccAir`、`VetKdExtractShareAir`）均采用 `log_blowup = 4, num_queries = 58, query_pow_bits = 16`，在**无条件可证明的 Proven Johnson 界**口径下复合证明可靠性达到 **`>= 128.6 bits`**（`VetKdExtractShareAir` 为 `131.70 bits`；接近容量猜想口径 `>= 128.9–134.12 bits`）；离线预处理工作进程绑定（`DkgBind`、`NonceBind`、`PairSeedDeriveAir`）与 `FinalityAggregateAir` 采用 `30` / `24` 次查询，在标准 FRI 接近容量猜想口径下复合证明可靠性达 `128.83–134.45 bits`（无条件 Johnson 界口径为 `76.0 bits`）。跨全寿命多次查询累计界、移交给 Plonky3 后的内部缓冲区与编译器生成的临时副本仍待外部密码学审计复核。

离线短秘密采样、平方、拒绝标志和公开输出使用 Reed–Solomon 一致性打开。折叠与在线打开另行使用预先认证的数据。折叠系数使用 23 或 52 位打包，按接收方公钥和会话绑定加密。跨域位使用树形异或归约。

## 运行与验证

### 轻量验收

在 macOS 或 Linux 开发机的仓库根目录单独执行以下命令。需要 Rust 工具链、Python 3、`ps`、`nice` 和本机环回 TCP。不要同时运行其他构建或压力测试。

```sh
python3 -B scripts/accept_threshold_light.py
```

[启动脚本](../scripts/accept_threshold_light.py) 只构建[轻量示例](../crates/qtn-node/examples/threshold_light.rs)及其依赖。它使用单个 Cargo 任务、低调度优先级和独立临时目录，清除子进程继承的 `QTN_*` 环境变量。同一工作区只允许一个实例。编译限时 20 分钟，每项运行限时 4 分钟。

脚本约每 150 毫秒采样本次进程组的 RSS 总和。开发机和自托管运行器的编译阶段超过 1,050 MiB 即停止。只有 [GitHub 托管运行器](https://docs.github.com/en/actions/reference/workflows-and-actions/variables#default-environment-variables)（同时满足 `GITHUB_ACTIONS=true` 和 `RUNNER_ENVIRONMENT=github-hosted`）的编译阈值为 2,048 MiB。所有环境的每项验收运行阈值均为 768 MiB。采样可能错过瞬时峰值，不能限制整机内存。

| 项目 | 成功条件 |
| --- | --- |
| 参数 | 仓库的格密码和 STARK 参数检查通过 |
| 签名 | 第二批两槽门限签名的定向投递和争议重演通过，替换头后失败。进程内 Profile P2 3/4 无发牌方 DKG 的四份承诺一致。每次拒绝后使用新单槽包，胜出签名通过独立 FIPS 204 验签，错误上下文和消息被拒 |
| 配对 | 生成并验证 `PairSeedDeriveAir` 证明，改动会话后验证失败 |
| 网络 | 3 个环回子进程模拟 9 名持份者，建立 36 条双向认证连接。两个域均执行 VSS、三元组牺牲检查和带 MAC 校验的打开。核对九份签名、共同转录本与独立插值结果，拒绝篡改 |
| 重启 | 重开临时加密金库后，WAL 拒绝重放相同记录，也拒绝新会话沿用旧序号，允许新会话配新序号 |
| vetKD 与账本 | 门限成对争议证明绑定主密钥用量。参考实现从 2/3 重分享到 3/4，验证主密钥标识、密文 STARK、门槛与轮换前密文的客户端解密。独立的[订单用例](../crates/qtn-node/examples/threshold_light/ledger.rs)复用公开密文，检查 3/4 终局证书、四块重放、单机状态证明、重复拒绝及到期只退一次 50 Gas |

脚本按阶段原子更新 `target/threshold-light/report.json`，记录源码摘要、耗时、内存采样峰值和未覆盖项目。仅当命令退出码为 0 且报告为 `status = passed` 时认可本轮轻量结果。未完成、无法监控、输入中途变化或验证失败都不能记为通过。可单独运行 `python3 -B scripts/test_accept_threshold_light.py` 测试启动脚本的保护措施。

提交 PR 或推送到 `main` 时，[CI 工作流](../.github/workflows/ci.yml) 会在独立的 Ubuntu 任务中先运行脚本保护测试，再执行轻量验收。可从该次运行页面的 `threshold-light` 产物中下载 `report.json`。验收命令失败时也会上传报告。

各项使用一次性测试材料，彼此独立。九方网络只处理小向量，不生成生产份额。账本模拟时钟推进，没有启动 Simplex 引擎、QMDB 或工作进程交付。报告始终保留 `full_acceptance = false`。生产签名开关、委员会门槛和验证逻辑保持不变。

以下是变更前的历史结果。2026-12-12 在 arm64 开发机上实测六项通过。已有依赖缓存时全程 215 秒，编译阶段采样峰值 984 MiB，运行阶段最高 326 MiB（vetKD 与账本）。九方环回测试用时 58 秒，采样峰值 59 MiB。首次构建耗时和其他机器上的峰值可能不同。

### 专用机器上的全量验证

以下构建、测试和端到端场景留给高配专用机器。每次只运行一条命令，并在操作系统层面限制进程组可用内存。跨物理机器的运行仍需按上文的分布式仪式流程另行验证。

```sh
cargo test --release -j 1 --workspace --all-targets -- --test-threads=1
cargo build --release -j 1 --workspace --bins
cargo build --release -j 1 -p qtn-node --example threshold_dev_order --example offline_ceremony
python3 -B scripts/verify_lattice_security.py
python3 -B scripts/e2e_acme_client.py
python3 -B scripts/e2e_threshold_nodes.py
cargo test --release -j 1 --workspace --lib -- --test-threads=1 --nocapture threshold::tests::bind_proofs threshold::tests::sign_and_share vetkd_air::pair::pair_seed vetkd_air::share::vetkd_share
```

### 专用机器上的多进程验收

**不要在日常工作机上运行以下两项验收。** 旧版同时启动 13 个 vetKD 证明进程，叠加 release 编译时，16 GiB 的测试机发生 watchdog 重启。新版本将折叠矩阵按行摘要，环回仪式固定 `proving_parallelism = 1`，每轮证明后等待全员确认。该限制只控制同时生成证明的人数，无法保证整机内存峰值。`--dev` 每个工作进程同一包最多同时预备两个在线槽。请在独立机器上设置进程组内存预算，一次只运行一个场景，避免同时编译。常规测试默认跳过两个多进程用例。以下命令用于独立验收，修改后的资源峰值尚待实测。

```sh
cargo test --release -j 1 -p qtn-node --test threshold_workers -- --ignored --test-threads=1 signed_genesis_self_test_then_real_derivation_and_restart
```

[双批次 ICA 场景](../crates/qtn-node/tests/threshold_workers/ica.rs) 启动四个验证者和九个持份者，先建立两批真实 MPC 库存，使用一次性测试密钥和已知 nonce 强制首批拒绝、第二批胜出。检查开放票不足时保留胜出槽、成功回执终局后响应上一批投诉。该场景使用预置份额，可能长时间占用大量资源。九个在线证明可同时运行，离线仪式的串行限制不适用。此用例仍待专用机器实测，不能用它代替完整 DKG 或多机验收。

```sh
cargo test --release -j 1 -p qtn-node --test threshold_workers -- --ignored --test-threads=1 two_batch_ica_workers_reject_then_release
```

停止其他测试后，单独运行密钥生成示例。每次只选一个槽位。下例的 `vetkd` 和可替换的 `ica` 各启动 13 个进程，`root` 启动 16 个。

```sh
./target/release/examples/offline_ceremony --run-isolated vetkd
```

`qtn-core --serve --dev-single-host-direct-sign --dev` 运行独立的 ACME 模拟器。`qtn-validator` 通过 `--genesis <file>` 加载规范编码并经联署的 `PublicGenesis`。`--dev` 仅允许环回地址，单独使用为确定性网络，配合 `--genesis` 可运行 4–63 个验证者的联署测试网。此时创世和新鲜度都使用 `bft_quorum(N)`。共享网络禁止使用模拟器密钥。

```sh
./target/release/qtn-cli threshold order --cbor-file order.cbor --url http://127.0.0.1:8443
./target/release/qtn-cli threshold status --call-id 1 --url http://127.0.0.1:8443
```

示例 URL 指向 `qtn-gateway`。命令默认标记响应未核验。加上 `--chain-id ID --validator-keys keys.json`，由同目录的 `qtn-validator` 独立校验指定高度的终局证明和状态值。密钥文件是本地固定的验证者公钥十六进制 JSON 数组。历史包含证明不保证最新性。HTTP 202 仅表示受理。从终局订单获取实际调用编号，核验回执证明后才能使用结果。

## 实测与发布边界

[多进程测试](../crates/qtn-node/tests/threshold_workers.rs) 启动 4 个验证者与 13 个持份者，使用测试夹具预置的一次性份额。它覆盖激活前拒绝业务、联署创世自测、九份贡献和九人见证、持份者重启后拒绝重复会话、真实订单、客户端解密和主密钥两次计数。独立的网关测试覆盖过期、验证者重启及一次性退款。64 验证者故障测试使用模拟网络。DKG 示例单独创建空金库，仪式结束后销毁测试目录。

HTTP 状态端继续报告 `signing_ready: false`。仍需用完整分布式库存完成 ICA 与根证书签发、跨机器轮换和断电恢复验收，验证真实性能及备份擦除。旧参考路径保留。自适应查询隐私、累计误差和独立密码学审计仍未完成。
