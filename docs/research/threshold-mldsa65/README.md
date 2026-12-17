# 门限 ML-DSA-65 签名的正确性边界与通信成本

[论文中文稿](paper.zh-CN.md) · [论文 PDF](../../../output/pdf/threshold-mldsa65-study.zh-CN.pdf) · [Triptych 补篇](triptych.zh-CN.md) · [补篇 PDF](../../../output/pdf/threshold-mldsa65-triptych.zh-CN.pdf) · [修复版验收](repair-validation.txt) · [历史验收](validation.txt)

## 域 7 的实验版本

正文第 14 至 20 节与 Triptych 补篇第 8、9 节对应下表。历史基线和首次优化的复现方法保留在后半部分。PDF 输出目录按仓库设置忽略。

| 版本 | Git 提交或验收源码摘要 | 用途 |
| --- | --- | --- |
| 第一次后续优化 | `22d2f98ef8be03f88ac0abeb03dfdc4c0dcc8e7a` | PRSS、分段重构、并行接收，单槽 7 + 95 次交换 |
| 修复前 A | `2e63635ac6b11ea9b78eb29895706c6afacf8cf6` | 合并承诺与分块幂和，单槽 6 + 92 次 |
| 修复后 B，计时快照 | `7ebb344def9567070a2fabda7472c6a802eb7b7659ea2aa8c49163dd66be0a06` | 在 A 上统一共享流并保留已完成回复，域 7，套件 2 |
| 修复后 B，最终源码 | `acfe05ab8e51486347d9b5b1c3efce00e042f26f5366031fae394985873fbc1b` | 补正随机性、次数和误差界的代码注释，执行代码与计时快照一致 |

最后两行使用轻量验收输入的 SHA-256（`source_sha256`）。计时与最终验收之间仅调整 `bitsliced_mpc.rs`、`active_fast_fq.rs` 与 `active_signing.rs` 中的整行注释，行号未变。后续文档修改不影响该值。A 的对应摘要为 `36e9bf8bda6a2c44aa9cd1e94eaec5fa293f5e069b4b3a056080f7e6521d719c`。可在各自完整源码快照的根目录计算。脚本覆盖根清单、依赖锁、成员清单、Rust 源码、验收与参数检查脚本。另保留仓库 `.cargo/config.toml`，全程串行，不覆盖 `RUSTFLAGS`。

```sh
python3 -B -c "import sys; sys.path.insert(0, 'scripts'); import accept_threshold_light as a; print(a.source_digest())"
```

### 修复前后同机复测

| 毫秒中位数 | 9 方 A → B | 相对变化 | 11 方 A → B | 相对变化 |
| --- | --- | --- | --- | --- |
| 单槽准备 | 3.9115 → 3.8435 | −1.74% | 4.6260 → 4.5320 | −2.03% |
| 单槽绑定、检查和释放 | 202.5705 → 197.1690 | −2.67% | 270.2560 → 263.7380 | −2.41% |
| 单槽合计 | 206.3150 → 200.7815 | −2.68% | 275.0410 → 268.4850 | −2.38% |
| 四槽准备 | 12.3870 → 12.7175 | +2.67% | 14.3435 → 14.2965 | −0.33% |

macOS 27.3 arm64，rustc 1.99.1，`profile.test`。两份 [timing_samples](../../../crates/qtn-mpc/tests/signing_study/traffic.rs) 源文件相同。构建后按 ABBA、BAAB 顺序运行。每次每种人数记录 5 个单槽成功候选和 3 次四槽准备，合计每版每种人数 20 和 12 个样本。按次求和再取中位数。两个版本各计 6、1、87、4 次交换，流量逐阶段相同。各组范围重叠，保留 11 方修复版合计 443.138 ms 等全部观测。表中微小差别不能证明加速或尾延迟改善。

这里计量进程内 FIFO、预选成功候选、真实签名票与测试屏障。未计入预签名生成、重试、驱动器、实际金库和 WAL、网络封装、链上终局或争议证明。四槽只测准备。阶段发送量为全体发往其他参与者的载荷与广播签名之和。四槽 `bytes_per_party` 是发送峰值，接收负载可能更高。

### 从归档数据复算

在仓库根目录运行，使用 Python 标准库并保留断言。第一条命令读取[交替计时记录](repair-runs.txt)。[复算脚本](repair.py)检查次序、所有样本、通过行、逐阶段计数、准备分块公式和修复前后的一致性。`phases` 数组依次列出交换数、载荷字节、签名字节、单方发送峰值。与 Triptych 比较用后三项总字节除以 `(t−1)(4308t+457466)`，原论文表格另由 [triptych.py](triptych.py) 复算。`conditional_bounds` 输出正文第 16 至 19 节、附录 B 的扩域证书、幂和次数、单项界及示例中的统计项对数，未估算接口失效和模拟误差。

```sh
python3 -B docs/research/threshold-mldsa65/repair.py
python3 -B docs/research/threshold-mldsa65/repair.py docs/research/threshold-mldsa65/chacha-trial.txt
```

第二条复算[候选方案的独立实验](chacha-trial.txt)。仅此文件中 `fixed` 代表统一使用 ChaCha20 的试验版本。11 方后三阶段中位数从 252.2295 增至 290.4315 ms（+15.15%）。该试验版本未作为最终实现保留，仅可复算所录数据。两组实验各使用本组的对照样本。

### 从源码重测修复前后

须有提交 A、本次修复的完整工作区、同一 Rust 工具链及依赖。导出临时快照后先保存 A 的程序，再构建 B。每份程序只运行指定的 `traffic::timing_samples`。将结果写入新目录，避免覆盖归档。不要并发启动其他 Cargo 命令。

```sh
set -eu
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2
study="$PWD/docs/research/threshold-mldsa65"
run_dir=$(mktemp -d)
printf '%s\n' "$run_dir"
mkdir "$run_dir/ref-src"
git archive 2e63635ac6b11ea9b78eb29895706c6afacf8cf6 -- \
  .cargo .config Cargo.toml Cargo.lock crates scripts/accept_threshold_light.py \
  scripts/verify_lattice_security.py | tar -xf - -C "$run_dir/ref-src"
(
  cd "$run_dir/ref-src"
  cargo test --locked -p qtn-mpc --test signing_study --no-run --message-format=json \
    > "$run_dir/ref.jsonl"
)
python3 -B "$study/repair.py" --save-binary "$run_dir/ref.jsonl" "$run_dir/ref"
cargo test --locked -p qtn-mpc --test signing_study --no-run --message-format=json \
  > "$run_dir/fixed.jsonl"
python3 -B "$study/repair.py" --save-binary "$run_dir/fixed.jsonl" "$run_dir/fixed"
python3 -B "$study/check_backends.py" "$run_dir/fixed.jsonl"
python3 -B "$study/repair.py" "$run_dir/new.txt" --measure "$run_dir/ref" "$run_dir/fixed"
```

[后端对照脚本](check_backends.py)从本地 Cargo 构建报告定位已锁定的 RustCrypto AES 源码与库，用 `rustc` 单独编译临时软件后端。工作区构建参数不变。[对照程序](interop.rs)比较 513 个连续 128 位字，并让软件后端接收原生发牌的种子，核对 3、9、11 方的 921,330 个基域值及混合份额重构。长度覆盖 1、159、160、161、256、4,096 和 87,300。单元测试补充 OpenSSL 已知答案和拒绝错误套件。这里只使用同一台 ARM 主机，未完成跨物理架构多机测试。

### 驱动器的独立对照

[驱动器记录](driver-runs.json)使用两个版本中同名的 `issuer::parallel_receive_fans_out_concurrently_across_selected_workers` 用例。每次启动一个新测试进程，9 个模拟工作进程接收各自的消息，全部到达屏障后才回复。测试要求驱动器提交锁定动作。墙钟时间包含进程与线程创建、临时目录、测试密钥、帧编码、投票、断言和清理。B 另检查确实发起锁批准。该口径无法单独识别调度函数的耗时，也未计入签名计量表。

预热一组 ABBA、BAAB，随后重复五组，每个版本保留 20 次。整项用例中位数由 49.508 ms 增至 50.066 ms（+1.13%），范围分别为 46.898 至 60.585 ms 和 46.939 至 54.685 ms。运行 `python3 -B docs/research/threshold-mldsa65/repair.py --driver` 可复算中位数与范围。重测时在上节准备好的临时目录下依次执行以下命令。两份测试二进制的哈希随记录保存，未归档可执行文件。

```sh
(
  cd "$run_dir/ref-src"
  cargo test --locked -p qtn-core -p qtn-mpc -p qtn-node --lib --bin qtn-signer \
    --no-run --message-format=json > "$run_dir/driver-a.jsonl"
)
python3 -B "$study/repair.py" --driver --save-binary "$run_dir/driver-a.jsonl" "$run_dir/driver-a"
cargo test --locked -p qtn-core -p qtn-mpc -p qtn-node --lib --bin qtn-signer \
  --no-run --message-format=json > "$run_dir/driver-b.jsonl"
python3 -B "$study/repair.py" --driver --save-binary "$run_dir/driver-b.jsonl" "$run_dir/driver-b"
python3 -B "$study/repair.py" --driver "$run_dir/driver-new.json" \
  --measure "$run_dir/driver-a" "$run_dir/driver-b"
```

### 回归、安全边界与升级

[修复版验收记录](repair-validation.txt)列出命令、测试名及轻量验收范围。`parallel_receive` 用模拟工作进程覆盖健康并行、超时、退出、拒绝及多份投诉。缺员时禁止请求锁定，完成的答复仍可持久化。工作进程独立核验、全票打开许可、WAL 屏障及最终标准验签保持不变。该实验没有测量远端争议证明耗时。

同一仪式的节点统一升级，关闭在途尝试、清空易失库存，保留金库与 WAL。安全结论依赖正文第 14 至 19 节和附录 B 的假设。固定关系、幂和及二元奇偶矩阵的误差界适用于不同检查，不能直接用作整套协议的安全位数。

## 历史实验版本

| 版本 | Git 提交（完整 SHA） | 论文与实验记录 |
| --- | --- | --- |
| 基线版本 | `6e3e36c81e9b31c042ec6c5751e2d27032a2f99c` | 正文第 3 至 9 节、附录 A 的源码行号、补篇第 3 节及 [before.txt](before.txt) |
| 优化版本 | `28841c8c9265b7efd0dd5612210440a63c90996c` | 正文第 10 至 13 节及补篇第 5.2、6 节中的修订版、[after.txt](after.txt) 与 [poll.txt](poll.txt) |

优化版本的直接父提交是基线版本。两者的 `Cargo.lock` 与 `.cargo/config.toml` 相同。表格中的“修订版”均指优化版本。[packed.txt](packed.txt) 对应只改编码与 VSS 的中间版，构造方法见下文。补篇第 7 节是隔离实验。

复核时按表中的提交定位实现，后续文档提交不会改变实验版本。[验证记录](validation.txt) 中的 `source_sha256` 由 `scripts/accept_threshold_light.py` 对验收输入计算，可用于核对优化版本。两份排版 PDF 位于工作区 `output/pdf/`，该目录按项目设置忽略。Markdown、原始计数与复算脚本均在本目录。

## 基线与首次优化的历史结果

| 测量对象 | ICA 基线 → 修订 | Root 基线 → 修订 | 计量方法 |
| --- | --- | --- | --- |
| 四槽输入准备 | 3,517.031 → 784.841 ms | 6,669.502 → 1,578.688 ms | 每组 3 次中位数 |
| 四槽每方远端载荷 | 202,540,032 → 75,951,840 B | 304,788,000 → 114,295,860 B | 不含本机回送 |
| 四槽准备交换 | 313 → 110 | 330 → 127 | 调用次数 |
| 单槽准备与后续三阶段合计 | 1,225.408 → 528.349 ms | 2,245.682 → 854.062 ms | 逐次相加再取 5 次中位数 |
| 单槽绑定、检查和释放 | 349.141 → 334.764 ms | 486.200 → 467.114 ms | 同一会话的后一段 |
| 后三阶段全体发送量 | 112,600,472 → 92,013,224 B | 175,379,190 → 143,278,770 B | 含广播签名 |

测量环境为 macOS 27.3 arm64、rustc 1.99.1、`fips204` 0.5.1。均使用同一依赖锁、工作区 ISA 配置和 `profile.test`，每次仅运行一个 Cargo 进程。9 方和 11 方各指同一进程中参与工作的线程。每对进程内参与者使用独立 FIFO。每阶段的 `max_sender` 取该阶段发送量最大的参与者，不对各阶段最大值求和。

`timing_samples` 每组依次测量 9 方和 11 方单槽，在前 3 组后追加四槽准备。每次单槽先以相同的确定性公开向量选出成功候选并经 `fips204` 验签，重新分享响应，运行独立的新鲜掩码协议。绑定、候选判定、生成真实签名的全票及释放均在后一计时窗口内。每个参与者的最终签名必须逐字节匹配参考值。组内各阶段的线程都在开始下一阶段前收齐。计数排除自发自收、驱动器转发、封装和许可分发。屏障使用测试回调，未测量实际金库、冷启动、持久化写入、共识、提前准备的命中率或真实网络。单槽结果是成功条件下的数据，四槽只测准备。

## 复算历史归档数据

在仓库根目录依次运行以下命令。只需 Python 标准库。脚本用断言检查数据完整性，不使用 `-O`。

```sh
python3 -B docs/research/threshold-mldsa65/analyze.py
python3 -B docs/research/threshold-mldsa65/triptych.py
python3 -B docs/research/threshold-mldsa65/performance.py
```

| 记录 | 对应代码或公式 |
| --- | --- |
| [observations.txt](observations.txt) | [analyze.py](analyze.py) 复算基线标量统计、分批和旧编码成本。原 9 方线上向量用公开测试掩码，含一次投票广播，不能与下述数据拼接 |
| [triptych-observations.txt](triptych-observations.txt) | [triptych.py](triptych.py) 复算早期仅准备通道转码的实验。该临时适配器已移除。脚本还按本地 `misc/2026-3084.pdf` 附录 8.1 核对表 6 全部六组在线流量，推算 9 方和 11 方。未运行论文实现 |
| [before.txt](before.txt) | 基线生产代码和随文计量程序 |
| [packed.txt](packed.txt) | 仅改 `active.rs` 中的编码及 VSS、`active_signing.rs` 中的掩码和打开分块。仍调用旧的区间、合取与提示函数 |
| [after.txt](after.txt) | 修订版的同一计量窗口。默认签名路径保留 24 位检查。驱动器调度独立回归，不进入计时 |
| [poll.txt](poll.txt) | 默认 1 秒轮询间隔的受控对照，每种人数 3 对。两组均用修订版四槽代码，轮换先后次序。`prep_us` 覆盖完整本地准备函数，比 `prepare` 行多计算参与者初始化与断言。没有 HTTP、工作进程管道或 L1 |
| [residual.txt](residual.txt) | [隔离实验](../../../crates/qtn-mpc/tests/signing_study/residual.rs) 和标量复测。可信构建者、合成输入，不向签名服务提供接口 |
| [validation.txt](validation.txt) | 仓库定向回归和实验命令与通过行。重复执行不计作新的用例 |

[performance.py](performance.py) 检查每种配置的 5 组四阶段计数、3 组四槽准备计数、分块公式、认证签名字节与两轮标量直方图，输出各阶段中位数、范围、变化率和批宽表。三份时间日志按基线、中间版、修订版顺序采集。仅保留公开计数、时间与通过行。中间版末次的测试框架输出穿插在最后一条释放计数中，按原始标准输出与错误输出拆回两行，未改计数。

## 重测首次优化（仅限 `28841c8c9265` 快照）

`performance.py` 按早期协议的分块、轮数和签名计数校验。当前版本使用上面的 `repair.py`。若历史源码快照尚无文档脚本，先把本目录的脚本与归档文本复制到快照中的相同位置。

```sh
set -eu
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2
run_dir=$(mktemp -d)
printf '%s\n' "$run_dir"
cargo nextest run --locked -p qtn-mpc --test signing_study --run-ignored ignored-only \
  --no-capture -E 'test(timing_samples)' > "$run_dir/after.txt" 2>&1
python3 -B docs/research/threshold-mldsa65/performance.py "$run_dir/after.txt"
cargo nextest run --locked -p qtn-mpc --test signing_study --run-ignored all \
  --no-capture -E 'not test(timing_samples)'
cargo check --workspace --all-targets --locked
```

### 复测三个阶段

上面的命令用于优化版本。复测全部三个阶段时，在三个独立源码快照中分别运行 `timing_samples`，按下列顺序保存日志。基线提交尚未包含随文实验，三个快照统一使用 `28841c8c9265` 的 `crates/qtn-mpc/tests/signing_study.rs` 和 `crates/qtn-mpc/tests/signing_study/`。

1. **基线版本**使用 `6e3e36c81e9b` 的生产代码，补入上述测试文件，输出 `before.txt`。
2. **中间版**从基线快照出发，取 `28841c8c9265` 的 `crates/qtn-mpc/src/active.rs` 和 `crates/qtn-mpc/src/active_signing.rs`，在 `check_batch` 中保留基线的 `secret_shared_modular_interval_lt`、`and_reduce_tree_multi` 和 `popcount_le_public_multi` 三处调用，输出 `packed.txt`。
3. **优化版本**直接使用 `28841c8c9265` 的生产代码及测试文件，输出 `after.txt`。

在优化版本的仓库根目录，用同一临时目录内的三份日志复算对照表。

```sh
python3 -B docs/research/threshold-mldsa65/performance.py \
  "$run_dir/before.txt" "$run_dir/packed.txt" "$run_dir/after.txt"
```

如果 nextest 的标准输出和错误输出交错，请分别捕获，再把通过行附在计数日志末尾。脚本读取外部时间日志时仍核对存档中的 `residual.txt` 与 `poll.txt`。

### 轮询与准备的受控对照

`controlled_poll_interval` 测量一次定时等待加一份真实本地准备。冷启动先休眠 1 秒再准备，提前准备则从 1 秒中扣减实际用时，最少休眠零秒。9 方的两组中位数为 1,815.260 和 1,005.035 ms，11 方为 2,580.594 和 1,548.786 ms。11 方第二组冷启动准备耗时 2,633.986 ms，该样本完整保留。对每次的 `elapsed_us - prep_us` 取组内冷减热的配对中位数，分别为 788.439 和 1,005.096 ms，包含定时器误差。不能把总时差都归因于调度。`performance.py` 默认读取 `poll.txt`，重新测量时可单独调用 `controlled_poll(Path(...))`。

### 正确性与恢复

- `public_intervals` 遍历 8,380,417 个余数与 16 个高位，核对桶、包络、低位和响应区间。`scalar_calibration` 使用 `ChaCha20Rng::seed_from_u64(0x514e6500 + i)`，其中 `i=0..15`。每组 64 个不同的四字节大端消息，每条检查全部 16 槽。`first_or_miss` 的最后一列表示全拒。
- [多槽差分](../../../crates/qtn-mpc/tests/signing_study/traffic.rs) 在三方秘密共享上构造六组独立输入，覆盖所有合法批宽、整批拒绝、同波多个通过、跨波首胜和首波通过后的早停。每个槽使用新的公开模拟随机数。通过时验证授权屏障回调、已检查槽数和输出签名字节。
- [驱动器测试](../../../crates/qtn-node/src/bin/signer/issuer.rs) 使用有固定公钥的模拟管道，验证重复受理、摘要分歧、持份者更换、冷启动与提前准备后的锁定。真实链上签发和物理断电不在范围内。
- `validation.txt` 中的第一条命令运行 53 项仓库定向测试。轻量验收使用 `python3 -B scripts/accept_threshold_light.py`，开发机及自托管编译上限 2,000 MiB，GitHub 托管编译上限 2,048 MiB，运行用例上限 768 MiB。结果写入 `target/threshold-light/report.json`。不要并发运行 Cargo，不覆盖 `RUSTFLAGS`。
