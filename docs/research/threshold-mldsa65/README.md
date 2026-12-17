# 门限 ML-DSA-65 签名的正确性边界与通信成本

[论文中文稿](paper.zh-CN.md) · [论文 PDF](../../../output/pdf/threshold-mldsa65-study.zh-CN.pdf) · [Triptych 补篇](triptych.zh-CN.md) · [补篇 PDF](../../../output/pdf/threshold-mldsa65-triptych.zh-CN.pdf) · [验证记录](validation.txt)

## 实验版本

| 版本 | Git 提交（完整 SHA） | 论文与实验记录 |
| --- | --- | --- |
| 基线版本 | `6e3e36c81e9b31c042ec6c5751e2d27032a2f99c` | 正文第 3 至 9 节、附录 A 的源码行号、补篇第 3 节及 [before.txt](before.txt) |
| 优化版本 | `28841c8c9265b7efd0dd5612210440a63c90996c` | 正文第 10 至 13 节及补篇第 5.2、6 节中的修订版、[after.txt](after.txt) 与 [poll.txt](poll.txt) |

优化版本的直接父提交是基线版本。两者的 `Cargo.lock` 与 `.cargo/config.toml` 相同。表格中的“修订版”均指优化版本。[packed.txt](packed.txt) 对应只改编码与 VSS 的中间版，构造方法见下文。补篇第 7 节是隔离实验。

复核时按表中的提交定位实现，后续文档提交不会改变实验版本。[验证记录](validation.txt) 中的 `source_sha256` 由 `scripts/accept_threshold_light.py` 对验收输入计算，可用于核对优化版本。两份排版 PDF 位于工作区 `output/pdf/`，该目录按项目设置忽略。Markdown、原始计数与复算脚本均在本目录。

## 主要结果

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

## 复算归档数据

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

## 重新运行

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

上面的命令用于优化版本。复测全部三个阶段时，在三个独立源码快照中分别运行 `timing_samples`，按下列顺序保存日志。基线提交尚未包含随文实验，三个快照统一使用优化版本的 [测试入口](../../../crates/qtn-mpc/tests/signing_study.rs) 和 [测试目录](../../../crates/qtn-mpc/tests/signing_study/)。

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
