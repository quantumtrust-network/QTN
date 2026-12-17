# 门限 ML-DSA-65 签名的多轮优化与安全边界

[论文中文稿](paper.zh-CN.md) · [论文 PDF](../../../output/pdf/threshold-mldsa65-study.zh-CN.pdf) · [Triptych 补篇](triptych.zh-CN.md) · [补篇 PDF](../../../output/pdf/threshold-mldsa65-triptych.zh-CN.pdf) · [终版验收](repair-validation.txt) · [首轮验收](validation.txt)

## 主实验　`6e3e36c81e9b` 到 `c78840a0292a`

以 `6e3e36c81e9b` 为基线。本文的“终版”指四轮变更后的研究终点 `c78840a0292a`，项目仍处于开发阶段。主实验从 Git 独立导出五份生产源码，用同一计量程序交替运行。中间三个提交用于解释变化。论文第 11、13、14、20、21 节和 Triptych 补篇第 1、3、6、8、9 节均使用这组记录。

| 顺序 | 版本 | 完整 Git 提交 | 该阶段的主要变化 |
| --- | --- | --- | --- |
| A | **基线** | `6e3e36c81e9b31c042ec6c5751e2d27032a2f99c` | 48 字节扩域编码与原始 VSS 分块 |
| B | 第一轮 | `28841c8c9265b7efd0dd5612210440a63c90996c` | 紧凑编码、分块、共享比较乘积与提前准备 |
| C | 第二轮 | `22d2f98ef8be03f88ac0abeb03dfdc4c0dcc8e7a` | PRSS、分段重构、23 位电路与并行接收 |
| D | 第三轮 | `2e63635ac6b11ea9b78eb29895706c6afacf8cf6` | 合并承诺与分块幂和 |
| E | **终版** | `c78840a0292ac6c1d71428925ba4911655d1a623` | 统一共享随机流并保留并发接收时已完成的投诉 |

### 从基线到终版的累计收益

| 计时窗口 | 方数 | 基线 ms | 终版 ms | 耗时降幅 | 加速比 |
| --- | --- | --- | --- | --- | --- |
| 单槽准备 | 9 | 790.9495 | 3.3965 | 99.57% | 232.87 倍 |
| 单槽在线 | 9 | 340.5680 | 172.6290 | 49.31% | 1.97 倍 |
| 单槽合计 | 9 | 1,128.4350 | 175.9155 | 84.41% | 6.41 倍 |
| 四槽准备 | 9 | 3,183.2905 | 10.9665 | 99.66% | 290.27 倍 |
| 单槽准备 | 11 | 1,663.3425 | 4.0975 | 99.75% | 405.94 倍 |
| 单槽在线 | 11 | 477.5350 | 242.3665 | 49.25% | 1.97 倍 |
| 单槽合计 | 11 | 2,133.7575 | 246.4005 | 88.45% | 8.66 倍 |
| 四槽准备 | 11 | 6,604.0575 | 13.3565 | 99.80% | 494.45 倍 |

单槽使用预选成功候选。每个版本、每种人数各有 20 个单槽样本和 12 次四槽准备。下表和正文的发送量由原始载荷与广播签名逐项相加。交换按参与者调用传输接口的次数计。单槽在线含绑定、私密检查和胜者释放，四阶段另含该槽的准备。单槽流量为全体发送方合计，四槽峰值为发送最多的一方。

| 指标 | 方数 | 基线 | 终版 | 降幅 |
| --- | --- | --- | --- | --- |
| 单槽在线交换 | 9 | 132 | 92 | 30.30% |
| 单槽在线交换 | 11 | 133 | 92 | 30.83% |
| 单槽在线字节 | 9 | 112,600,472 | 74,717,584 | 33.64% |
| 单槽在线字节 | 11 | 175,379,190 | 116,828,180 | 33.39% |
| 单槽四阶段交换 | 9 | 214 | 98 | 54.21% |
| 单槽四阶段交换 | 11 | 226 | 98 | 56.64% |
| 单槽四阶段字节 | 9 | 568,354,712 | 75,295,096 | 86.75% |
| 单槽四阶段字节 | 11 | 1,013,626,710 | 117,559,500 | 88.40% |
| 四槽准备交换 | 9 | 313 | 6 | 98.08% |
| 四槽准备交换 | 11 | 330 | 6 | 98.18% |
| 四槽单方峰值字节 | 9 | 202,540,032 | 251,560 | 99.88% |
| 四槽单方峰值字节 | 11 | 304,788,000 | 259,430 | 99.91% |

9 方与 11 方单槽准备分别贡献四阶段所节省字节的 92.32% 和 93.47%。相对 Triptych 论文附录 8.1 的成功候选在线公式，QTN 的字节量比值从 28.36、34.74 倍降至 18.82、23.14 倍。该公式按人数代入，未运行 Triptych 的实现。QTN 的交换调用、论文轮次和网络 RTT 含义不同。

### 五版同机记录

| 版本 | 9 方准备 | 9 方在线 | 9 方合计 | 11 方准备 | 11 方在线 | 11 方合计 |
| --- | --- | --- | --- | --- | --- | --- |
| `6e3e36c` | 790.9495 | 340.5680 | 1,128.4350 | 1,663.3425 | 477.5350 | 2,133.7575 |
| `28841c8` | 192.7390 | 325.4560 | 521.5505 | 381.4170 | 455.9715 | 841.0400 |
| `22d2f98` | 3.4205 | 251.0310 | 254.4275 | 4.1270 | 344.6745 | 348.8835 |
| `2e63635` | 3.3945 | 178.9300 | 182.7390 | 4.1280 | 241.2750 | 245.4705 |
| `c78840a` | 3.3965 | 172.6290 | 175.9155 | 4.0975 | 242.3665 | 246.4005 |

表中为毫秒中位数。单槽合计先按次相加，再取中位数。累计降幅为 `1 − 终版 / 基线`，耗时加速比为 `基线 / 终版`，均用未舍入值计算。分项中位数相加通常不等于合计中位数。正文附录 C 另列各版本的计时范围，并逐组检查基线和终版的加速比。正文和补篇使用十进制 MB，二进制容量另标 MiB。

### 直接复算

从仓库根目录运行。仅复算归档数据时，只需要 Python 标准库，无需 Cargo 或历史 Git 对象。

```sh
python3 -B docs/research/threshold-mldsa65/cumulative.py
```

[原始记录](cumulative-runs.txt)的 SHA-256 为 `73377d2af65d2e7f61ffbe74e5dd7d331c733b74fbe4427e8b590b12565645bb`。[复算程序](cumulative.py)核对运行顺序、完整提交、测试通过行、每个样本的四阶段计数、分块模型和终版与前一版的通信一致性。脚本按人数输出 A 至 E 的 `timings`、`phases`、交换数、总字节、四槽峰值和相对 Triptych 的比值。`phases` 每行依次为交换数、载荷字节、签名字节与单方发送峰值。`baseline_to_final` 只比较 A 与 E，`ratio` 为基线除以终版，`saving_pct` 为相对基线的百分比降幅。`block_medians_ms` 为四个执行组各自的中位数，`block_ratios` 列出附录 C 的四个组内加速比。

### 用五份源码重新计时

主机为 macOS 27.3 arm64，rustc 1.99.1，工作区 `profile.test`。需要上述五个 Git 对象、相同工具链、锁定依赖、Python 3 和 tar。保持仓库的 `.cargo/config.toml`，不要覆盖 `RUSTFLAGS`。无须切换分支。避免在测量时并发运行 Cargo 或其他高负载作业。

```sh
set -eu
run_dir=$(mktemp -d)
printf '%s\n' "$run_dir"
python3 -B docs/research/threshold-mldsa65/cumulative.py --measure "$run_dir/new.txt" > "$run_dir/new.json"
python3 -B docs/research/threshold-mldsa65/cumulative.py "$run_dir/new.txt"
```

1. [程序](cumulative.py)从每个提交导出 `.cargo`、`.config`、根清单、依赖锁和 `crates/`。五个快照统一覆盖为 E 的 [signing_study.rs](../../../crates/qtn-mpc/tests/signing_study.rs) 与 [signing_study/](../../../crates/qtn-mpc/tests/signing_study/)。A 原本没有该测试。计量器按照实际编码域校验准备调用数，并对每方出站量取最大值。生产代码、依赖锁和 ISA 配置分别取自被测提交。五版的 `traffic.rs` 文件 SHA-256 同为 `b257cf94221a7a40d81d81a02ebf0ecec68dffcbc87ba78e29681557efeef0ec`。
2. 逐个执行 `cargo test --locked -p qtn-mpc --test signing_study --no-run --message-format=json`。临时缓存仅供此次重测使用。每个版本构建后立即复制测试程序，等所有构建结束再计时。`CARGO_BUILD_JOBS=2`、`RAYON_NUM_THREADS=2`，没有并行 Cargo 进程。
3. 四组执行顺序为 `ABCDE`、`EDCBA`、`CEADB`、`BDAEC`。每版每组仅运行一次 `traffic::timing_samples`，使用 `--test-threads=1 --nocapture --ignored --exact`。每次依次采 9、11 方单槽各 5 次，在前 3 次后各加一次四槽准备。主实验共 20 次进程调用、200 个单槽和 120 次四槽准备。所有观测均保留。
4. [计时入口](../../../crates/qtn-mpc/tests/signing_study/traffic.rs)在计时前生成标准验证通过的公开合成候选，重新分享响应。各方用内存 FIFO 通信，建立新鲜掩码库存，核对准备根。在线阶段包含真实签名许可的生成和验证、测试屏障与释放。各方最终签名字节必须逐一匹配参考值。四槽只计准备。
5. 计时排除编译、预签名生成、候选预选、重试、驱动器转发、金库与 WAL 持久化、传输封装和账本终局。每版各阶段的发送量均排除本机回送。重测会受温度和调度影响，次数与字节数可精确核对。本文不据此推算真实签发吞吐或尾延迟。

## 独立实验与验收材料

下列归档用于检查特定改动或验证安全边界。其计时不进入上述累计降幅。`cumulative.py` 只使用新采集的五版计时。[修复实验脚本](repair.py)和 [Triptych 公式](triptych.py)提供二进制复制、准备计数与论文公式等辅助函数。

### 末轮变更的独立复测

[末轮记录](repair-runs.txt)中的 `ref` 为 D，`fixed` 为 E 提交前的计时快照。两者的交互与字节计数相同。末轮尚未提交时的独立计时与主实验中由 E 的 Git 提交直接构建的结果分别归档。[候选方案](chacha-trial.txt)中的 `fixed` 则特指未采用的 ChaCha20 版本。该候选的 11 方在线中位数由 252.2295 升至 290.4315 ms，增加 15.15%。

```sh
python3 -B docs/research/threshold-mldsa65/repair.py
python3 -B docs/research/threshold-mldsa65/repair.py docs/research/threshold-mldsa65/chacha-trial.txt
python3 -B docs/research/threshold-mldsa65/repair.py --driver
```

[终版验收](repair-validation.txt)中的 `source_sha256` 是 `scripts/accept_threshold_light.py` 按路径和文件内容计算的输入摘要。末轮归档中的计时快照与 E 相差三份 Rust 文件中的 13 行注释。主实验直接导出 E，在统一测试入口和计时配置下复测全部五版。

| 末轮归档的输入 | SHA-256 |
| --- | --- |
| D，`2e63635ac6b1` | `36e9bf8bda6a2c44aa9cd1e94eaec5fa293f5e069b4b3a056080f7e6521d719c` |
| E 提交前的计时快照 | `7ebb344def9567070a2fabda7472c6a802eb7b7659ea2aa8c49163dd66be0a06` |
| E，`c78840a0292a` 最终验收 | `acfe05ab8e51486347d9b5b1c3efce00e042f26f5366031fae394985873fbc1b` |

### 单独核验末轮互通与故障处理

从仓库根目录运行下面的代码。这里仅重测 D 到 E，`ref` 与 `fixed` 是该辅助实验的专用文件名。历史 [driver-runs.json](driver-runs.json) 中的 A、B 也仅表示当时的修复前、后，对应本研究的 D 和 E。

```sh
set -eu
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2
run_dir=$(mktemp -d)
printf '%s\n' "$run_dir"
ref=2e63635ac6b11ea9b78eb29895706c6afacf8cf6
fixed=c78840a0292ac6c1d71428925ba4911655d1a623
test "$(git rev-parse "$fixed^")" = "$ref"
for revision in "$ref" "$fixed"; do
  mkdir "$run_dir/$revision"
  git archive "$revision" -- .cargo .config Cargo.toml Cargo.lock crates \
    scripts/accept_threshold_light.py scripts/verify_lattice_security.py \
    docs/research/threshold-mldsa65 | tar -xf - -C "$run_dir/$revision"
  actual=$(
    cd "$run_dir/$revision"
    python3 -B -c "import sys; sys.path.insert(0,'scripts'); import accept_threshold_light as a; print(a.source_digest())"
  )
  printf '%s  %s\n' "$revision" "$actual"
  if [ "$revision" = "$ref" ]; then
    test "$actual" = 36e9bf8bda6a2c44aa9cd1e94eaec5fa293f5e069b4b3a056080f7e6521d719c
  else
    test "$actual" = acfe05ab8e51486347d9b5b1c3efce00e042f26f5366031fae394985873fbc1b
  fi
done
study="$run_dir/$fixed/docs/research/threshold-mldsa65"
python3 -B "$study/repair.py"
python3 -B "$study/repair.py" --driver
```

在同一 shell 中继续重测。保留各快照的 `.cargo/config.toml`，使用相同的 Rust 工具链，串行运行 Cargo，不覆盖 `RUSTFLAGS`。每次构建后立即复制可执行文件，避免后续构建改写测量对象。结果写入临时目录，单槽和四槽计时只运行 `traffic::timing_samples`。

```sh
for revision in "$ref" "$fixed"; do
  (
    cd "$run_dir/$revision"
    cargo test --locked -p qtn-mpc --test signing_study --no-run --message-format=json \
      > "$run_dir/$revision.jsonl"
  )
  python3 -B "$study/repair.py" --save-binary "$run_dir/$revision.jsonl" "$run_dir/$revision.test"
done
python3 -B "$study/check_backends.py" "$run_dir/$fixed.jsonl"
python3 -B "$study/repair.py" "$run_dir/new.txt" \
  --measure "$run_dir/$ref.test" "$run_dir/$fixed.test"
```

[后端对照脚本](check_backends.py)从本地 Cargo 构建报告定位已锁定的 RustCrypto AES 源码与库，用 `rustc` 单独编译临时软件后端。工作区构建参数不变。[对照程序](interop.rs)比较 513 个连续 128 位字，并让软件后端接收原生发牌的种子，核对 3、9、11 方的 921,330 个基域值及混合份额重构。长度覆盖 1、159、160、161、256、4,096 和 87,300。单元测试补充 OpenSSL 已知答案和拒绝错误套件。这里只使用同一台 ARM 主机，未完成跨物理架构多机测试。

### 驱动器的独立对照

[驱动器记录](driver-runs.json)使用两个版本中同名的 `issuer::parallel_receive_fans_out_concurrently_across_selected_workers` 用例。每次启动一个新测试进程，9 个模拟工作进程接收各自的消息，全部到达屏障后才回复。测试要求驱动器提交锁定动作。墙钟时间包含进程与线程创建、临时目录、测试密钥、帧编码、投票、断言和清理。终版另检查确实发起锁批准。该口径无法单独识别调度函数的耗时，也未计入签名计量表。

预热一组 ABBA、BAAB，随后重复五组，每个版本保留 20 次。整项用例中位数由 49.508 ms 增至 50.066 ms（+1.13%），范围分别为 46.898 至 60.585 ms 和 46.939 至 54.685 ms。运行 `python3 -B docs/research/threshold-mldsa65/repair.py --driver` 可复算中位数与范围。重测时在本节准备好的临时目录下依次执行以下命令。两份测试二进制的哈希随记录保存，未归档可执行文件。

```sh
for revision in "$ref" "$fixed"; do
  (
    cd "$run_dir/$revision"
    cargo test --locked -p qtn-core -p qtn-mpc -p qtn-node --lib --bin qtn-signer \
      --no-run --message-format=json > "$run_dir/$revision-driver.jsonl"
  )
  python3 -B "$study/repair.py" --driver --save-binary \
    "$run_dir/$revision-driver.jsonl" "$run_dir/$revision-driver.test"
done
python3 -B "$study/repair.py" --driver "$run_dir/driver-new.json" \
  --measure "$run_dir/$ref-driver.test" "$run_dir/$fixed-driver.test"
```

### 回归、安全边界与升级

`c78840a0292a` 的[验收记录](repair-validation.txt)列出 44 项定向回归、8 项研究测试、13 项验收脚本自测及工作区检查。轻量验收的参数、签名、成对种子派生、网络、恢复和 vetKD 六项全部通过。

`parallel_receive` 用模拟工作进程覆盖健康并行、超时、退出、拒绝及多份投诉。缺员时禁止请求锁定，完成的答复仍可持久化。工作进程独立核验、全票打开许可、WAL 屏障及最终标准验签保持不变。该实验没有测量远端争议证明耗时。

同一仪式的节点统一升级，关闭在途尝试、清空易失库存，保留金库与 WAL。安全结论依赖正文第 14 至 19 节和附录 B 的假设。固定关系、幂和及二元奇偶矩阵的误差界适用于不同检查，不能直接用作整套协议的安全位数。

## 首轮优化的历史对照

| 版本 | Git 提交（完整 SHA） | 论文与实验记录 |
| --- | --- | --- |
| 基线版本 | `6e3e36c81e9b31c042ec6c5751e2d27032a2f99c` | 附录 A 的源码行号、早期计量与 [before.txt](before.txt) |
| 优化版本 | `28841c8c9265b7efd0dd5612210440a63c90996c` | 第 10 节与补篇第 5.2 节分析的方法、[after.txt](after.txt) 与 [poll.txt](poll.txt) |

优化版本的直接父提交是基线版本。两者的 `Cargo.lock` 与 `.cargo/config.toml` 相同。以下历史数据中的“修订版”均指 `28841c8c9265`。[packed.txt](packed.txt) 对应只改编码与 VSS 的中间版，构造方法见下文。补篇第 7 节是隔离实验。

复核时按表中的提交定位实现，后续文档提交不会改变实验版本。[验证记录](validation.txt) 中的 `source_sha256` 由 `scripts/accept_threshold_light.py` 对验收输入计算，可用于核对优化版本。两份排版 PDF 位于工作区 `output/pdf/`，该目录按项目设置忽略。Markdown、原始计数与复算脚本均在本目录。

### 早期测量范围

本批次按基线、中间版和第一轮优化的顺序采样，每版各 5 次单槽与 3 次四槽。仅用于首轮变更的分析。主实验中这两个提交都已用终版计量器重测。

测量环境为 macOS 27.3 arm64、rustc 1.99.1、`fips204` 0.5.1。均使用同一依赖锁、工作区 ISA 配置和 `profile.test`，每次仅运行一个 Cargo 进程。9 方和 11 方各指同一进程中参与工作的线程。每对进程内参与者使用独立 FIFO。每阶段的 `max_sender` 取该阶段发送量最大的参与者，不对各阶段最大值求和。

`timing_samples` 每组依次测量 9 方和 11 方单槽，在前 3 组后追加四槽准备。每次单槽先以相同的确定性公开向量选出成功候选并经 `fips204` 验签，重新分享响应，运行独立的新鲜掩码协议。绑定、候选判定、生成真实签名的全票及释放均在后一计时窗口内。每个参与者的最终签名必须逐字节匹配参考值。组内各阶段的线程都在开始下一阶段前收齐。计数排除自发自收、驱动器转发、封装和许可分发。屏障使用测试回调，未测量实际金库、冷启动、持久化写入、共识、提前准备的命中率或真实网络。单槽结果是成功条件下的数据，四槽只测准备。

### 复算早期归档数据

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

### 重测首次优化（仅限 `28841c8c9265` 快照）

`performance.py` 按早期协议的分块、轮数和签名计数校验。五版主实验使用上面的 `cumulative.py`。若历史源码快照尚无文档脚本，先把本目录的脚本与归档文本复制到快照中的相同位置。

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
