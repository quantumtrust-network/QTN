"""Read or repeat the paired timing experiment for the threshold signer repair."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
from fractions import Fraction
from math import isqrt, log2
from pathlib import Path
from statistics import median
from time import perf_counter_ns

ORDER = ("ref-1", "fixed-1", "fixed-2", "ref-2", "fixed-3", "ref-3", "ref-4", "fixed-4")
PARTIES = (9, 11)
PHASES = ("prepare", "bind", "check", "release")
HERE = Path(__file__).resolve().parent


def save_binary(build_log, destination, target):
    """Keep a private copy before a second build can reuse its output path."""
    artifacts = (json.loads(row) for row in build_log.read_text(encoding="utf-8").splitlines())
    paths = {
        Path(item["executable"])
        for item in artifacts
        if item["reason"] == "compiler-artifact"
        and item["target"]["name"] == target
        and item.get("executable")
    }
    if len(paths) != 1:
        raise ValueError(f"expected one {target} executable in {build_log}")
    with paths.pop().open("rb") as src, destination.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    destination.chmod(0o700)


DRIVER_TEST = "issuer::parallel_receive_fans_out_concurrently_across_selected_workers"
DRIVER_ORDER = "ABBA" + "BAAB"


def driver_run(executables):
    """Wall time of the complete healthy nine-worker test, including process startup."""
    binaries = dict(zip("AB", (path.resolve() for path in executables)))
    hashes = {k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in binaries.items()}
    rows = []
    for i, side in enumerate(DRIVER_ORDER * 6):
        start = perf_counter_ns()
        run = subprocess.run(
            [str(binaries[side]), "--test-threads=1", "--exact", DRIVER_TEST],
            capture_output=True, text=True, check=True, timeout=90,
            env=dict(os.environ, CARGO_BUILD_JOBS="2", RAYON_NUM_THREADS="2"),
        )
        ns = perf_counter_ns() - start
        assert f"test {DRIVER_TEST} ... ok" in run.stdout, run.stdout
        if i >= len(DRIVER_ORDER):
            rows.append([side, ns])
    return dict(test=DRIVER_TEST, binary_sha256=hashes, warmup=DRIVER_ORDER, elapsed_ns=rows)


def driver_summary(data):
    assert data["test"] == DRIVER_TEST and data["warmup"] == DRIVER_ORDER
    assert data["binary_sha256"]["A"] != data["binary_sha256"]["B"]
    rows = data["elapsed_ns"]
    assert "".join(side for side, _ in rows) == DRIVER_ORDER * 5
    medians = {}
    for side in "AB":
        times = [ns for group, ns in rows if side == group]
        assert min(times) > 0
        medians[side] = median(times) / 1_000_000
        print(side, len(times), "samples, ms median", medians[side],
              "range", min(times) / 1_000_000, max(times) / 1_000_000)
    print("change_pct", round((medians["B"] / medians["A"] - 1) * 100, 3))


def collect(directory, executables=None):
    """Keep stdout and stderr separate, including the last release counter."""
    directory = Path(directory)
    log = []
    for run in ORDER:
        stdout = directory / f"{run}.stdout"
        data = directory / f"{run}.data"
        if executables:
            exe = executables[run.split("-")[0]]
            with stdout.open("x") as out, data.open("x") as err:
                subprocess.run(
                    [str(exe.resolve()), "--test-threads=1", "--nocapture", "--ignored",
                     "--exact", "traffic::timing_samples"],
                    check=True, stdout=out, stderr=err,
                    env=dict(os.environ, CARGO_BUILD_JOBS="2", RAYON_NUM_THREADS="2"),
                )
        lines = stdout.read_text(encoding="utf-8").splitlines()
        assert "test traffic::timing_samples ... ok" in lines
        assert any("1 passed; 0 failed" in line for line in lines)
        log.extend([f"# run={run}", data.read_text(encoding="utf-8").strip(),
                    "test traffic::timing_samples ... ok"])
    return "\n".join(log) + "\n"


def prepare(n, width):
    # Odd, minimal rosters only. One PRSS dealing and one DN07 stripe per king.
    f = (n - 1) // 2
    k, masks = n - f, 1280 * width
    products = masks + 1
    base = (masks + k - 1) // k
    ext = (masks + 5 + k - 1) // k
    common = f * (128 + 3 * base + 18 * ext) + 136 * (n - 1)
    peak = common + 18 * (products + (n - 2) * ((products + n - 1) // n))
    return peak, n * common + 36 * products * (n - 1)


def read(log):
    sections = re.split(r"^# run=([\w-]+)\n", log, flags=re.M)
    assert not sections[0] and tuple(sections[1::2]) == ORDER
    rows, counts = {}, {}
    for run, body in zip(ORDER, sections[2::2]):
        source = iter(body.splitlines())

        def record(pattern):
            line = next(source)
            match = re.fullmatch(pattern, line)
            assert match, (run, line)
            return tuple(map(int, match.groups()))

        for i in range(1, 6):
            record(f"sample={i}")
            for n in PARTIES:
                for phase in PHASES:
                    entry = record(rf"traffic parties={n} phase={phase} rounds=(\d+) "
                                   r"payload=(\d+) signatures=(\d+) max_sender=(\d+)")
                    assert counts.setdefault((n, phase), entry) == entry, (run, n, phase)
                    if phase == "prepare":
                        peak, total = prepare(n, 1)
                        assert entry == (6, total, 0, peak)
                pre, post = record(rf"timing parties={n} prep_us=(\d+) online_us=(\d+)")
                assert min(pre, post) > 0
                rows[run, n, i] = dict(pre=pre, post=post, total=pre + post)
            if i <= 3:
                for n in PARTIES:
                    rounds, peak, us = record(rf"prepare parties={n} slots=4 rounds=(\d+) "
                                              r"bytes_per_party=(\d+) elapsed_us=(\d+)")
                    assert (rounds, peak) == (6, prepare(n, 4)[0]) and us > 0
                    rows[run, n, i]["four"] = us
        assert next(source) == "test traffic::timing_samples ... ok" and not list(source)
    return rows, counts


def check_bounds(n):
    """Recompute the field certificate and conditional bounds of sections 16–19."""
    q = 8_380_417
    assert all(q % i for i in range(2, isqrt(q) + 1))
    assert (q - 1) % 6 == 0
    omega = pow(7, (q - 1) // 6, q)
    assert (omega, pow(omega, 2, q), pow(omega, 3, q)) == (949248, 949247, q - 1)
    assert pow(omega, 6, q) == 1
    assert 256 * (q - 1)**2 < 2**64
    assert 23 * 2816 * 4 + 2**22 - 1 == 4_453_375 < q
    degree = ((n + 1) // 2) * (23 * 2816 * 4 + 128 * 22)
    root_bound = Fraction(degree, q**6 - 1)
    # Four preparations and four full waves, at most one authorized opening.
    explicit = Fraction(2 * 4 + 2, q**6) + Fraction(4, 2**128) + 8 * root_bound
    return dict(omega=omega, degree=degree, log2_single=log2(root_bound),
                log2_explicit_terms_only=log2(explicit))


def summary(log):
    rows, counts = read(log)
    result = {}
    for n in PARTIES:
        phases = {p: counts[n, p] for p in PHASES}
        assert [r[0] for r in phases.values()] == [6, 1, 87, 4]
        post_bytes = sum(row[1] + row[2] for phase, row in phases.items() if phase != "prepare")
        times = {}
        for key in ("pre", "post", "total", "four"):
            def series(side):
                return [r[key] for (run, t, _), r in rows.items()
                        if run.startswith(side) and t == n and key in r]

            a, b = series("ref"), series("fixed")
            assert len(a) == len(b) == (12 if key == "four" else 20)
            times[key] = dict(
                samples=len(a), ref_ms=median(a) / 1000, fixed_ms=median(b) / 1000,
                ref_range_ms=[min(a) / 1000, max(a) / 1000],
                fixed_range_ms=[min(b) / 1000, max(b) / 1000],
                change_pct=round((median(b) / median(a) - 1) * 100, 3),
            )
        result[n] = dict(timings=times, phases=phases, post_bytes=post_bytes,
                         conditional_bounds=check_bounds(n),
                         post_ratio_to_triptych=post_bytes / ((n - 1) * (4308 * n + 457466)),
                         four_peak=prepare(n, 4)[0])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", type=Path)
    parser.add_argument("--driver", action="store_true", help="use the nine-worker qtn-signer test")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--save-binary", nargs=2, type=Path, metavar=("CARGO_JSONL", "DEST"))
    action.add_argument("--measure", nargs=2, type=Path, metavar=("REF_EXE", "FIXED_EXE"))
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable Python assertions for validation")
    if args.save_binary:
        if args.log:
            parser.error("--save-binary does not take a timing log")
        save_binary(*args.save_binary, "qtn-signer" if args.driver else "signing_study")
        raise SystemExit(0)
    if args.measure:
        if args.log is None or args.log.exists():
            parser.error("--measure requires a new output file in a fresh directory")
        if args.measure[0].samefile(args.measure[1]):
            parser.error("use separate reference and fixed binaries")
        if args.driver:
            data = driver_run(args.measure)
            driver_summary(data)
            with args.log.open("x", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.write("\n")
            raise SystemExit(0)
        directory = args.log.parent
        log = collect(directory, dict(zip(("ref", "fixed"), args.measure)))
        with args.log.open("x", encoding="utf-8") as f:
            f.write(log)
    elif args.driver:
        driver_summary(json.loads((args.log or HERE / "driver-runs.json").read_text(encoding="utf-8")))
        raise SystemExit(0)
    else:
        log = (args.log or HERE / "repair-runs.txt").read_text(encoding="utf-8")
    print(json.dumps(summary(log), indent=2))
