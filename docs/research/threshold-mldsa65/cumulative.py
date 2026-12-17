"""Rebuild and compare the five ML-DSA-65 protocol revisions in the study."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import median

import repair
import triptych

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REVISIONS = {
    "A": "6e3e36c81e9b31c042ec6c5751e2d27032a2f99c",
    "B": "28841c8c9265b7efd0dd5612210440a63c90996c",
    "C": "22d2f98ef8be03f88ac0abeb03dfdc4c0dcc8e7a",
    "D": "2e63635ac6b11ea9b78eb29895706c6afacf8cf6",
    "E": "c78840a0292ac6c1d71428925ba4911655d1a623",
}
ORDER = ("ABCDE", "EDCBA", "CEADB", "BDAEC")
METER = ("crates/qtn-mpc/tests/signing_study.rs", "crates/qtn-mpc/tests/signing_study")
PATHS = (".cargo", ".config", "Cargo.toml", "Cargo.lock", "crates")
CASE = "traffic::timing_samples"


def export(revision, paths, destination):
    data = subprocess.check_output(["git", "archive", revision, "--", *paths], cwd=ROOT)
    subprocess.run(["tar", "-xf", "-", "-C", destination], input=data, check=True)


def build(directory):
    """Extract committed sources only. All snapshots use E's integration test."""
    for name, revision in REVISIONS.items():
        src = directory / name
        src.mkdir()
        export(revision, PATHS, src)
        export(REVISIONS["E"], METER, src)
        # A local scratch cache reuses dependencies. Force the local packages
        # to be reconsidered even when git archive preserves old mtimes.
        for path in ("crates/qtn-core/src/lib.rs", "crates/qtn-mpc/src/lib.rs", METER[0]):
            (src / path).touch()
        print("Building", name, revision, flush=True, file=sys.stderr)
        build_log = directory / f"{name}.jsonl"
        with build_log.open("x") as log:
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "qtn-mpc", "--test", "signing_study",
                 "--no-run", "--message-format=json"],
                cwd=src, check=True, stdout=log,
                env=dict(os.environ, CARGO_BUILD_JOBS="2", RAYON_NUM_THREADS="2",
                         CARGO_TARGET_DIR=str(directory / "target"),
                         CARGO_BUILD_BUILD_DIR=str(directory / "build")),
            )
        repair.save_binary(build_log, directory / f"{name}.test", "signing_study")


def measure(directory):
    records = []
    for index, order in enumerate(ORDER, 1):
        for name in order:
            print("Block", index, name, flush=True, file=sys.stderr)
            result = subprocess.run(
                [directory / f"{name}.test", "--test-threads=1", "--nocapture",
                 "--ignored", "--exact", CASE],
                cwd=directory / name, check=True, capture_output=True, text=True,
                env=dict(os.environ, CARGO_BUILD_JOBS="2", RAYON_NUM_THREADS="2"),
            )
            success = f"test {CASE} ... ok"
            assert success in result.stdout and "1 passed; 0 failed" in result.stdout
            body = result.stderr.strip()
            record = f"# block={index} code={name} commit={REVISIONS[name]}\n{body}\n{success}\n"
            (directory / f"{index}-{name}.txt").write_text(record, encoding="utf-8")
            records.append(record)
    return "".join(records)


def prepare_cost(code, n, slots):
    if code in "AB":
        packed = code == "B"
        cost = triptych.prepare_model(n, slots, packed=packed, reblock=packed)
        return cost["exchanges"], cost["per_sender"], n * cost["per_sender"]
    peak, total = repair.prepare(n, slots)
    return (7 if code == "C" else 6), peak, total


def parse(log):
    """Validate each phase, every sample and the exact sequence of commits."""
    rows = iter(log.splitlines())
    result = {n: {code: {"phases": {}, "samples": {}} for code in REVISIONS}
              for n in repair.PARTIES}
    online = {"A": (132, 133), "B": (119, 119), "C": (95, 95),
              "D": (92, 92), "E": (92, 92)}

    def read(pattern):
        line = next(rows)
        found = re.fullmatch(pattern, line)
        assert found, (pattern, line)
        return tuple(map(int, found.groups()))

    for block, order in enumerate(ORDER, 1):
        for code in order:
            assert next(rows) == f"# block={block} code={code} commit={REVISIONS[code]}"
            for sample in range(1, 6):
                assert next(rows) == f"sample={sample}"
                for j, n in enumerate(repair.PARTIES):
                    record = result[n][code]
                    phases = record["phases"]
                    for phase in repair.PHASES:
                        counts = read(rf"traffic parties={n} phase={phase} rounds=(\d+) "
                                      r"payload=(\d+) signatures=(\d+) max_sender=(\d+)")
                        assert phases.setdefault(phase, counts) == counts
                    rounds, peak, total = prepare_cost(code, n, 1)
                    assert phases["prepare"] == (rounds, total, 0, peak)
                    assert sum(phases[p][0] for p in repair.PHASES[1:]) == online[code][j]
                    prep, post = read(rf"timing parties={n} prep_us=(\d+) online_us=(\d+)")
                    assert min(prep, post) > 0
                    for key, us in (("prep", prep), ("post", post), ("total", prep + post)):
                        record["samples"].setdefault(key, []).append(us)
                if sample <= 3:
                    for n in repair.PARTIES:
                        rounds, peak, elapsed = read(
                            rf"prepare parties={n} slots=4 rounds=(\d+) "
                            r"bytes_per_party=(\d+) elapsed_us=(\d+)")
                        assert (rounds, peak) == prepare_cost(code, n, 4)[:2] and elapsed > 0
                        record = result[n][code]
                        record.update(four_exchanges=rounds, four_peak=peak)
                        record["samples"].setdefault("four", []).append(elapsed)
            assert next(rows) == f"test {CASE} ... ok"
    assert next(rows, None) is None
    return result


def comparison(a, b):
    return dict(ratio=a / b, saving_pct=100 * (1 - b / a))


def summarize(log):
    experiments = parse(log)
    for n, stages in experiments.items():
        assert stages["D"]["phases"] == stages["E"]["phases"]
        for data in stages.values():
            timings = data["timings"] = {}
            for key, numbers in data.pop("samples").items():
                assert len(numbers) == (12 if key == "four" else 20)
                size = len(numbers) // len(ORDER)
                timings[key] = dict(
                    samples=len(numbers), median_ms=median(numbers) / 1000,
                    range_ms=[min(numbers) / 1000, max(numbers) / 1000],
                    block_medians_ms=[median(numbers[i:i + size]) / 1000
                                      for i in range(0, len(numbers), size)],
                )
            for key, phases in (("post", repair.PHASES[1:]), ("total", repair.PHASES)):
                counts = [data["phases"][p] for p in phases]
                data[key + "_exchanges"] = sum(row[0] for row in counts)
                data[key + "_bytes"] = sum(row[1] + row[2] for row in counts)
            data["triptych_ratio"] = data["post_bytes"] / triptych.triptych(n)["total"]
        a, e = stages["A"], stages["E"]
        changes = {key: comparison(a["timings"][key]["median_ms"],
                                   e["timings"][key]["median_ms"])
                   for key in a["timings"]}
        for key, comparison_data in changes.items():
            left = a["timings"][key]["block_medians_ms"]
            right = e["timings"][key]["block_medians_ms"]
            comparison_data["block_ratios"] = [x / y for x, y in zip(left, right)]
        for key in ("post_bytes", "total_bytes", "four_peak", "post_exchanges",
                    "total_exchanges", "four_exchanges"):
            changes[key] = comparison(a[key], e[key])
        stages["baseline_to_final"] = changes
    return experiments


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", type=Path, default=HERE / "cumulative-runs.txt")
    parser.add_argument("--measure", action="store_true",
                        help="compile all five revisions serially and write a new log")
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions for validation")
    if args.measure:
        if args.log.exists() or not args.log.parent.is_dir():
            parser.error("use a new output filename in an existing directory")
        with tempfile.TemporaryDirectory(prefix="qtn-mldsa65-") as tmp:
            directory = Path(tmp).resolve()
            build(directory)
            data = measure(directory)
        with args.log.open("x", encoding="utf-8") as dst:
            dst.write(data)
    print(json.dumps(summarize(args.log.read_text(encoding="utf-8")), indent=2))


if __name__ == "__main__":
    main()
