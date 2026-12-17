"""Check the three QTN implementation stages and compute medians. Stdlib only."""

import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

from triptych import prepare_model, triptych

HERE = Path(__file__).resolve().parent
PARTIES = (9, 11)
PHASES = ("prepare", "bind", "check", "release")
STAGES = ("before", "packed", "after")


def series(us):
    return dict(n=len(us), median_ms=median(us) / 1000,
                min_ms=min(us) / 1000, max_ms=max(us) / 1000)


def parse(path, packed):
    log = path.read_text(encoding="utf-8")
    assert "test traffic::timing_samples ... ok" in log, path
    samples = re.split(r"^sample=(\d+)\s*$", log, flags=re.M)
    assert samples[1::2] == list("12345")
    times = defaultdict(list)
    rows = {}
    for i, sample in enumerate(samples[2::2], 1):
        for n in PARTIES:
            matches = re.findall(
                rf"traffic parties={n} phase=(\w+) rounds=(\d+) payload=(\d+) "
                r"signatures=(\d+) max_sender=(\d+)", sample)
            assert tuple(m[0] for m in matches) == PHASES, (path, i, n)
            for phase, *values in matches:
                row = tuple(map(int, values))
                assert rows.setdefault((n, phase), row) == row, (n, phase)
            one = prepare_model(n, 1, packed=packed, reblock=packed)
            assert rows[n, "prepare"] == (one["exchanges"], n * one["per_sender"],
                                          0, one["per_sender"])
            timing = re.findall(rf"timing parties={n} prep_us=(\d+) online_us=(\d+)", sample)
            assert len(timing) == 1
            pre, online = map(int, timing[0])
            assert min(pre, online) > 0
            times[n, "prep"].append(pre)
            times[n, "post"].append(online)
            times[n, "sum"].append(pre + online)  # sum first, then take the median
            batch = re.findall(rf"prepare parties={n} slots=4 rounds=(\d+) "
                               r"bytes_per_party=(\d+) elapsed_us=(\d+)", sample)
            assert len(batch) == int(i <= 3)
            if batch:
                rounds, size, us = map(int, batch[0])
                four = prepare_model(n, 4, packed=packed, reblock=packed)
                assert (rounds, size) == (four["exchanges"], four["per_sender"]) and us > 0
                times[n, "four"].append(us)
    result = {}
    for n in PARTIES:
        post = [rows[n, p] for p in PHASES[1:]]
        online = sum(x[1] + x[2] for x in post)
        total = rows[n, "prepare"][1] + online
        result[n] = dict(
            timings={k: series(times[n, k]) for k in ("prep", "post", "sum", "four")},
            one=prepare_model(n, 1, packed=packed, reblock=packed),
            four=prepare_model(n, 4, packed=packed, reblock=packed),
            post_exchanges=sum(x[0] for x in post), post_bytes=online,
            post_signatures=sum(x[2] for x in post), total_bytes=total,
            mean_party_bytes=total / n, ratio_to_triptych_online=online / triptych(n)["total"],
        )
    return result


def residual():
    log = (HERE / "residual.txt").read_text(encoding="utf-8")
    old = (HERE / "observations.txt").read_text(encoding="utf-8")
    for name in ("public_intervals", "scalar_calibration", "residual::authenticated_residual",
                 "residual::masked_nine_bit_comparison_matches_strict_norms"):
        assert f"test {name} ... ok" in log
    assert "intervals residues=8380417 bucket_pairs=134086672" in log

    def hist(s):
        return sorted(re.findall(r"scalar key=\d+ accepted=\d+ first_or_miss=\[.*?\]", s))

    assert len(hist(log)) == 16 and hist(log) == hist(old)
    data = {}
    for reject, gates, size, build, run in re.findall(
        r"residual reject=(\w+) ands=(\d+) table_bytes=(\d+) build_us=(\d+) eval_us=(\d+)", log
    ):
        assert int(gates) == (1280 + 1536) * 10 - 1 and int(size) == int(gates) * 128
        data[reject] = dict(build_us=int(build), eval_us=int(run))
    assert set(data) == {"true", "false"}
    return data


def controlled_poll(path):
    """One fixed polling interval with real four-slot work, no network."""
    log = path.read_text(encoding="utf-8")
    assert "test controlled_poll_interval ... ok" in log
    observations = {}
    idle = {}
    for trial, n, early, prep, elapsed in re.findall(
        r"poll trial=(\d+) parties=(\d+) early=(\w+) interval_ms=1000 "
        r"prep_us=(\d+) elapsed_us=(\d+)", log
    ):
        key = int(n), int(trial), early
        assert key not in observations and early in ("true", "false")
        assert int(prep) > 0 and int(elapsed) >= max(1_000_000, int(prep))
        if early == "false":
            assert int(elapsed) >= 1_000_000 + int(prep)
        observations[key] = int(elapsed)
        idle[key] = int(elapsed) - int(prep)
    assert len(observations) == 12
    out = {}
    for n in PARTIES:
        cold = [observations[n, i, "false"] for i in range(1, 4)]
        early = [observations[n, i, "true"] for i in range(1, 4)]
        out[n] = dict(cold=series(cold), early=series(early),
                      paired_saving=series([a - b for a, b in zip(cold, early)]),
                      idle_saved=series([idle[n, i, "false"] - idle[n, i, "true"]
                                         for i in range(1, 4)]))
    return out


def compare(paths):
    trials = [parse(path, i != 0) for i, path in enumerate(paths)]
    out = {}
    for n in PARTIES:
        first, mid, last = (t[n] for t in trials)
        assert mid["one"] == last["one"] and mid["four"] == last["four"]
        assert first["post_signatures"] == mid["post_signatures"] == last["post_signatures"]
        assert first["post_bytes"] > mid["post_bytes"] > last["post_bytes"]
        assert first["post_exchanges"] >= mid["post_exchanges"] > last["post_exchanges"]

        def saving(x, y):
            return round(100 * (1 - y / x), 5)

        savings = {k: saving(first["timings"][k]["median_ms"], v["median_ms"])
                   for k, v in last["timings"].items()}
        savings.update({k: saving(first[k], last[k]) for k in ("post_bytes", "total_bytes")})
        savings["four_bytes"] = saving(first["four"]["per_sender"], last["four"]["per_sender"])
        costs = {}
        for b in (1, 2, 4, 8, 16):
            cost = prepare_model(n, b, packed=True, reblock=True)
            size = cost["per_sender"]
            costs[b] = dict(**cost, MiB=size / 2**20, min_Mbps=8 * size / 35e6)
        out[n] = dict(zip(STAGES, (first, mid, last)), saving_percent=savings,
                      revised_prepare_model=costs)
    return out


if __name__ == "__main__":
    files = [HERE / f"{key}.txt" for key in STAGES]
    if len(sys.argv) == 2:
        files[-1] = Path(sys.argv[1])
    elif len(sys.argv) == 4:
        files = list(map(Path, sys.argv[1:]))
    elif len(sys.argv) != 1:
        raise SystemExit("performance.py [after.txt | before.txt packed.txt after.txt]")
    print(json.dumps(dict(experiments=compare(files), archived_residual=residual(),
                          archived_poll=controlled_poll(HERE / "poll.txt")), indent=2))
