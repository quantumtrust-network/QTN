"""Recompute the paper's tables from aggregate observations. Python stdlib only."""

import json
import math
import re
import statistics
import sys
from pathlib import Path

SLOTS = 16
WIDTHS = (1, 2, 4, 8, 16)
P = 1 / 5.1  # FIPS 204, Table 1. An illustrative independent-slot model.


def chunks(n, cap):
    return (min(n - start, cap) for start in range(0, n, cap))


def prepare(t, b):
    """Per active sender, excluding self, envelopes, signatures and transport."""
    assert t in (9, 11) and b in WIDTHS
    w = 262144 // (48 * t)
    masks = 1280 * b
    vss, products = 1, 0  # one VSS for alpha
    for count in chunks(masks, min(512, w)):
        vss += 1  # fresh masks
        for k in chunks(count, w // 2):
            products += 1
            vss += math.ceil(4 * k / w) + 1  # random shares, then products
    payload = 48 * ((t + (t + 1) // 2) * (1 + 7 * masks) + 5 * masks)
    sent = (t - 1) * (payload + 32 * vss + 64 * products)
    return dict(vss=vss, products=products, exchanges=3 * vss + 5 * products,
                bytes=sent, MiB=sent / 2**20, min_Mbps=8 * sent / 35e6)


def policy(b, p=P):
    q = 1 - p
    m = min(b, 4)
    hit = 1 - q**SLOTS
    batches = hit / (1 - q**b)
    checked = m * hit / (1 - q**m)
    return dict(width=b, first_hit=1 - q**b, bundle_hit=hit, batches=batches,
                prepared=b * batches, checked=checked, commands=1 + 2 * batches,
                max_fully_rejected_bundles=min(12, 150 // (1 + 2 * SLOTS // b)),
                ica_ciphertext_bytes_per_batch=9 * 13 * (1104 + 3712 * b),
                mean_ica_MiB=prepare(9, b)["MiB"] * batches,
                mean_root_MiB=prepare(11, b)["MiB"] * batches)


def cluster_summary(values):
    """Descriptive t interval across 16 independently seeded key fixtures."""
    assert len(values) == 16
    mean = statistics.mean(values)
    half = 2.13144954556 * statistics.stdev(values) / math.sqrt(len(values))
    return dict(mean=mean, low=mean - half, high=mean + half)


def timings(log):
    # The initial runs use different sets of binaries. Keep their observations
    # in the log, but use only the matched repeats for the timing summary.
    section = log.split("# Timing pairs", 1)[-1]
    elapsed = [int(us) / 1000 for us in re.findall(r"elapsed_us=(\d+)", section)]
    online = []
    for n, duration, unit in re.findall(
        r"nine-party unified online vector: (\d+) exchanges, ([.\d]+)(ms|s|µs)", section
    ):
        assert int(n) == 132
        online.append(float(duration) * {"s": 1000, "ms": 1, "µs": 0.001}[unit])
    if "# Timing pairs" in log:
        assert len(online) == len(elapsed) == 5
    return dict(
        preparation_ms=elapsed,
        preparation_median_ms=statistics.median(elapsed),
        online_vector_ms=online,
        online_vector_median_ms=statistics.median(online) if online else None,
    )


def summarize(log):
    samples = re.findall(r"scalar key=(\d+) accepted=(\d+) first_or_miss=(\[[\d, ]+\])", log)
    assert sorted(int(k) for k, _, _ in samples) == list(range(16))
    counts = [int(n) for _, n, _ in samples]
    rows = [json.loads(row) for _, _, row in samples]
    assert all(len(row) == 17 and sum(row) == 64 and min(row) >= 0 for row in rows)
    assert all(64 - row[-1] <= n <= 1024 - 16 * row[-1] for row, n in zip(rows, counts))
    hist = [sum(col) for col in zip(*rows)]
    assert "intervals residues=8380417 bucket_pairs=134086672" in log
    predicted = prepare(9, 1)
    measured = re.findall(
        r"prepare parties=9 slots=1 rounds=(\d+) bytes_per_party=(\d+) elapsed_us=(\d+)", log
    )
    assert measured and all((int(r), int(b)) == (predicted["exchanges"], predicted["bytes"])
                            for r, b, _ in measured)
    by_width = []
    for b in WIDTHS:
        visits = sum(n * (1 + min(i, 15) // b) for i, n in enumerate(hist))
        by_width.append(dict(policy(b), observed_batches=visits / 1024))
    return dict(
        candidates=16384, accepted=sum(counts), first_or_miss=hist,
        slot_rate=cluster_summary([n / 1024 for n in counts]),
        bundle_rate=cluster_summary([1 - row[-1] / 64 for row in rows]),
        observed_first_four=sum(hist[:4]) / 1024,
        independent_at_observed_rate=1 - (1 - sum(counts) / 16384) ** SLOTS,
        timings=timings(log),
        cost={t: {b: prepare(t, b) for b in WIDTHS} for t in (9, 11)},
        batches=by_width, sensitivity=[policy(4, p) for p in (.15, P, .25)],
        fixed_to_slot_break_even={b: b * ((1 - P) ** -b - 1) for b in (4, 8)},
    )


if __name__ == "__main__":
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("observations.txt")
    print(json.dumps(summarize(source.read_text(encoding="utf-8")), indent=2))
