"""Recompute the paper's tables and conservative single-encryption bound."""
import csv
import math
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
Q = (1 << 30) - (1 << 18) + 1
B2 = 268_335_000_000_000
N = 256


def records(name):
    with (ROOT / (name + ".csv")).open(encoding="utf-8") as f:
        yield from csv.DictReader(f)


def timing(name):
    results = defaultdict(dict)
    for row in records(name):
        op, i = row["operation"], int(row["batch"])
        assert i not in results[op]
        results[op][i] = int(row["elapsed_ns"]) / int(row["repeats"]) / 1000
    assert set(results) == {"raw_id", "clone", "raw_enc", "enc", "dec"}
    for op, values in results.items():
        assert set(values) == set(range(1, 16))
        samples = sorted(values.values())
        print(f"{name:6} {op:8} us  {samples[3]:9.5f} {samples[7]:9.5f} {samples[11]:9.5f}")
    return {op: sorted(v.values())[7] for op, v in results.items()}


def rounding():
    rows, norms = {}, {}
    for row in records("rounding"):
        i, l2, width, n, failed, errors = map(int, row.values())
        assert 0 < l2 <= B2 and norms.setdefault(i, l2) == l2
        assert (i, width) not in rows and n == 256
        assert failed <= n and failed <= errors <= failed * N
        rows[i, width] = n, failed, errors
    assert len(rows) == 24
    for d in [30, 29, 28, 27, 26, 17]:
        n, failures, wrong = (sum(v) for v in zip(*(rows[i, d] for i in range(4))))
        size = (42 * N * d) // 8 + N
        print(f"{d} bits   {size} B   {failures}/{n} failures   {wrong}/{n*N} wrong bits")
        if d == 30:
            assert not wrong
        if d == 17:
            assert failures == n
    # The current code uses a rounded reciprocal for c_v, not division by q.
    reciprocal = ((1 << 40) + Q // 2) // Q
    assert reciprocal == 1024
    rounding_bound = math.ceil(Q / 512 + (1 << 30) - Q + 0.5)
    threshold = Q // 4 - rounding_bound
    log2_bound = math.log2(2 * N) - threshold**2 / (4 * (1 + B2) * math.log(2))
    print("epsilon_v <=", rounding_bound, "T =", threshold, "log2 bound =", log2_bound)
    typical = math.sqrt(42 * N) * 150_000
    print("17-bit scale heuristic", Q * typical / ((1 << 17) * math.sqrt(12)))
    for days in (1095, 1096):
        pulses = days * 86400 // 600
        print(days, pulses, pulses * 5, (1 << 20) - 4096 - pulses * 5, pulses * 29568)


def cache_storage():
    # Section 8.1 counts only the three arrays owned by CachedMpkNtt.
    b_packed = 6 * 30 * N * 30 // 8
    b_ntt = 6 * 30 * N * 4
    ab_t_mont_centered = 42 * 6 * N * 4
    per_key = b_packed + b_ntt + ab_t_mont_centered
    assert per_key == 615_168
    for count in (128, 32):
        size = count * per_key
        print(f"{count} cached MPKs   {size} B   {size / (1 << 20):.2f} MiB")


if __name__ == "__main__":
    rounding()
    cache_storage()
    before, after = timing("before"), timing("after")
    for op in before:
        print(f"{op:8} median before/after = {before[op] / after[op]:.3f}")
