"""QTN successful-slot traffic versus Triptych §8.1. All counters use bytes."""

import json
import re
import sys
from pathlib import Path

from analyze import chunks, prepare


def triptych(n):
    # ML-DSA-65, Tables 2 and 5 and Appendix 8.1, r = 1.
    g = n - 1
    nz, nw, b = 1280, 1536, 9
    labels = (nz + nw) * (b + 1)
    gates = labels - 1
    rounds = [
        n * g * (nw * 4 // 8 + 10),
        n * g * (labels // 8 + 10),
        g * (labels * 16 + nz * 23 // 8 + 10),
        g * (16 + nz * 20 // 8),
    ]
    return dict(
        rounds=rounds,
        total=sum(rounds),
        mean_sender=sum(rounds) / n,
        evaluator_round3_in=rounds[2],
        # Tables and shared-input labels only. Other offline work is extra.
        evaluator_offline_in=g * (4 * gates * (1 + n * 16) + labels * 16),
    )


def prepare_model(n, slots, *, packed=False, reblock=False):
    # The historical test-only transcode preserves the 48-byte schedule.
    # The revised implementation sets both flags and sizes VSS by wire bytes.
    size = 18 if packed else 48
    width = 262144 // (n * (size if reblock else 48))
    block = 2 * (width // 2) if reblock else min(512, width)
    masks = 1280 * slots
    vss, products = 1, 0
    for take in chunks(masks, block):
        vss += 1
        for k in chunks(take, width // 2):
            products += 1
            vss += (4 * k + width - 1) // width + 1
    limbs = (n + (n + 1) // 2) * (1 + 7 * masks) + 5 * masks
    sent = (n - 1) * (size * limbs + 32 * vss + 64 * products)
    return dict(per_sender=sent, exchanges=3 * vss + 5 * products)


def read_counts(log):
    result = {}
    for line in log.splitlines():
        match = re.search(r"traffic parties=(\d+) phase=(\w+) rounds=(\d+) "
                          r"payload=(\d+) signatures=(\d+) max_sender=(\d+)", line)
        if not match:
            continue
        n, phase, steps, payload, auth, peak = match.groups()
        key = int(n), phase
        item = tuple(map(int, (steps, payload, auth, peak)))
        if key in result:
            assert result[key] == item, ("traffic changed across runs", key)
        result[key] = item
    for case in ("accepted_slot_traffic", "compact_preparation_traffic"):
        assert f"test traffic::{case} ... ok" in log
    return result


def compare(n, counts):
    original = counts[n, "prepare"]
    compact = counts[n, "packed"]
    for packed, row in [(False, original), (True, compact)]:
        predicted = prepare_model(n, 1, packed=packed)
        assert row == (predicted["exchanges"], n * predicted["per_sender"],
                       0, predicted["per_sender"])
    phases = [counts[n, name] for name in ("bind", "check", "release")]
    steps, data, auth, _ = map(sum, zip(*phases))
    online = data + auth
    qtn = original[1] + online
    paper = triptych(n)
    return dict(
        qtn_post_prepare_bytes=online, qtn_post_prepare_exchanges=steps,
        qtn_post_prepare_per_sender=online / n, qtn_signatures=auth,
        check_fraction=(phases[1][1] + phases[1][2]) / online,
        prepare_fraction=original[1] / qtn, prepare_saving=1 - compact[1] / original[1],
        measured_stages_saving=(original[1] - compact[1]) / qtn,
        measured_per_sender_before=qtn / n, measured_per_sender_after=(online + compact[1]) / n,
        byte_ratio=online / paper["total"], payload_only_ratio=data / paper["total"],
        triptych=paper,
        four_slot_prepare=dict(
            current=prepare_model(n, 4),
            packed=prepare_model(n, 4, packed=True),
            packed_reblocked=prepare_model(n, 4, packed=True, reblock=True),
        ),
    )


if __name__ == "__main__":
    # Verify against every ML-DSA-65 communication figure in Table 6.
    for n, mb in [(2, "0.47"), (4, "1.42"), (8, "3.44"), (16, "7.90"),
                  (32, "18.5"), (64, "46.2")]:
        assert f'{triptych(n)["total"] / 1e6:.{len(mb.split(".")[1])}f}' == mb
    for n in (9, 11):
        for width in (1, 2, 4, 8, 16):
            assert prepare_model(n, width)["per_sender"] == prepare(n, width)["bytes"]
    inp = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("triptych-observations.txt")
    rows = read_counts(inp.read_text(encoding="utf-8"))
    print(json.dumps({n: compare(n, rows) for n in (9, 11)}, indent=2))
