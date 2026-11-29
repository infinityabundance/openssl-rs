#!/usr/bin/env python3
"""Independent reduction of the retained dudect raw samples.

Reads the (i, class, cycles) CSV written by dudect_dso and reproduces the
Welch statistics dudect reports: the raw test, the cropped-percentile tests and
the second-order test, with the sample counts of the max-|t| bucket.  This is a
check on the harness log, not a substitute for dudect: the percentile schedule
is transcribed from third_party/dudect/dudect.h.

usage: analyze_dudect.py CSV [CSV ...]
"""
import csv
import json
import math
import sys


def welch(vals):
    """vals: list of (class, x).  Returns (t, n0, n1, mean0, mean1)."""
    n = [0, 0]
    mean = [0.0, 0.0]
    m2 = [0.0, 0.0]
    for c, x in vals:
        n[c] += 1
        d = x - mean[c]
        mean[c] += d / n[c]
        m2[c] += d * (x - mean[c])
    if n[0] < 2 or n[1] < 2:
        return float("nan"), n[0], n[1], mean[0], mean[1]
    var0 = m2[0] / (n[0] - 1)
    var1 = m2[1] / (n[1] - 1)
    den = math.sqrt(var0 / n[0] + var1 / n[1])
    t = (mean[0] - mean[1]) / den if den != 0 else float("nan")
    return t, n[0], n[1], mean[0], mean[1]


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return float("nan")
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def analyse(path):
    rows = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            rows.append((int(r["class"]), int(r["cycles"])))
    times = sorted(x for _, x in rows)

    # dudect's percentile schedule.
    pcts = []
    for i in range(100):
        which = 1 - pow(0.5, 10 * (i + 1) / 100)
        pos = int(len(times) * which)
        pos = min(pos, len(times) - 1)
        pcts.append(times[pos])

    usable = [(c, x) for i, (c, x) in enumerate(rows) if i >= 10 and x >= 0]
    t_raw, n0, n1, m0, m1 = welch(usable)

    best = (abs(t_raw), "raw", n0 + n1, t_raw, n0, n1)
    for idx, p in enumerate(pcts):
        sub = [(c, x) for (c, x) in usable if x < p]
        t, a, b, _, _ = welch(sub)
        if not math.isnan(t) and abs(t) > best[0]:
            best = (abs(t), f"crop{idx}", a + b, t, a, b)

    # Second-order (centered product), as dudect does for n > 10000.
    second = None
    if n0 > 10000:
        sub = [(c, ((x - m0) if c == 0 else (x - m1)) ** 2) for c, x in usable]
        t2, a, b, _, _ = welch(sub)
        second = {"t": t2, "n0": a, "n1": b}
        if abs(t2) > best[0]:
            best = (abs(t2), "second_order", a + b, t2, a, b)

    classes = [x for c, x in rows if c == 0]
    classes1 = [x for c, x in rows if c == 1]
    return {
        "file": path,
        "measurements": len(rows),
        "class0": len(classes),
        "class1": len(classes1),
        "mean_class0": sum(classes) / len(classes) if classes else None,
        "mean_class1": sum(classes1) / len(classes1) if classes1 else None,
        "median_class0": median(classes),
        "median_class1": median(classes1),
        "usable_after_dudect_filter": len(usable),
        "raw": {"t": t_raw, "n0": n0, "n1": n1},
        "second_order": second,
        "max_abs_t": {"bucket": best[1], "t": best[3], "n0": best[4],
                      "n1": best[5], "n": best[2]},
    }


def main(argv):
    out = [analyse(p) for p in argv[1:]]
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
