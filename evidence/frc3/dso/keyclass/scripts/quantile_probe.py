#!/usr/bin/env python3
"""Diagnostic: quantile-by-quantile class comparison for one dudect CSV.

Not part of the reported statistic; used to understand whether a cropped-test
signal is a mean shift, a variance/tail effect, or sampling noise.

usage: quantile_probe.py CSV
"""
import csv
import math
import sys


def welch(vals):
    n = [0, 0]
    mean = [0.0, 0.0]
    m2 = [0.0, 0.0]
    for c, x in vals:
        n[c] += 1
        d = x - mean[c]
        mean[c] += d / n[c]
        m2[c] += d * (x - mean[c])
    if n[0] < 2 or n[1] < 2:
        return float("nan"), n[0], n[1], 0, 0
    v0 = m2[0] / (n[0] - 1)
    v1 = m2[1] / (n[1] - 1)
    den = math.sqrt(v0 / n[0] + v1 / n[1])
    return (mean[0] - mean[1]) / den if den else float("nan"), n[0], n[1], mean[0], mean[1]


def mw_z(vals):
    """Mann-Whitney U z with tie correction; positive z => class0 stochastically larger."""
    xs = sorted(vals, key=lambda t: t[1])  # sort by value, not by class
    n = len(xs)
    ranks = [0.0] * n
    i = 0
    tie_term = 0.0
    while i < n:
        j = i
        while j + 1 < n and xs[j + 1][0] == xs[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        t = j - i + 1
        tie_term += t ** 3 - t
        for k in range(i, j + 1):
            ranks[k] = avg
        i = j + 1
    n0 = sum(1 for c, _ in xs if c == 0)
    n1 = n - n0
    r1 = sum(ranks[k] for k in range(n) if xs[k][0] == 1)
    u1 = r1 - n1 * (n1 + 1) / 2.0
    mu = n0 * n1 / 2.0
    var = n0 * n1 / 12.0 * ((n + 1) - tie_term / (n * (n - 1)))
    return (u1 - mu) / math.sqrt(var) if var > 0 else float("nan")


def main(path):
    rows = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            rows.append((int(r["i"]), int(r["class"]), int(r["cycles"])))
    rows.sort()
    vals = [(c, x) for i, c, x in rows if i >= 10 and x >= 0]

    t, n0, n1, m0, m1 = welch(vals)
    print(f"file={path}")
    print(f"n0={n0} n1={n1} raw_t={t:+.3f} mean0={m0:.2f} mean1={m1:.2f} mw_z={mw_z(vals):+.3f}")

    allx = sorted(x for _, x in vals)
    n = len(allx)
    print("quantile  threshold  n0_below n1_below  frac0  frac1   t_below")
    for q in (5, 10, 15, 20, 25, 30, 40, 50, 60, 70, 75, 80, 90, 95):
        thr = allx[min(int(n * q / 100), n - 1)]
        below = [(c, x) for c, x in vals if x < thr]
        tb, a, b, _, _ = welch(below)
        print(f"{q:6d}%  {thr:9d}  {a:9d} {b:9d}  {a/n0:6.4f} {b/n1:6.4f}  {tb:+8.3f}")

    # Winsorized (cap at the 75th percentile) Welch t: a single robust statistic.
    thr = allx[int(n * 0.75)]
    cap = [(c, min(x, thr)) for c, x in vals]
    tw, _, _, _, _ = welch(cap)
    print(f"winsor75_t={tw:+.3f}")

    # Central bulk only: drop the slowest 25% from each class independently.
    for keep in (0.5, 0.75):
        sub = []
        for c in (0, 1):
            xs = sorted(x for cc, x in vals if cc == c)
            cut = xs[int(len(xs) * keep)]
            sub += [(cc, x) for cc, x in vals if cc == c and x < cut]
        tk, a, b, _, _ = welch(sub)
        print(f"per-class-fastest-{int(keep*100)}%_t={tk:+.3f} (n0={a} n1={b})")


if __name__ == "__main__":
    main(sys.argv[1])
