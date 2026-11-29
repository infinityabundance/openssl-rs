#!/usr/bin/env python3
"""Reduce the retained key-class dudect CSVs and emit a table + JSON.

The percentile schedule and the Welch update are transcribed from
courts/phase18/timing/third_party/dudect/dudect.h, matching
evidence/frc3/dso/scripts/analyze_dudect.py.  This script adds per-class
descriptive statistics and a within-run split-half t so a single run's
stability is visible without pooling across cores.

Terminology:
  raw t        -- Welch t on the uncropped samples after dudect's own
                  (i >= 10, cycles >= 0) filter.
  max |t|      -- the largest |t| over the 100 cropped tests and the
                  second-order test.  This is a MAXIMUM OVER ~101 TESTS and is
                  therefore a multiple-testing statistic, not a p-value.
  split-half   -- raw t recomputed on the first and second half of the usable
                  samples in time order; a stable effect keeps its sign/magnitude.

usage: summarize_keyclass.py RAW_DIR LOG_DIR OUT_JSON OUT_MD
"""
import csv
import glob
import gzip
import json
import math
import os
import re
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
        return float("nan"), n[0], n[1], mean[0], mean[1], float("nan"), float("nan")
    var0 = m2[0] / (n[0] - 1)
    var1 = m2[1] / (n[1] - 1)
    den = math.sqrt(var0 / n[0] + var1 / n[1])
    t = (mean[0] - mean[1]) / den if den != 0 else float("nan")
    return t, n[0], n[1], mean[0], mean[1], math.sqrt(var0), math.sqrt(var1)


def mannwhitney_z(vals):
    """Mann-Whitney U z, tie-corrected.  Negative z => class 1 tends smaller."""
    data = sorted(vals, key=lambda t: t[1])  # sort by value, not by class
    n = len(data)
    ranks = [0.0] * n
    i = 0
    tie_term = 0.0
    while i < n:
        j = i
        while j + 1 < n and data[j + 1][1] == data[i][1]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        t = j - i + 1
        tie_term += t ** 3 - t
        for k in range(i, j + 1):
            ranks[k] = avg
        i = j + 1
    n0 = sum(1 for c, _ in data if c == 0)
    n1 = n - n0
    if n0 == 0 or n1 == 0:
        return float("nan")
    r1 = sum(ranks[k] for k in range(n) if data[k][0] == 1)
    u1 = r1 - n1 * (n1 + 1) / 2.0
    mu = n0 * n1 / 2.0
    var = n0 * n1 / 12.0 * ((n + 1) - tie_term / (n * (n - 1)))
    return (u1 - mu) / math.sqrt(var) if var > 0 else float("nan")


def winsor_t(vals, q):
    """Welch t after capping every sample at the q-quantile (robust to the
    interrupt-driven right tail that dominates the raw mean)."""
    xs = sorted(x for _, x in vals)
    if not xs:
        return float("nan")
    thr = xs[min(int(len(xs) * q), len(xs) - 1)]
    t, _, _, _, _, _, _ = welch([(c, min(x, thr)) for c, x in vals])
    return t


def winsor75_diff(vals):
    """Winsorized mean difference (class0 - class1) in TSC ticks."""
    xs = sorted(x for _, x in vals)
    if not xs:
        return float("nan")
    thr = xs[min(int(len(xs) * 0.75), len(xs) - 1)]
    c0 = [min(x, thr) for c, x in vals if c == 0]
    c1 = [min(x, thr) for c, x in vals if c == 1]
    if not c0 or not c1:
        return float("nan")
    return sum(c0) / len(c0) - sum(c1) / len(c1)


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return float("nan")
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def open_csv(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", newline="")
    return open(path, newline="")


def analyse(path):
    rows = []
    with open_csv(path) as f:
        for r in csv.DictReader(f):
            rows.append((int(r["i"]), int(r["class"]), int(r["cycles"])))
    rows.sort()

    classes0 = [x for _, c, x in rows if c == 0]
    classes1 = [x for _, c, x in rows if c == 1]

    usable = [(c, x) for i, c, x in rows if i >= 10 and x >= 0]
    t_raw, n0, n1, m0, m1, sd0, sd1 = welch(usable)

    times = sorted(x for _, x in usable)
    pcts = []
    for i in range(100):
        which = 1 - pow(0.5, 10 * (i + 1) / 100)
        pos = int(len(times) * which)
        pcts.append(times[min(pos, len(times) - 1)])

    best = {"abs": abs(t_raw), "bucket": "raw", "t": t_raw, "n0": n0, "n1": n1}
    for idx, p in enumerate(pcts):
        sub = [(c, x) for c, x in usable if x < p]
        t, a, b, _, _, _, _ = welch(sub)
        if not math.isnan(t) and abs(t) > best["abs"]:
            best = {"abs": abs(t), "bucket": f"crop{idx}", "t": t, "n0": a, "n1": b}

    second = None
    if n0 > 10000:
        sub = [(c, ((x - m0) if c == 0 else (x - m1)) ** 2) for c, x in usable]
        t2, a, b, _, _, _, _ = welch(sub)
        second = {"t": t2, "n0": a, "n1": b}
        if abs(t2) > best["abs"]:
            best = {"abs": abs(t2), "bucket": "second_order", "t": t2, "n0": a, "n1": b}

    half = len(usable) // 2
    t_h1, _, _, _, _, _, _ = welch(usable[:half])
    t_h2, _, _, _, _, _, _ = welch(usable[half:])

    return {
        "file": os.path.basename(path),
        "measurements": len(rows),
        "class0": len(classes0),
        "class1": len(classes1),
        "mean_class0": sum(classes0) / len(classes0) if classes0 else None,
        "mean_class1": sum(classes1) / len(classes1) if classes1 else None,
        "median_class0": median(classes0),
        "median_class1": median(classes1),
        "usable": len(usable),
        "n0": n0,
        "n1": n1,
        "sd0": sd0,
        "sd1": sd1,
        "raw_t": t_raw,
        "second_order_t": second["t"] if second else None,
        "max_abs_t": best,
        "split_half_t": [t_h1, t_h2],
        "mw_z": mannwhitney_z(usable),
        "winsor75_t": winsor_t(usable, 0.75),
        "winsor75_diff": winsor75_diff(usable),
    }


LOG_RE = re.compile(r"dudect\.done .*state=(-?\d+)")


def read_log(logdir, stem):
    path = os.path.join(logdir, stem + ".log")
    out = {"state": None, "failures": None, "dudect_max_t": None}
    if not os.path.exists(path):
        return out
    with open(path, errors="replace") as f:
        for line in f:
            m = LOG_RE.search(line)
            if m:
                out["state"] = int(m.group(1))
            m2 = re.search(r"failures=(\d+)", line)
            if m2:
                out["failures"] = int(m2.group(1))
            m3 = re.search(r"max t:\s*([+-]?[0-9.]+)", line)
            if m3:
                out["dudect_max_t"] = float(m3.group(1))
    return out


NAME_RE = re.compile(r"^(\w+)_(\w+)_run(\d+)_cpu(\d+)\.csv(\.gz)?$")


def csv_stem(path):
    b = os.path.basename(path)
    return b[:-7] if b.endswith(".csv.gz") else b[:-4]


def main(argv):
    raw_dir, log_dir, out_json, out_md = argv[1:5]
    items = []
    paths = sorted(glob.glob(os.path.join(raw_dir, "*.csv"))) + \
        sorted(glob.glob(os.path.join(raw_dir, "*.csv.gz")))
    for path in paths:
        m = NAME_RE.match(os.path.basename(path))
        if not m:
            continue
        exp, mode, run, cpu = m.group(1), m.group(2), int(m.group(3)), int(m.group(4))
        rec = analyse(path)
        stem = csv_stem(path)
        rec.update({"exp": exp, "mode": mode, "run": run, "cpu": cpu, "encoding":
                    "gzip" if path.endswith(".gz") else "plain"})
        rec.update(read_log(log_dir, stem))
        items.append(rec)

    with open(out_json, "w") as f:
        json.dump(items, f, indent=2)
        f.write("\n")

    lines = []
    lines.append("# Key-class dudect reductions\n")
    lines.append("`max |t|` is the maximum over ~101 cropped/second-order tests "
                 "(a multiple-testing maximum), not a p-value.\n")
    for mode in ("fixed", "rand"):
        lines.append(f"## mode = {mode}\n")
        lines.append("| exp | run | cpu | n0/n1 | mean0 | mean1 | raw t | max \\|t\\| (bucket, n) | "
                     "MW z | winsor75 t | split-half t | dudect state | fail |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for rec in [r for r in items if r["mode"] == mode]:
            b = rec["max_abs_t"]
            lines.append(
                "| {exp} | {run} | {cpu} | {n0}/{n1} | {m0:.1f} | {m1:.1f} | {t:+.3f} | "
                "{mt:+.2f} ({bk}, {bn}) | {mw:+.2f} | {w:+.2f} | {h1:+.2f} / {h2:+.2f} | {st} | {fl} |".format(
                    exp=rec["exp"], run=rec["run"], cpu=rec["cpu"],
                    n0=rec["n0"], n1=rec["n1"],
                    m0=rec["mean_class0"], m1=rec["mean_class1"], t=rec["raw_t"],
                    mt=b["t"], bk=b["bucket"], bn=b["n0"] + b["n1"],
                    mw=rec["mw_z"], w=rec["winsor75_t"],
                    h1=rec["split_half_t"][0], h2=rec["split_half_t"][1],
                    st=rec["state"], fl=rec["failures"]))
        lines.append("")

    lines.append("## calibration\n")
    lines.append("| mode | run | cpu | n0/n1 | raw t | max \\|t\\| | dudect state |")
    lines.append("|---|---|---|---|---|---|---|")
    for rec in [r for r in items if r["mode"] in ("cmpcmp", "cmpnaive")]:
        b = rec["max_abs_t"]
        lines.append("| {m} | {r} | {c} | {n0}/{n1} | {t:+.3f} | {mt:+.2f} | {st} |".format(
            m=rec["mode"], r=rec["run"], c=rec["cpu"], n0=rec["n0"], n1=rec["n1"],
            t=rec["raw_t"], mt=b["t"], st=rec["state"]))
    lines.append("")

    lines.append("## per-experiment consistency (raw t, MW z and max |t| across runs)\n")
    lines.append("Stouffer Z = sum(t_run)/sqrt(k).  Each per-run t is an approximate "
                 "N(0,1) under the null; runs are treated as independent, which is "
                 "indicative, not a calibrated p-value.  `winsor75` caps each sample "
                 "at the run's 75th percentile, suppressing the interrupt tail that "
                 "dominates the raw mean.\n")
    lines.append("| exp | mode | runs | fires (state 0) | winsor75 + / - | Stouffer Z winsor | Stouffer Z MW | median winsor75 t | median winsor75 diff (TSC) | raw t per run |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for exp in ("len", "wt", "negctl", "objctl", "limb2"):
        for mode in ("fixed", "rand"):
            rs = sorted([r for r in items if r["exp"] == exp and r["mode"] == mode],
                        key=lambda r: r["run"])
            if not rs:
                continue
            fires = sum(1 for r in rs if r["state"] == 0)
            w = [r["winsor75_t"] for r in rs]
            mw = [r["mw_z"] for r in rs]
            pos = sum(1 for x in w if x > 0)
            neg = sum(1 for x in w if x < 0)
            zw = sum(w) / math.sqrt(len(w))
            zmw = sum(mw) / math.sqrt(len(mw))
            medw = median(w)
            medd = median([r["winsor75_diff"] for r in rs])
            rt = ", ".join(f"{r['raw_t']:+.2f}" for r in rs)
            wt = ", ".join(f"{r['winsor75_t']:+.2f}" for r in rs)
            lines.append(f"| {exp} | {mode} | {len(rs)} | {fires} | {pos} / {neg} | "
                         f"{zw:+.1f} | {zmw:+.1f} | {medw:+.2f} | {medd:+.3f} | {rt} |")
    lines.append("")

    with open(out_md, "w") as f:
        f.write("\n".join(lines))

    sys.stdout.write("\n".join(lines))
    sys.stdout.write("\n")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
