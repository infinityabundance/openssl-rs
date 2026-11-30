#!/usr/bin/env python3
"""Reduce the paired ABBA raw CSVs and apply the pre-stated criterion (P).

CSV columns: trial,a1,b1,b2,a2 (class 0 in a1/a2, class 1 in b1/b2).
  d_i = (a1 + a2) - (b1 + b2)   [positive = class 0 (longer d) slower]

Per run:
  * raw paired t     = mean(d) / (sd(d) / sqrt(n))
  * winsor paired t  = the same after capping each of the four measurements at
                       the run's global 75th percentile
  * sign test z      = (2*pos - n) / sqrt(n)
  * median d, class means

Across runs (for the criterion):
  * pooled winsor paired t = inverse-variance combination of the per-run
                             winsor paired t (sum(mean_r/se_r^2) /
                             sqrt(sum(1/se_r^2))); the Stouffer Z of the per-run
                             t is reported alongside and should agree.
  * M_FP = max |winsor paired t| over the paired negctl runs.
  * limb2 corroborated iff pooled winsor t > max(3, M_FP), pooled t > 0, and
    the fraction of positive runs is >= 0.75.

max|t| is not involved here; this is a direct paired test.

usage: analyse_paired.py RAW_DIR OUT_JSON OUT_MD
"""
import glob
import gzip
import json
import math
import os
import re
import sys

NAME_RE = re.compile(r"^(\w+)_paired_run(\d+)_cpu(\d+)\.csv(\.gz)?$")


def open_csv(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt")
    return open(path)


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return float("nan")
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def tstat(xs):
    n = len(xs)
    if n < 2:
        return float("nan"), float("nan"), float("nan")
    mean = sum(xs) / n
    var = sum((x - mean) ** 2 for x in xs) / (n - 1)
    sd = math.sqrt(var)
    t = mean / (sd / math.sqrt(n)) if sd > 0 else float("nan")
    return t, mean, sd


def pct75(xs):
    s = sorted(xs)
    return s[min(int(len(s) * 0.75), len(s) - 1)]


def analyse(path):
    rows = []
    with open_csv(path) as f:
        header = f.readline()
        for line in f:
            p = line.strip().split(",")
            if len(p) != 5:
                continue
            rows.append(tuple(int(x) for x in p))
    n = len(rows)
    d = [(a1 + a2) - (b1 + b2) for _, a1, b1, b2, a2 in rows]
    raw_t, raw_mean, raw_sd = tstat(d)

    allv = []
    for _, a1, b1, b2, a2 in rows:
        allv.extend((a1, b1, b2, a2))
    thr = pct75(allv)
    dw = []
    for _, a1, b1, b2, a2 in rows:
        a1 = min(a1, thr); a2 = min(a2, thr)
        b1 = min(b1, thr); b2 = min(b2, thr)
        dw.append((a1 + a2) - (b1 + b2))
    win_t, win_mean, win_sd = tstat(dw)

    pos = sum(1 for x in d if x > 0)
    sign_z = (2 * pos - n) / math.sqrt(n) if n else float("nan")
    a_mean = sum(a1 + a2 for _, a1, _, _, a2 in rows) / (2 * n) if n else float("nan")
    b_mean = sum(b1 + b2 for _, _, b1, b2, _ in rows) / (2 * n) if n else float("nan")

    return {
        "file": os.path.basename(path),
        "trials": n,
        "raw_t": raw_t,
        "raw_mean_d": raw_mean,
        "raw_sd_d": raw_sd,
        "raw_se": raw_sd / math.sqrt(n) if n else float("nan"),
        "winsor_t": win_t,
        "winsor_mean_d": win_mean,
        "winsor_sd_d": win_sd,
        "winsor_se": win_sd / math.sqrt(n) if n else float("nan"),
        "winsor_threshold": thr,
        "median_d": median(d),
        "frac_positive": pos / n if n else float("nan"),
        "sign_test_z": sign_z,
        "class0_mean": a_mean,
        "class1_mean": b_mean,
    }


def ivw(rs, mean_key, se_key):
    """Inverse-variance combination of per-run paired means.

    combined = sum(mean_r / se_r^2) / sqrt(sum(1 / se_r^2)).
    """
    num = 0.0
    den = 0.0
    for r in rs:
        m, se = r[mean_key], r[se_key]
        if math.isfinite(m) and math.isfinite(se) and se > 0:
            num += m / (se * se)
            den += 1.0 / (se * se)
    return num / math.sqrt(den) if den > 0 else float("nan")


def stouffer(rs, key):
    ts = [r[key] for r in rs if math.isfinite(r[key])]
    return sum(ts) / math.sqrt(len(ts)) if ts else float("nan")


def group(rs, key):
    return {
        "runs": len(rs),
        "trials_total": sum(r["trials"] for r in rs),
        "raw_t": [r["raw_t"] for r in rs],
        "winsor_t": [r["winsor_t"] for r in rs],
        "pooled_raw_t_ivw": ivw(rs, "raw_mean_d", "raw_se"),
        "pooled_winsor_t_ivw": ivw(rs, "winsor_mean_d", "winsor_se"),
        "stouffer_winsor": stouffer(rs, "winsor_t"),
        "stouffer_raw": stouffer(rs, "raw_t"),
        "median_winsor_t": median([r["winsor_t"] for r in rs]),
        "median_d": median([r["median_d"] for r in rs]),
        "frac_positive_runs": sum(1 for r in rs if r["winsor_t"] > 0) / len(rs),
        "fires_raw_abs10": sum(1 for r in rs if abs(r["raw_t"]) > 10),
        "fires_winsor_abs10": sum(1 for r in rs if abs(r["winsor_t"]) > 10),
        "max_abs_winsor_t": max(abs(r["winsor_t"]) for r in rs),
        "class0_mean": median([r["class0_mean"] for r in rs]),
        "class1_mean": median([r["class1_mean"] for r in rs]),
    }


def main(argv):
    raw_dir, out_json, out_md = argv[1:4]
    paths = sorted(glob.glob(os.path.join(raw_dir, "*.csv"))) + \
        sorted(glob.glob(os.path.join(raw_dir, "*.csv.gz")))
    runs = {}
    for path in paths:
        m = NAME_RE.match(os.path.basename(path))
        if not m:
            continue
        exp, run, cpu = m.group(1), int(m.group(2)), int(m.group(3))
        rec = analyse(path)
        rec.update({"exp": exp, "run": run, "cpu": cpu})
        runs.setdefault(exp, []).append(rec)

    out = {"per_run": runs, "groups": {}}
    for exp, rs in runs.items():
        rs.sort(key=lambda r: r["run"])
        out["groups"][exp] = group(rs, "winsor_t")

    verdict = None
    if "limb2" in runs and "negctl" in runs:
        Lg = out["groups"]["limb2"]
        Ng = out["groups"]["negctl"]
        M_FP = Ng["max_abs_winsor_t"]
        thr = max(3.0, M_FP)
        corroborated = (Lg["pooled_winsor_t_ivw"] > thr
                        and Lg["stouffer_winsor"] > thr
                        and Lg["frac_positive_runs"] >= 0.75)
        verdict = {
            "M_FP_negctl_max_abs_winsor_t": M_FP,
            "threshold": thr,
            "limb2_pooled_winsor_t_ivw": Lg["pooled_winsor_t_ivw"],
            "limb2_stouffer_winsor": Lg["stouffer_winsor"],
            "limb2_frac_positive_runs": Lg["frac_positive_runs"],
            "corroborated": corroborated,
        }
        if "objctl" in runs:
            verdict["objctl_pooled_winsor_t_ivw"] = out["groups"]["objctl"]["pooled_winsor_t_ivw"]
            verdict["objctl_stouffer_winsor"] = out["groups"]["objctl"]["stouffer_winsor"]
    out["verdict"] = verdict

    with open(out_json, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")

    lines = ["# Paired ABBA reductions\n"]
    lines.append("Per trial `d_i = (a1+a2) - (b1+b2)`; positive = class 0 "
                 "(longer `d`) slower. Each run is a palindrome (ABBA/BAAB).\n")
    lines.append("| exp | runs | trials | pools raw t (IVW) | pools winsor t (IVW) | "
                 "Stouffer winsor | med winsor t | med d | +runs | max |winsor t| |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for exp in ("limb2", "negctl", "objctl"):
        if exp not in out["groups"]:
            continue
        g = out["groups"][exp]
        lines.append(f"| {exp} | {g['runs']} | {g['trials_total']} | "
                     f"{g['pooled_raw_t_ivw']:+.2f} | {g['pooled_winsor_t_ivw']:+.2f} | "
                     f"{g['stouffer_winsor']:+.2f} | {g['median_winsor_t']:+.2f} | "
                     f"{g['median_d']:+.3f} | {g['frac_positive_runs']:.2f} | "
                     f"{g['max_abs_winsor_t']:.2f} |")
    lines.append("")
    for exp in ("limb2", "negctl", "objctl"):
        if exp not in runs:
            continue
        lines.append(f"## {exp} per run\n")
        lines.append("| run | cpu | trials | raw t | winsor t | med d | frac d>0 | "
                     "sign z | class0 mean | class1 mean |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for r in runs[exp]:
            lines.append(f"| {r['run']} | {r['cpu']} | {r['trials']} | "
                         f"{r['raw_t']:+.3f} | {r['winsor_t']:+.3f} | "
                         f"{r['median_d']:+.1f} | {r['frac_positive']:.3f} | "
                         f"{r['sign_test_z']:+.2f} | {r['class0_mean']:.1f} | "
                         f"{r['class1_mean']:.1f} |")
        lines.append("")
    if verdict:
        lines.append("## pre-stated criterion (P)\n")
        lines.append(f"- M_FP = max |winsor paired t| over negctl = "
                     f"{verdict['M_FP_negctl_max_abs_winsor_t']:.2f}; threshold "
                     f"max(3, M_FP) = {verdict['threshold']:.2f}.")
        lines.append(f"- limb2 pooled winsor t (IVW) = "
                     f"{verdict['limb2_pooled_winsor_t_ivw']:+.2f}; Stouffer = "
                     f"{verdict['limb2_stouffer_winsor']:+.2f}; positive runs = "
                     f"{verdict['limb2_frac_positive_runs']:.2f}.")
        lines.append(f"- **corroborated (P): {verdict['corroborated']}**.")
        if "objctl_pooled_winsor_t_ivw" in verdict:
            lines.append(f"- objctl control: pooled winsor t = "
                         f"{verdict['objctl_pooled_winsor_t_ivw']:+.2f}, Stouffer = "
                         f"{verdict['objctl_stouffer_winsor']:+.2f}.")
        lines.append("")
    with open(out_md, "w") as f:
        f.write("\n".join(lines) + "\n")
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
