#!/usr/bin/env python3
"""Aggregate one unpaired run set (the JSON emitted by summarize_keyclass.py).

Reports, per (exp, mode):
  * runs, dudect fires (state == 0), fire rate;
  * winsor75 positive/negative split, Stouffer Z (winsor and Mann-Whitney);
  * median winsor75 t and median winsor75 difference (TSC);
  * the per-run raw t and max|t|.

Then the pre-stated unpaired recurrence criterion (KEYCLASS-OUTLIER.md §3):
a one-sided Fisher exact test of limb2 fires vs negctl fires, with the measured
same-key false-positive rate p_FP = f_N / R.

max|t| is a maximum over ~101 correlated dudect tests: a multiple-comparison
maximum, not a p-value.

usage: aggregate_unpaired.py ANALYSIS_JSON LABEL OUT_JSON OUT_MD
"""
import json
import math
import sys
from math import comb


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return float("nan")
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def fisher_greater(a, b, c, d):
    """One-sided P(X >= a) for [[a,b],[c,d]] with fixed margins."""
    n = a + b + c + d
    row1 = a + b
    col1 = a + c
    if n == 0 or row1 == 0 or col1 == 0:
        return 1.0
    lo = max(0, row1 - (n - col1))
    hi = min(row1, col1)
    p = 0.0
    denom = comb(n, row1)
    for x in range(a, hi + 1):
        if x < lo:
            continue
        p += comb(col1, x) * comb(n - col1, row1 - x) / denom
    return min(1.0, p)


def aggregate(items):
    out = {}
    for exp in ("limb2", "negctl", "objctl", "len", "wt"):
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
            out.setdefault(exp, {})[mode] = {
                "runs": len(rs),
                "fires": fires,
                "fire_rate": fires / len(rs),
                "winsor_pos": pos,
                "winsor_neg": neg,
                "stouffer_winsor": sum(w) / math.sqrt(len(w)),
                "stouffer_mw": sum(mw) / math.sqrt(len(mw)),
                "median_winsor_t": median(w),
                "median_winsor_diff": median([r["winsor75_diff"] for r in rs]),
                "raw_t": [r["raw_t"] for r in rs],
                "max_abs_t": [r["max_abs_t"]["t"] for r in rs],
                "firing_runs": [{"run": r["run"], "cpu": r["cpu"],
                                 "raw_t": r["raw_t"],
                                 "max_abs_t": r["max_abs_t"]["t"],
                                 "winsor_t": r["winsor75_t"],
                                 "mw_z": r["mw_z"]}
                                for r in rs if r["state"] == 0],
            }
    cal = {}
    for mode in ("cmpcmp", "cmpnaive"):
        rs = [r for r in items if r["mode"] == mode]
        if rs:
            cal[mode] = {
                "runs": len(rs),
                "fires": sum(1 for r in rs if r["state"] == 0),
                "max_abs_t": [r["max_abs_t"]["t"] for r in rs],
                "raw_t": [r["raw_t"] for r in rs],
            }
    return out, cal


def main(argv):
    analysis_json, label, out_json, out_md = argv[1:5]
    items = json.load(open(analysis_json))
    agg, cal = aggregate(items)

    verdict = None
    if "limb2" in agg and "negctl" in agg and "fixed" in agg["limb2"] and "fixed" in agg["negctl"]:
        L = agg["limb2"]["fixed"]
        N = agg["negctl"]["fixed"]
        R = L["runs"]
        a, b = L["fires"], L["runs"] - L["fires"]
        c, d = N["fires"], N["runs"] - N["fires"]
        p = fisher_greater(a, b, c, d)
        verdict = {
            "R_limb2": L["runs"],
            "f_limb2": L["fires"],
            "R_negctl": N["runs"],
            "f_negctl": N["fires"],
            "p_FP": N["fires"] / N["runs"],
            "fisher_one_sided_p": p,
            "recurs_above_FP": (L["fires"] > N["fires"] and p < 0.05),
        }

    out = {"label": label, "aggregate": agg, "calibration": cal,
           "unpaired_recurrence": verdict}
    with open(out_json, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")

    lines = [f"# Unpaired aggregate — {label}\n"]
    lines.append("`max|t|` is a maximum over ~101 correlated dudect tests (a "
                 "multiple-comparison maximum), not a p-value.\n")
    lines.append("| exp | mode | runs | fires | winsor +/− | Stouffer Z winsor | "
                 "Stouffer Z MW | med winsor t | med winsor ΔTSC |")
    lines.append("|---|---|---:|---:|---|---:|---:|---:|---:|")
    for exp in ("limb2", "negctl", "objctl", "len", "wt"):
        if exp not in agg:
            continue
        for mode in ("fixed", "rand"):
            if mode not in agg[exp]:
                continue
            r = agg[exp][mode]
            lines.append(f"| {exp} | {mode} | {r['runs']} | {r['fires']} | "
                         f"{r['winsor_pos']} / {r['winsor_neg']} | "
                         f"{r['stouffer_winsor']:+.1f} | {r['stouffer_mw']:+.1f} | "
                         f"{r['median_winsor_t']:+.2f} | {r['median_winsor_diff']:+.3f} |")
    lines.append("")
    lines.append("## calibration\n")
    lines.append("| mode | runs | fires | max|t| range | raw t range |")
    lines.append("|---|---:|---:|---|---|")
    for mode, r in cal.items():
        lines.append(f"| {mode} | {r['runs']} | {r['fires']} | "
                     f"{min(r['max_abs_t']):+.2f} … {max(r['max_abs_t']):+.2f} | "
                     f"{min(r['raw_t']):+.2f} … {max(r['raw_t']):+.2f} |")
    lines.append("")
    if verdict:
        lines.append("## unpaired recurrence (pre-stated criterion U)\n")
        lines.append(f"- limb2: {verdict['f_limb2']} / {verdict['R_limb2']} fires; "
                     f"negctl: {verdict['f_negctl']} / {verdict['R_negctl']} fires.")
        lines.append(f"- measured same-key false-positive rate p_FP = "
                     f"{verdict['p_FP']:.4f}.")
        lines.append(f"- one-sided Fisher exact p = "
                     f"{verdict['fisher_one_sided_p']:.4g}.")
        lines.append(f"- **recurs above the instrument's false-positive rate: "
                     f"{verdict['recurs_above_FP']}** (criterion requires "
                     f"f_limb2 > f_negctl and p < 0.05).")
        lines.append("")
    for exp in ("limb2", "negctl"):
        if exp in agg and "fixed" in agg[exp]:
            fr = agg[exp]["fixed"]["firing_runs"]
            if fr:
                lines.append(f"### {label} {exp} firing runs\n")
                lines.append("| run | cpu | raw t | max|t| | winsor t | MW z |")
                lines.append("|---|---:|---:|---:|---:|---:|")
                for x in fr:
                    lines.append(f"| {x['run']} | {x['cpu']} | {x['raw_t']:+.3f} | "
                                 f"{x['max_abs_t']:+.2f} | {x['winsor_t']:+.2f} | "
                                 f"{x['mw_z']:+.2f} |")
                lines.append("")
    with open(out_md, "w") as f:
        f.write("\n".join(lines) + "\n")
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
