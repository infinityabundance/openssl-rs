#!/usr/bin/env python3
"""Compact headline statistics from logs/analysis.json.

usage: headline_stats.py ANALYSIS_JSON OUT_JSON
"""
import json
import math
import sys


def med(xs):
    s = sorted(xs)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def main(src, dst):
    items = json.load(open(src))
    out = {"experiments": [], "calibration": []}
    for exp in ("len", "wt", "negctl", "objctl", "limb2"):
        for mode in ("fixed", "rand"):
            rs = sorted([r for r in items if r["exp"] == exp and r["mode"] == mode],
                        key=lambda r: r["run"])
            if not rs:
                continue
            w = [r["winsor75_t"] for r in rs]
            d = [r["winsor75_diff"] for r in rs]
            mw = [r["mw_z"] for r in rs]
            fires = [r["run"] for r in rs if r["state"] == 0]
            rec = {
                "exp": exp,
                "mode": mode,
                "runs": len(rs),
                "measurements_per_run": sorted({r["measurements"] for r in rs}),
                "n0_range": [min(r["n0"] for r in rs), max(r["n0"] for r in rs)],
                "n1_range": [min(r["n1"] for r in rs), max(r["n1"] for r in rs)],
                "total_measurements_retained": sum(r["measurements"] for r in rs),
                "dudect_fires": fires,
                "winsor75_positive": sum(1 for x in w if x > 0),
                "winsor75_negative": sum(1 for x in w if x < 0),
                "winsor75_t_range": [min(w), max(w)],
                "winsor75_t_median": med(w),
                "winsor75_diff_median_tsc": med(d),
                "stouffer_winsor": sum(w) / math.sqrt(len(w)),
                "stouffer_mw": sum(mw) / math.sqrt(len(mw)),
                "mw_z_range": [min(mw), max(mw)],
                "raw_t_range": [min(r["raw_t"] for r in rs), max(r["raw_t"] for r in rs)],
                "max_abs_t_range": [min(r["max_abs_t"]["t"] for r in rs),
                                    max(r["max_abs_t"]["t"] for r in rs)],
            }
            out["experiments"].append(rec)
    for mode in ("cmpcmp", "cmpnaive"):
        rs = sorted([r for r in items if r["mode"] == mode], key=lambda r: r["run"])
        out["calibration"].append({
            "mode": mode,
            "runs": len(rs),
            "raw_t": [r["raw_t"] for r in rs],
            "max_abs_t": [r["max_abs_t"]["t"] for r in rs],
            "states": [r["state"] for r in rs],
        })
    json.dump(out, open(dst, "w"), indent=2)
    open(dst, "a").write("\n")
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
