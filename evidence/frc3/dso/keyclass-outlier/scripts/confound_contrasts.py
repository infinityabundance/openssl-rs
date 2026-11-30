#!/usr/bin/env python3
"""Confound contrasts for the paired v2 campaign.

Reads analyse_paired.py's analysis.json (per-run records carrying
winsor_mean_d / winsor_se and raw_mean_d / raw_se) and reports, per group:
  * IVW mean difference in TSC and its standard error;
  * pairwise contrasts between groups, with z = diff / sqrt(se_a^2 + se_b^2).

The key-length contrast is limb2 - objctl: both use two separately allocated
EC_KEY objects (same object/heap confound); objctl holds the SAME scalar in
both, so what remains is the effect of the scalar's value/length.

usage: confound_contrasts.py ANALYSIS_JSON LABEL
"""
import json
import math
import sys


def ivw(rs, mean_key, se_key):
    num = 0.0
    den = 0.0
    for r in rs:
        m, se = r[mean_key], r[se_key]
        if math.isfinite(m) and math.isfinite(se) and se > 0:
            num += m / (se * se)
            den += 1.0 / (se * se)
    if den == 0:
        return float("nan"), float("nan")
    return num / den, 1.0 / math.sqrt(den)


def main(argv):
    path, label = argv[1], argv[2]
    campaign_only = len(argv) > 3 and argv[3] == "campaign"
    a = json.load(open(path))
    groups = {}
    print(f"# Confound contrasts — {label}" + (" (campaign runs only)" if campaign_only else "") + "\n")
    print("| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for exp, rs in a["per_run"].items():
        if campaign_only:
            rs = [r for r in rs if r["run"] < 900]
        if not rs:
            continue
        wm, wse = ivw(rs, "winsor_mean_d", "winsor_se")
        rm, rse = ivw(rs, "raw_mean_d", "raw_se")
        groups[exp] = (wm, wse, rm, rse)
        trials = sum(r["trials"] for r in rs)
        print(f"| {exp} | {len(rs)} | {trials} | {wm:+.4f} | {wse:.4f} | "
              f"{rm:+.3f} | {rse:.3f} |")
    print("")
    print("| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for x, y in (("limb2", "objctl"), ("limb2", "negctl"),
                 ("objctl", "negctl")):
        if x not in groups or y not in groups:
            continue
        wm1, ws1, rm1, rs1 = groups[x]
        wm2, ws2, rm2, rs2 = groups[y]
        wd = wm1 - wm2
        wse = math.sqrt(ws1 * ws1 + ws2 * ws2)
        rd = rm1 - rm2
        rse = math.sqrt(rs1 * rs1 + rs2 * rs2)
        print(f"| {x} − {y} | {wd:+.4f} | {wse:.4f} | "
              f"{(wd / wse if wse else float('nan')):+.2f} | "
              f"{rd:+.3f} | {rse:.3f} | "
              f"{(rd / rse if rse else float('nan')):+.2f} |")
    print("")
    print("`limb2 − objctl` is the key-length/value contrast with the two-object "
          "heap layout held in both arms. `limb2 − negctl` mixes the object layout "
          "with any value effect.")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
