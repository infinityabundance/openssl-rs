#!/usr/bin/env python3
"""Render the operand-staging table from logs/operand.json.

For each class and each staging copy, show the magnitude base, its offset within
the 64-byte line, the four load offsets, and the footprint relative to the base
line (0 = the base line only, 1 = the base line and the next one).
"""
import json
import sys
from collections import Counter


def footprint(offsets, mod64):
    return sorted({(o + mod64) // 64 for o in offsets})


def main(path, out):
    d = json.load(open(path))
    lines = []
    hist_k, hist_m = Counter(), Counter()
    for cls in sorted(d):
        lines.append(f"== {cls}")
        for group in ("kinv", "m", "r"):
            calls = d[cls][group]
            if not calls:
                lines.append(f"   {group:5s} (not executed)")
                continue
            bases = sorted({(c["base"], c["base_mod64"]) for c in calls})
            offs = sorted({tuple(c["offsets"]) for c in calls})
            fp = sorted({tuple(footprint(c["offsets"], c["base_mod64"]))
                         for c in calls})
            (hist_k if group == "kinv" else hist_m if group == "m" else Counter()).update(
                c["base_mod64"] for c in calls)
            lines.append(f"   {group:5s} calls={len(calls)} "
                         f"base(s)={[b for b, _ in bases]} "
                         f"base%64={[m for _, m in bases]} "
                         f"offsets={offs} rel-lines={fp} "
                         f"lines64={sorted({l for c in calls for l in c['lines64']})}")
    lines.append("")
    lines.append("base mod 64 over all kinv staging calls: " + str(sorted(hist_k.items())))
    lines.append("base mod 64 over all m    staging calls: " + str(sorted(hist_m.items())))
    text = "\n".join(lines) + "\n"
    open(out, "w").write(text)
    print(text)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
