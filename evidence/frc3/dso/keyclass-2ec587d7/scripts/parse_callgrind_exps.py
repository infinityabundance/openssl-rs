#!/usr/bin/env python3
"""Parse callgrind_annotate output into a class0/class1 instruction comparison.

usage: parse_callgrind.py DIR [TAG]

Reads ${DIR}/{limb2,negctl}_c{0,1}_k{200,5}.annotate.txt and reports:
  * PROGRAM TOTALS Ir per class;
  * per-function Ir for the private-scalar ingress/staging and arithmetic;
  * ΔIr = class0 - class1 at the total and per-function level.

An instruction count is deterministic; this is independent of the wall-clock
statistics in the rest of the report.
"""
import os
import re
import sys

LINE_RE = re.compile(r"^\s*([\d,]+)\s+\(\s*([\d.]+)%\)\s+(.*\S)\s*$")
INT_RE = re.compile(r"^\s*([\d,]+)\s+\(")

WANTED = [
    "import_scalar",
    "adopts_scalar",
    "stage_private_scalar",
    "stage_limbs",
    "try_sign_scalar",
    "try_sign_scalar_typed",
    "try_sign_scalar_with_typed_inverse",
    "sign_adopted",
    "P256Scalar>::mul",
    "from_canonical_reduced",
    "mont_reduce_into",
    "normalise_branchless",
    "from_bytes",
    "store_coordinate",
    "BN_bn2binpad",
]


def parse(path):
    total = None
    funcs = {}
    if not os.path.exists(path):
        return total, funcs
    with open(path, errors="replace") as f:
        for line in f:
            if "PROGRAM TOTALS" in line:
                m = INT_RE.match(line)
                if m:
                    total = int(m.group(1).replace(",", ""))
                continue
            m = LINE_RE.match(line)
            if not m:
                continue
            n = int(m.group(1).replace(",", ""))
            rest = m.group(3)
            # rest == "file:function [obj]"; take the function part.
            body = rest.split(" [", 1)[0]
            fn = body.split(":", 1)[1] if ":" in body else body
            funcs[fn] = n
    return total, funcs


def find(funcs, needle):
    for k, v in funcs.items():
        if needle in k:
            return k, v
    return None, 0


def main(argv):
    d = argv[1]
    tag = argv[2] if len(argv) > 2 else "tag"
    exps = (argv[3].split(",") if len(argv) > 3 else ["limb2", "negctl"])
    print(f"# Callgrind Ir comparison — {tag}\n")
    for k in (200, 5):
        print(f"## K = {k} signs\n")
        data = {}
        for exp in exps:
            for cls in (0, 1):
                p = os.path.join(d, f"{exp}_c{cls}_k{k}.annotate.txt")
                data[(exp, cls)] = parse(p)
        print("| exp | class | total Ir | " + " | ".join(WANTED) + " |")
        print("|---|---:|---:|" + "---:|" * len(WANTED))
        for exp in exps:
            for cls in (0, 1):
                total, funcs = data[(exp, cls)]
                cells = []
                for w in WANTED:
                    _, v = find(funcs, w)
                    cells.append(str(v))
                print(f"| {exp} | {cls} | {total if total is not None else 'missing'} | "
                      + " | ".join(cells) + " |")
        print("")
        # Deltas.
        print("| exp | metric | class0 | class1 | Δ (c0 - c1) |")
        print("|---|---|---:|---:|---:|")
        for exp in exps:
            t0, f0 = data[(exp, 0)]
            t1, f1 = data[(exp, 1)]
            if t0 is not None and t1 is not None:
                print(f"| {exp} | PROGRAM TOTALS | {t0} | {t1} | {t0 - t1:+d} |")
            for w in WANTED:
                _, v0 = find(f0, w)
                _, v1 = find(f1, w)
                if v0 or v1:
                    print(f"| {exp} | {w} | {v0} | {v1} | {v0 - v1:+d} |")
        print("")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
