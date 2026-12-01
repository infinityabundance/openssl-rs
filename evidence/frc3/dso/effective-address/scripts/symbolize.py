#!/usr/bin/env python3
"""Attribute every differing cache line to the function that touched it.

Usage: symbolize.py DIFFERING_LINES.json SUBJECT.so.symtab OUT.txt

Instruction offsets in the differing-lines record are object-relative.  Each is
resolved to the containing FUNC symbol (smallest interval containing it) from
the subject's .symtab; when an offset is not in the subject DSO the function is
reported as "<non-subject>" (a libc or harness access performed inside the
region).
"""
import json
import re
import subprocess
import sys
from collections import defaultdict

_HEXID = re.compile(r"\[[0-9a-f]{16}\]")


def symbols(so):
    out = subprocess.run(["readelf", "-sW", so], capture_output=True, text=True).stdout
    syms = []
    for line in out.splitlines():
        f = line.split()
        if len(f) < 8 or f[3] != "FUNC" or f[6] == "UND":
            continue
        try:
            val, size = int(f[1], 16), int(f[2])
        except ValueError:
            continue
        syms.append((val, size, f[7]))
    syms.sort()
    return syms


def resolve(syms, off):
    best = None
    for val, size, name in syms:
        if val <= off < val + size:
            if best is None or size < best[1]:
                best = (val, size, name)
    return best[2] if best else "<no-symbol>"


def cxxfilt(name):
    try:
        out = subprocess.run(["c++filt", name], capture_output=True, text=True).stdout.strip()
    except OSError:
        out = name
    return _HEXID.sub("", out)


def main(diff_json, so, out):
    diffs = json.load(open(diff_json))
    syms = symbols(so)
    cache = {}

    def name(off):
        if off is None or off < 0:
            return "<non-subject>"
        if off not in cache:
            cache[off] = cxxfilt(resolve(syms, off))
        return cache[off]

    lines = ["subject .symtab: " + so, ""]
    for pair in sorted(diffs):
        d = diffs[pair]
        hist = defaultdict(int)
        detail = []
        for side in ("dso_only_a", "dso_only_b"):
            for key, occ in d[side]:
                fns = sorted({name(o[0]) for o in occ})
                for fn in fns:
                    hist[fn] += 1
                for o in occ:
                    detail.append((side[-1].upper(), key[0], key[1] * 64,
                                   o[0], o[1], o[2], name(o[0])))
        lines.append(f"== {pair}")
        for fn, c in sorted(hist.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"   {c:4d} line(s)  {fn}")
        for side, cls, lineaddr, off, daddr, op, fn in sorted(detail):
            lines.append(f"     {side} {cls:5s} line={lineaddr:#x} "
                         f"instr={('-' if off is None else hex(off))} "
                         f"data={daddr} {op:1s} {fn}")
        lines.append("")
    open(out, "w").write("\n".join(lines) + "\n")
    print("\n".join(lines[:60]))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
