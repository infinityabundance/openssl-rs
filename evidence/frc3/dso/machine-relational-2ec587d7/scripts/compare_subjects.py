#!/usr/bin/env python3
"""Compare one class run across two subjects.

Both dumps are object-relative per-instruction Callgrind profiles produced by
the SAME harness and class.  This reports:

  * region totals, distinct addresses, jump arcs for each subject;
  * per-address count equality over the union of addresses (raw addresses are
    object-relative, so a function that moved is *not* translated here; this
    number is reported only as a coarse identity check);
  * per-function self-count totals for both subjects and their delta, which is
    the attribution aid: a source change that adds or removes instructions in a
    function shows up here even when the containing address moved.

Usage: compare_subjects.py OLD_DATA_DIR NEW_DATA_DIR TAG
"""
from __future__ import annotations

import os
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compare_instr as ci  # noqa: E402


def load(data_dir: str, tag: str):
    for suffix in (".data.1", ".data"):
        path = os.path.join(data_dir, tag + suffix)
        if os.path.exists(path):
            return ci.parse(path)
    raise SystemExit(f"missing {tag} under {data_dir}")


def fn_totals(counts, labels):
    out = defaultdict(int)
    for key, value in counts.items():
        label = labels.get(key)
        out[label[0] if label else "?"] += value
    return out


def main(argv):
    old_dir, new_dir, tag = argv[1], argv[2], argv[3]
    co, lo, mo = load(old_dir, tag)
    cn, ln, mn = load(new_dir, tag)

    keys = set(co) | set(cn)
    ndiff = sum(1 for k in keys if co.get(k, 0) != cn.get(k, 0))
    jo, jn = mo["jumps"], mn["jumps"]
    jkeys = set(jo) | set(jn)
    jdiff = sum(1 for k in jkeys if jo.get(k) != jn.get(k))

    print(f"# cross-subject comparison, class `{tag}`")
    print(f"old: total {mo['total']}  addresses {len(co)}  jump arcs {len(jo)}")
    print(f"new: total {mn['total']}  addresses {len(cn)}  jump arcs {len(jn)}")
    print(f"delta total: {mn['total'] - mo['total']:+d}")
    print(f"common addresses: {len(set(co) & set(cn))}  "
          f"addresses differing in count: {ndiff}  "
          f"jump arcs differing: {jdiff}")
    print()
    fo, fn = fn_totals(co, lo), fn_totals(cn, ln)
    rows = []
    for name in set(fo) | set(fn):
        delta = fn.get(name, 0) - fo.get(name, 0)
        if delta:
            rows.append((abs(delta), delta, name))
    rows.sort(reverse=True)
    print("| function (containing symbol) | old self | new self | delta |")
    print("|---|---:|---:|---:|")
    for _, delta, name in rows[:60]:
        print(f"| {name} | {fo.get(name, 0)} | {fn.get(name, 0)} | {delta:+d} |")
    if not rows:
        print("| _(no function-level delta)_ | | | |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
