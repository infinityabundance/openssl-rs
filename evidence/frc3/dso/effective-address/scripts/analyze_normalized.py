#!/usr/bin/env python3
"""Normalise the pair differences by per-instruction address translation.

Raw cache-line sets differ across classes for two unrelated reasons:

 1. heap layout: the caller's pre-region allocation sizes shift whole
    allocations to different addresses (a *caller* channel, G4), and
 2. operand shape: stage_magnitude's absent-limb rule changes the offset a
    load reads inside the operand's own allocation (the channel under test).

A translation of the whole heap leaves every instruction's *relative* access
pattern unchanged.  So for each instruction that appears in both runs we
compare the sorted data addresses and ask whether the difference is a single
constant (translation) or not (a changed effective address).  Instructions with
a non-constant delta are the address channel; everything else is layout.
"""
import gzip
import json
import os
import sys
from collections import defaultdict


def open_region(path):
    return gzip.open(path, "rt") if path.endswith(".gz") else open(path)


def load(path):
    base = None
    acc = defaultdict(list)  # instr offset -> [(op, daddr), ...] in execution order
    with open_region(path) as f:
        for line in f:
            if line.startswith("P subject="):
                base = int(line.split("=", 1)[1], 16)
            elif line.startswith("A "):
                _, i, op, d, s = line.split()
                acc[int(i, 16) - base].append((op, int(d, 16)))
    return base, acc


def pair(ra, rb):
    const = defaultdict(set)   # instr -> set of constant deltas
    varying = {}               # instr -> (deltas seen)
    for off in sorted(set(ra) & set(rb)):
        if len(ra[off]) != len(rb[off]):
            varying[off] = [("count", len(ra[off]), len(rb[off]))]
            continue
        ds = [b[1] - a[1] for a, b in zip(sorted(ra[off]), sorted(rb[off]))]
        const[off].update(ds)
        if len(set(ds)) > 1:
            varying[off] = sorted(set(ds))
    # histogram of the constant per-instruction delta
    hist = defaultdict(int)
    for off, ds in const.items():
        if len(ds) == 1:
            hist[next(iter(ds))] += 1
    return const, varying, hist


def main(trace_dir, pairs_file):
    names = ["limbs_0", "limbs_1", "limbs_2", "limbs_3",
             "weight_0", "weight_1", "weight_2",
             "nonce_0", "nonce_1", "nonce_2", "nonce_3", "nonce_4",
             "digest_0", "digest_1", "digest_2", "digest_3",
             "calib_0", "calib_1", "negctl_0", "negctl_1"]
    recs = {}
    for n in names:
        recs[n] = load(os.path.join(trace_dir, n + ".region.gz"))[1]

    wanted = [(a, b) for a in names for b in names if a < b
              and (_group(a) == _group(b) or {a, b} == {"nonce_2", "digest_0"})]
    out = []
    for a, b in wanted:
        const, varying, hist = pair(recs[a], recs[b])
        top = sorted(hist.items(), key=lambda kv: -kv[1])[:3]
        out.append(dict(a=a, b=b, shared_instr=len(set(recs[a]) & set(recs[b])),
                        varying_instr=len(varying),
                        varying_offsets=sorted(varying),
                        delta_histogram=[[d, c] for d, c in top]))
    with open(pairs_file, "w") as f:
        json.dump(out, f, indent=1)
    for r in out:
        print(f"{r['a']:9s} vs {r['b']:9s} shared={r['shared_instr']:5d} "
              f"varying_instr={r['varying_instr']:4d} hist={r['delta_histogram']}")
        if r["varying_instr"] and r["varying_instr"] < 12:
            print("     offsets:", " ".join(hex(o) for o in r["varying_offsets"]))


def _group(n):
    return n.split("_")[0]


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
