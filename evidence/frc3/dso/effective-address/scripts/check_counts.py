#!/usr/bin/env python3
"""Per-address instruction counts from the region traces (M lines).

Callgrind's ndiff = 0 result (MACHINE-RELATIONAL-TIMING.md) was measured on an
earlier DSO.  The Lackey trace carries one M line per DSO instruction execution
in the region, so the same comparison is available on this subject, independently
of Callgrind: build offset -> count and compare per pair.
"""
import gzip
import os
import sys
from collections import Counter
from itertools import combinations


def counts(path):
    c = Counter()
    with gzip.open(path, "rt") as f:
        for line in f:
            if line.startswith("M "):
                c[int(line[2:], 16)] += 1
    return c


def main(trace_dir, out):
    names = sorted(f[:-len(".region.gz")] for f in os.listdir(trace_dir)
                   if f.endswith(".region.gz"))
    recs = {n: counts(os.path.join(trace_dir, n + ".region.gz")) for n in names}
    groups = {
        "limbs": ["limbs_0", "limbs_1", "limbs_2", "limbs_3"],
        "weight": ["weight_0", "weight_1", "weight_2"],
        "nonce": ["nonce_0", "nonce_1", "nonce_2", "nonce_3", "nonce_4"],
        "digest": ["digest_0", "digest_1", "digest_2", "digest_3"],
        "calib": ["calib_0", "calib_1"],
        "negctl": ["negctl_0", "negctl_1"],
    }
    rows = ["pair\taddresses_with_differing_count\ttotal_instr_a\ttotal_instr_b"]
    for g, mem in groups.items():
        for a, b in combinations(mem, 2):
            ca, cb = recs[a], recs[b]
            diff = sum(1 for k in set(ca) | set(cb) if ca.get(k, 0) != cb.get(k, 0))
            rows.append(f"{a} vs {b}\t{diff}\t{sum(ca.values())}\t{sum(cb.values())}")
    text = "\n".join(rows) + "\n"
    open(out, "w").write(text)
    print(text)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
