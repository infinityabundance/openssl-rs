#!/usr/bin/env python3
"""Compare Lackey data-address traces across the MRT class matrix.

Input: filtered region traces from scripts/lackey_region.pl.

For every class we form:
  * the set of cache lines (64 B) touched by data accesses whose *instruction*
    is in the subject DSO                      -> "dso lines"  (primary)
  * the same over every instruction in the region -> "all lines" (includes
    libc malloc/free, whose addresses track allocation, not operand shape)
  * the same two sets at 8-byte granularity
  * the lines touched by the *operand staging* page only: the four masked-index
    loads of the out-of-line stage_magnitude, which stages the caller's `kinv`.
All sets are compared over every pair in each class population.
"""
import gzip
import json
import os
import sys
from collections import defaultdict

DSO_SIZE = 0x814000            # last PT_LOAD vaddr + memsz
STACK_LO = 0x1FF0000000
KINV_SITES = {0x3FAC55, 0x3FAC86, 0x3FACB9, 0x3FACEC}
M_SITES = {0x3FAAAE, 0x3FAADB, 0x3FAB0A, 0x3FAB39}
R_SITES = {0x3FAE07, 0x3FAE34, 0x3FAE63}


def open_region(path):
    return gzip.open(path, "rt") if path.endswith(".gz") else open(path)


def load(path):
    base = None
    instrs = set()
    acc = []
    meta = {}
    with open_region(path) as f:
        for line in f:
            if line.startswith("P subject="):
                base = int(line.split("=", 1)[1], 16)
            elif line.startswith("M "):
                instrs.add(int(line[2:], 16))
            elif line.startswith("A "):
                _, i, op, d, s = line.split()
                acc.append((int(i, 16), op, int(d, 16), int(s)))
            elif line.startswith("Z "):
                meta = dict(kv.split("=", 1) for kv in line[2:].split())
    return dict(base=base, instrs=instrs, acc=acc, meta=meta)


def daddr_class(base, a):
    if base <= a < base + DSO_SIZE:
        return "dso"
    if a >= STACK_LO:
        return "stack"
    return "heap"


def lines(rec, subject_only, gran):
    base = rec["base"]
    out = defaultdict(set)
    for iaddr, op, daddr, size in rec["acc"]:
        in_dso = base <= iaddr < base + DSO_SIZE
        if subject_only and not in_dso:
            continue
        out[(daddr_class(base, daddr), daddr // gran)].add(
            (iaddr - base if in_dso else None, daddr, op, size))
    return out


def operand(rec, sites):
    """Return [(base, offsets, addresses)] per staging call, in order."""
    base = rec["base"]
    seq = [(i - base, d) for (i, op, d, s) in rec["acc"] if (i - base) in sites]
    calls = []
    n = len(sites)
    for j in range(0, len(seq) - n + 1, n):
        grp = seq[j:j + n]
        if sorted(x[0] for x in grp) != sorted(sites):
            break
        b = grp[0][1]
        calls.append(dict(base=b, offsets=[x[1] - b for x in grp],
                          addrs=[x[1] for x in grp]))
    return calls


def main(trace_dir, out_dir):
    names = sorted(f[:-len(".region.gz")] for f in os.listdir(trace_dir)
                   if f.endswith(".region.gz"))
    recs = {n: load(os.path.join(trace_dir, n + ".region.gz")) for n in names}

    summary, operands = {}, {}
    for n, r in recs.items():
        d64 = lines(r, True, 64)
        a64 = lines(r, False, 64)
        d8 = lines(r, True, 8)
        a8 = lines(r, False, 8)
        kcalls = operand(r, KINV_SITES)
        mcalls = operand(r, M_SITES)
        rcalls = operand(r, R_SITES)
        summary[n] = dict(
            dso_instr=len(r["instrs"]), region_instr=int(r["meta"]["instr_total"]),
            accesses=len(r["acc"]),
            dso_lines64=len(d64), all_lines64=len(a64),
            dso_lines8=len(d8), all_lines8=len(a8),
            kinv_calls=len(kcalls), m_calls=len(mcalls), r_calls=len(rcalls),
            kinv_base=sorted({c["base"] for c in kcalls}),
            kinv_base_mod64=sorted({c["base"] % 64 for c in kcalls}),
            kinv_offsets=sorted({tuple(c["offsets"]) for c in kcalls}),
        )
        operands[n] = dict(
            kinv=[dict(base=hex(c["base"]), base_mod64=c["base"] % 64,
                       offsets=c["offsets"],
                       lines64=sorted({a // 64 for a in c["addrs"]}),
                       addrs=[hex(a) for a in c["addrs"]]) for c in kcalls],
            m=[dict(base=hex(c["base"]), base_mod64=c["base"] % 64,
                    offsets=c["offsets"],
                    lines64=sorted({a // 64 for a in c["addrs"]}),
                    addrs=[hex(a) for a in c["addrs"]]) for c in mcalls],
            r=[dict(base=hex(c["base"]), base_mod64=c["base"] % 64,
                    offsets=c["offsets"],
                    lines64=sorted({a // 64 for a in c["addrs"]}),
                    addrs=[hex(a) for a in c["addrs"]]) for c in rcalls],
        )

    groups = {
        "limbs": ["limbs_0", "limbs_1", "limbs_2", "limbs_3"],
        "weight": ["weight_0", "weight_1", "weight_2"],
        "nonce": ["nonce_0", "nonce_1", "nonce_2", "nonce_3", "nonce_4"],
        "digest": ["digest_0", "digest_1", "digest_2", "digest_3"],
        "calib": ["calib_0", "calib_1"],
        "negctl": ["negctl_0", "negctl_1"],
        "cross": ["nonce_2", "digest_0"],
    }
    rows, diffs = [], {}
    for g, mem in groups.items():
        for i in range(len(mem)):
            for j in range(i + 1, len(mem)):
                a, b = mem[i], mem[j]
                ra, rb = recs[a], recs[b]
                def delta(xa, xb):
                    return len(set(xa) - set(xb)) + len(set(xb) - set(xa))
                d64a, d64b = lines(ra, True, 64), lines(rb, True, 64)
                a64a, a64b = lines(ra, False, 64), lines(rb, False, 64)
                k64a = {a // 64 for c in operand(ra, KINV_SITES) for a in c["addrs"]}
                k64b = {a // 64 for c in operand(rb, KINV_SITES) for a in c["addrs"]}
                row = dict(group=g, a=a, b=b,
                           instr_delta=delta(ra["instrs"], rb["instrs"]),
                           dso64=delta(d64a, d64b), all64=delta(a64a, a64b),
                           dso8=delta(lines(ra, True, 8), lines(rb, True, 8)),
                           all8=delta(lines(ra, False, 8), lines(rb, False, 8)),
                           kinv64=delta(k64a, k64b))
                rows.append(row)
                if row["dso64"] or row["all64"] or row["instr_delta"] or row["kinv64"]:
                    def side(x, y):
                        return [[list(k), sorted(([o[0] if o[0] is not None else -1,
                                                  hex(o[1]), o[2], o[3]] for o in v))]
                                for k, v in
                                sorted(((k, x[k]) for k in set(x) - set(y)),
                                       key=lambda kv: (kv[0][0], kv[0][1]))]
                    diffs[f"{a}__vs__{b}"] = dict(
                        dso_only_a=side(d64a, d64b), dso_only_b=side(d64b, d64a),
                        all_only_a=side(a64a, a64b), all_only_b=side(a64b, a64a),
                        instr_only_a=sorted(ra["instrs"] - rb["instrs"]),
                        instr_only_b=sorted(rb["instrs"] - ra["instrs"]))

    os.makedirs(out_dir, exist_ok=True)
    json.dump(dict(classes=summary), open(os.path.join(out_dir, "summary.json"), "w"),
              indent=1, sort_keys=True)
    json.dump(operands, open(os.path.join(out_dir, "operand.json"), "w"),
              indent=1, sort_keys=True)
    json.dump(diffs, open(os.path.join(out_dir, "differing-lines.json"), "w"),
              indent=1, sort_keys=True)

    hdr = ("pair                       instrΔ  dso64  all64  kinv64   dso8   all8")
    lines_out = [hdr, "-" * len(hdr)]
    for r in rows:
        lines_out.append(f"{r['a']+' vs '+r['b']:24s} {r['instr_delta']:7d} "
                         f"{r['dso64']:6d} {r['all64']:6d} {r['kinv64']:7d} "
                         f"{r['dso8']:6d} {r['all8']:6d}")
    table = "\n".join(lines_out) + "\n"
    open(os.path.join(out_dir, "pairs.txt"), "w").write(table)
    print(table)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
