#!/usr/bin/env python3
"""Parse per-instruction callgrind dumps and compare dynamic instruction vectors.

The claim under test is not "the totals are equal" but "every instruction
address has the same execution count".  This tool therefore builds a map
{(object, instruction address) -> self execution count} for each run and reports
the addresses whose counts differ.

Callgrind format notes (Valgrind 3.19, "Callgrind Format Specification"):
  * a regular cost line is SELF (exclusive) cost at that instruction;
  * the cost line that immediately follows a `calls=` line is the CALL-ARC
    INCLUSIVE cost and is NOT part of the caller's self cost, so it is skipped;
  * `jump=`/`jcnd=` lines carry no self cost;
  * instruction addresses are object-relative, and a `*`/`+N`/`-N` subposition
    is relative to the last cost line's subposition.

Usage:
  compare_instr.py DATA_DIR
Writes  <DATA_DIR>/../logs/compare.txt
        <DATA_DIR>/../logs/differing-addresses.json
and prints the human table to stdout.
"""
from __future__ import annotations

import json
import os
import re
import sys

POS_RE = re.compile(r"^[+-]?(\d+|0x[0-9a-fA-F]+)$")
SPEC_RE = re.compile(r"^\((\d+)\)(?:\s+(.*))?$")

EXPERIMENTS = {
    "limbs":  ["limbs_c0", "limbs_c1", "limbs_c2", "limbs_c3"],
    "weight": ["weight_c0", "weight_c1", "weight_c2"],
    "nonce":  ["nonce_c0", "nonce_c1", "nonce_c2", "nonce_c3", "nonce_c4"],
    "digest": ["digest_c0", "digest_c1", "digest_c2", "digest_c3"],
    "negctl": ["negctl_c0", "negctl_c1"],
    "calib":  ["calib_c0", "calib_c1"],
}


def _resolve(tok: str, base: int | None) -> int:
    if tok == "*":
        if base is None:
            raise ValueError("* before any absolute subposition")
        return base
    if tok.startswith("+"):
        return base + int(tok[1:], 0)
    if tok.startswith("-"):
        return base - int(tok[1:], 0)
    return int(tok, 0)


def _spec(val: str, idmap: dict[int, str]) -> str:
    m = SPEC_RE.match(val)
    if not m:
        return val
    ident = int(m.group(1))
    name = m.group(2)
    if name is not None:
        idmap[ident] = name
        return name
    return idmap.get(ident, f"<id:{ident}>")


def parse(path: str):
    """Return (counts, labels, meta).

    counts: {(object, instr): self_count}
    labels: {(object, instr): (function, source_file, line)}
    meta:   {'total': int, 'positions': [...], 'objects': set}
    """
    ob_id, fl_id, fn_id = {}, {}, {}
    cur_ob = cur_fl = cur_fn = None
    base = None
    skip_cost = False
    counts: dict[tuple[str, int], int] = {}
    labels: dict[tuple[str, int], tuple[str, str, int]] = {}
    jumps: dict[tuple[str, int, int], tuple[int, int]] = {}
    positions = ["line"]
    total = 0

    def resolve_list(toks):
        out = []
        for i in range(len(positions)):
            out.append(_resolve(toks[i], base[i] if base is not None else None))
        return out

    header_re = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]*:")
    with open(path, "r", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line:
                continue
            if line.startswith("#"):
                continue
            # Header lines may follow the events line (e.g. summary:), so
            # classify them structurally rather than by position in the file.
            if header_re.match(line):
                if line.startswith("positions:"):
                    positions = line.split(":", 1)[1].split()
                continue

            first = line.split(None, 1)[0]
            if line.startswith("calls="):
                skip_cost = True
                continue
            if line.startswith("jump="):
                toks = line.split()
                cnt = int(toks[0][len("jump="):], 0)
                if base is not None:
                    tgt = resolve_list(toks[1:])
                    key = (cur_ob, base[0], tgt[0])
                    ex, tk = jumps.get(key, (0, 0))
                    jumps[key] = (ex + cnt, tk + cnt)
                continue
            if line.startswith("jcnd="):
                toks = line.split()
                ex_s, tk_s = toks[0][len("jcnd="):].split("/")
                ex, tk = int(ex_s, 0), int(tk_s, 0)
                if base is not None:
                    tgt = resolve_list(toks[1:])
                    key = (cur_ob, base[0], tgt[0])
                    pex, ptk = jumps.get(key, (0, 0))
                    jumps[key] = (pex + ex, ptk + tk)
                continue
            if "=" in first and not POS_RE.match(first):
                key, val = line.split("=", 1)
                val = val.lstrip()
                if key in ("ob", "cob"):
                    cur = _spec(val, ob_id)
                    if key == "ob":
                        cur_ob = cur
                    continue
                if key in ("fl", "fi", "fe", "cfi", "cfl"):
                    cur = _spec(val, fl_id)
                    if key in ("fl", "fi", "fe"):
                        cur_fl = cur
                    continue
                if key in ("fn", "cfn"):
                    cur = _spec(val, fn_id)
                    if key == "fn":
                        cur_fn = cur
                    continue
                continue

            toks = line.split()
            npos = len(positions)
            pos = []
            for i in range(npos):
                v = _resolve(toks[i], base[i] if base is not None else None)
                pos.append(v)
            base = pos
            costs = toks[npos:]
            cost = int(costs[0], 0) if costs else 0
            if skip_cost:
                # The call-arc inclusive cost line: positions update the base,
                # the cost is not self cost.
                skip_cost = False
                continue
            key = (cur_ob, pos[0])
            counts[key] = counts.get(key, 0) + cost
            total += cost
            if cur_fn is not None:
                line_no = pos[1] if len(pos) > 1 else 0
                labels[key] = (cur_fn, cur_fl or "", line_no)

    return counts, labels, {
        "total": total,
        "positions": positions,
        "objects": sorted({k[0] for k in counts if k[0]}),
        "jumps": jumps,
    }


def annotate_total(annot: str) -> int | None:
    try:
        with open(annot, "r", errors="replace") as fh:
            for line in fh:
                if "PROGRAM TOTALS" in line:
                    m = re.match(r"\s*([\d,]+)", line)
                    if m:
                        return int(m.group(1).replace(",", ""))
    except OSError:
        pass
    return None


def diff(a: dict, b: dict):
    keys = set(a) | set(b)
    diffs = []
    for k in keys:
        ca = a.get(k, 0)
        cb = b.get(k, 0)
        if ca != cb:
            diffs.append((k, ca, cb))
    diffs.sort(key=lambda x: (-abs(x[1] - x[2]), x[0][0] or "", x[0][1]))
    return diffs


def main(argv):
    data = argv[1] if len(argv) > 1 else "."
    logs = os.path.join(os.path.dirname(data.rstrip("/")), "logs")
    os.makedirs(logs, exist_ok=True)

    parsed = {}
    parse_errors = {}
    for tag in {t for tags in EXPERIMENTS.values() for t in tags} | {
        "limbs_c3_repeatA", "limbs_c3_repeatB"
    }:
        path = os.path.join(data, tag + ".data.1")
        if not os.path.exists(path):
            path = os.path.join(data, tag + ".data")
        if not os.path.exists(path):
            parse_errors[tag] = "missing"
            continue
        counts, labels, meta = parse(path)
        at = annotate_total(os.path.join(data, tag + ".annotate.txt"))
        parsed[tag] = (counts, labels, meta)
        if at is not None and at != meta["total"]:
            parse_errors[tag] = f"parser total {meta['total']} != annotate {at}"

    out = []
    out.append("# Machine-relational per-instruction comparison\n")
    out.append("Counts are self (exclusive) dynamic instruction counts per "
               "(ELF object, object-relative instruction address).\n")
    out.append("`ndiff` is the number of addresses whose counts differ; the "
               "claim is `ndiff == 0`, not total equality.\n")

    out.append("## Parse/validation\n")
    out.append(f"runs parsed: {len(parsed)}\n")
    for tag in sorted(parse_errors):
        out.append(f"- {tag}: {parse_errors[tag]}\n")
    out.append("")
    out.append("| run | total Ir (self) | distinct addresses | annotate total |")
    out.append("|---|---:|---:|---:|")
    for tag in sorted(parsed):
        counts, labels, meta = parsed[tag]
        at = annotate_total(os.path.join(data, tag + ".annotate.txt"))
        out.append(f"| {tag} | {meta['total']} | {len(counts)} | {at} |")
    out.append("")

    json_records = {"experiments": {}, "parse_errors": parse_errors}

    def compare(tag0, tag1):
        c0 = parsed[tag0][0]
        c1 = parsed[tag1][0]
        j0 = parsed[tag0][2]["jumps"]
        j1 = parsed[tag1][2]["jumps"]
        d = diff(c0, c1)
        jkeys = set(j0) | set(j1)
        jd = [k for k in jkeys if j0.get(k) != j1.get(k)]
        return {
            "pair": [tag0, tag1],
            "total0": sum(c0.values()),
            "total1": sum(c1.values()),
            "delta": sum(c0.values()) - sum(c1.values()),
            "ndiff": len(d),
            "jump_sites": len(jkeys),
            "jump_diff": len(jd),
            "jump_diffs": [
                {
                    "object": k[0],
                    "from": f"0x{k[1]:x}",
                    "to": f"0x{k[2]:x}",
                    "counts0": j0.get(k),
                    "counts1": j1.get(k),
                }
                for k in jd[:50]
            ],
            "jump_diffs_truncated": max(0, len(jd) - 50),
            "max_abs_delta": max((abs(x[1] - x[2]) for x in d), default=0),
            "diffs": [
                {
                    "object": k[0],
                    "address": f"0x{k[1]:x}",
                    "count0": ca,
                    "count1": cb,
                    "delta": ca - cb,
                    "function": (parsed[tag0][1].get(k) or parsed[tag1][1].get(k) or ("?", "", 0))[0],
                    "file": (parsed[tag0][1].get(k) or parsed[tag1][1].get(k) or ("?", "", 0))[1],
                    "line": (parsed[tag0][1].get(k) or parsed[tag1][1].get(k) or ("?", "", 0))[2],
                }
                for k, ca, cb in d
            ],
        }

    for exp, tags in EXPERIMENTS.items():
        present = [t for t in tags if t in parsed]
        if len(present) < 2:
            continue
        out.append(f"## {exp}\n")
        out.append("| pair | total A | total B | Δtotal | ndiff | jdiff | max |Δ| |")
        out.append("|---|---:|---:|---:|---:|---:|---:|")
        exp_records = []
        for i in range(len(present)):
            for j in range(i + 1, len(present)):
                r = compare(present[i], present[j])
                exp_records.append(r)
                out.append(
                    f"| {present[i]} vs {present[j]} | {r['total0']} | "
                    f"{r['total1']} | {r['delta']:+d} | {r['ndiff']} | "
                    f"{r['jump_diff']} | {r['max_abs_delta']} |"
                )
        out.append("")
        # Show differing addresses (bounded) for any pair that differs.
        for r in exp_records:
            if r["ndiff"] == 0:
                continue
            out.append(f"### differing addresses: {r['pair'][0]} vs {r['pair'][1]}\n")
            out.append("| object | address | function | line | count A | count B | Δ |")
            out.append("|---|---|---|---:|---:|---:|---:|")
            for e in r["diffs"][:25]:
                out.append(
                    f"| {os.path.basename(e['object'] or '?')} | {e['address']} | "
                    f"{e['function']} | {e['line']} | {e['count0']} | "
                    f"{e['count1']} | {e['delta']:+d} |"
                )
            if r["ndiff"] > 25:
                out.append(f"\n… {r['ndiff'] - 25} more (full list in "
                           f"differing-addresses.json)\n")
            out.append("")
        json_records["experiments"][exp] = exp_records

    # Determinism control: the same class, run twice.
    det_tags = [t for t in ("limbs_c3", "limbs_c3_repeatA", "limbs_c3_repeatB")
                if t in parsed]
    if len(det_tags) >= 2:
        out.append("## determinism (same class, repeated run)\n")
        out.append("| pair | ndiff | jdiff | Δtotal |")
        out.append("|---|---:|---:|---:|")
        det_records = []
        for i in range(len(det_tags)):
            for j in range(i + 1, len(det_tags)):
                r = compare(det_tags[i], det_tags[j])
                det_records.append(r)
                out.append(f"| {det_tags[i]} vs {det_tags[j]} | {r['ndiff']} | "
                           f"{r['jump_diff']} | {r['delta']:+d} |")
        out.append("")
        json_records["determinism"] = det_records

    text = "\n".join(out) + "\n"
    with open(os.path.join(logs, "compare.txt"), "w") as fh:
        fh.write(text)
    with open(os.path.join(logs, "differing-addresses.json"), "w") as fh:
        json.dump(json_records, fh, indent=1)
        fh.write("\n")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
