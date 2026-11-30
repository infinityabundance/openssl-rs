#!/usr/bin/env python3
"""Attribution supplement for the machine-relational comparison.

Symbolizes the differing addresses against the UNSTRIPPED companion (same
build-id) and records the two attribution limits that matter for reading the
result:

  * inlining: an address range can carry an inlined callee and its enclosing
    function at the same machine address;
  * identical-code folding (ICF) / symbol aliases: several distinct source-level
    functions can share one address range in this stripped DSO.

Neither limit changes the instruction-count comparison (an address is an
address); both limit how much a single address can be attributed to one source
function.

Usage: symbolize.py DATA_DIR UNSTRIPPED_DSO OUT_TXT
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

KEY_FUNCS = [
    "sign_sig_impl",
    "try_sign_scalar",
    "sign_adopted",
    "P256Scalar>::mul",
    "mont_reduce_into",
    "from_canonical_reduced",
    "import_scalar",
    "from_bytes",
    "divide_fallible",
    "sign_sig_err",
]


def nm_symbols(dso):
    syms = []
    for line in subprocess.check_output(["nm", "-n", dso], text=True,
                                        errors="replace").splitlines():
        p = line.split()
        if len(p) == 3:
            try:
                syms.append((int(p[0], 16), p[2]))
            except ValueError:
                pass
    syms.sort()
    return syms


def addr2line(dso, addr):
    try:
        out = subprocess.check_output(
            ["addr2line", "-e", dso, "-f", "-C", "-i", hex(addr)],
            text=True, errors="replace").splitlines()
    except subprocess.CalledProcessError:
        return []
    frames = []
    for i in range(0, len(out) - 1, 2):
        frames.append((out[i].strip(), out[i + 1].strip()))
    return frames


def main(argv):
    data, dso, out_path = argv[1], argv[2], argv[3]
    logs = os.path.join(os.path.dirname(data.rstrip("/")), "logs")
    rec = json.load(open(os.path.join(logs, "differing-addresses.json")))
    syms = nm_symbols(dso)

    # Duplicate-address symbols (ICF / aliases).
    byaddr: dict[int, list[str]] = {}
    for a, n in syms:
        byaddr.setdefault(a, []).append(n)
    aliases = {a: ns for a, ns in byaddr.items() if len(ns) > 1}

    lines = []
    lines.append("# Attribution supplement — machine-relational comparison\n")
    lines.append(f"unstripped companion: `{dso}` (same build-id; symbols+debug only)\n")

    lines.append("## Addresses that differ (digest public control)\n")
    addr_pairs: dict[int, set[str]] = {}
    addr_delta: dict[int, int] = {}
    for r in rec.get("experiments", {}).get("digest", []):
        if r["ndiff"] == 0:
            continue
        label = f"{r['pair'][0]}/{r['pair'][1]}"
        for e in r["diffs"]:
            if e["object"].endswith("libcrypto.so.3"):
                a = int(e["address"], 16)
                addr_pairs.setdefault(a, set()).add(label)
                addr_delta[a] = e["delta"]
    lines.append("| address | Δ (one pair) | pairs differing | innermost inline frame → outermost |")
    lines.append("|---|---:|---|---|")
    for a in sorted(addr_pairs):
        frames = addr2line(dso, a)
        if frames:
            inner = f"{frames[0][0]} at {frames[0][1]}"
            outer = f"{frames[-1][0]} at {frames[-1][1]}"
            mid = "" if len(frames) <= 2 else f" …{len(frames) - 2} inlined frames… "
            chain = inner + mid + ("" if len(frames) == 1 else " → " + outer)
        else:
            chain = "?"
        pairs = ", ".join(sorted(addr_pairs[a]))
        lines.append(f"| 0x{a:x} | {addr_delta[a]:+d} | {pairs} | {chain} |")
    lines.append("")

    lines.append("\n## Key signing-path symbols (address, size from the next symbol)\n")
    lines.append("| symbol | start | next symbol start | span bytes |")
    lines.append("|---|---:|---:|---:|")
    for i, (a, n) in enumerate(syms):
        if any(k in n for k in KEY_FUNCS):
            nxt = syms[i + 1][0] if i + 1 < len(syms) else a
            lines.append(f"| {n} | 0x{a:x} | 0x{nxt:x} | {nxt - a} |")
    lines.append("")

    lines.append("\n## Identical-code folding / symbol aliases (shared addresses)\n")
    lines.append(f"{len(aliases)} addresses carry more than one symbol name.\n")
    lines.append("| address | symbols sharing it |")
    lines.append("|---|---|")
    for a in sorted(aliases)[:40]:
        shown = "<br>".join(aliases[a][:6])
        more = "" if len(aliases[a]) <= 6 else f"<br>… {len(aliases[a]) - 6} more"
        lines.append(f"| 0x{a:x} | {shown}{more} |")
    if len(aliases) > 40:
        lines.append(f"\n… {len(aliases) - 40} more shared addresses\n")
    lines.append("")

    text = "\n".join(lines) + "\n"
    with open(out_path, "w") as fh:
        fh.write(text)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
