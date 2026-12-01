#!/usr/bin/env python3
"""Resolve every ctgrind context's innermost crate source site, for the
candidate and for the last measured subject, with one identical reduction.

The XML <ip> is a runtime address; `ip - base` (base from the run's stderr
`ctgrind_dso.base=`) indexes the retained detached DWARF.  `addr2line -i`
prints the full inline chain; the innermost frame whose path is inside the
crate source tree (`/build/src/src/`) is the site at which the decision was
made inside the crate.  Frames from Rust core/std are reported separately and
never used as a site by themselves.

usage: sites.py RAW_DIR DWARF DSO_BASENAME > sites.json
"""
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import OrderedDict

UNINIT = {"UninitCondition", "UninitValue"}
CRATE_PREFIX = "/build/src/src/"


def pop_of(name):
    if name == "probe":
        return "qualification-probe"
    if name == "cmpcmp":
        return "control-negative-cmpcmp"
    if name == "cmpnaive":
        return "control-positive-cmpnaive"
    if name.startswith("sign_full_"):
        return "P1b-sign-with-setup"
    if name.startswith("sign_"):
        return "P1-sign-tainted-d"
    if name.startswith("exd_"):
        return "P2b-ex-tainted-kinv-and-d"
    if name.startswith("ex_"):
        return "P2-ex-tainted-kinv"
    if name.startswith("digest_"):
        return "P3-tainted-digest"
    return "other"


def base_of(raw_dir, case):
    err = os.path.join(raw_dir, case + ".err")
    if not os.path.exists(err):
        return None
    for line in open(err, errors="replace"):
        m = re.search(r"ctgrind_dso\.base=(0x[0-9a-fA-F]+)", line)
        if m:
            return int(m.group(1), 16)
    return None


def inline_chain(dwarf, off):
    out = subprocess.check_output(
        ["addr2line", "-f", "-C", "-i", "-e", dwarf, f"0x{off:x}"],
        text=True).splitlines()
    return [(out[i], out[i + 1]) for i in range(0, len(out) - 1, 2)]


def main(argv):
    raw_dir, dwarf, dso_base = argv[1], argv[2], argv[3]
    cases = sorted(f for f in os.listdir(raw_dir)
                   if f.endswith(".xml") and not f.startswith("merged_"))
    cache = {}
    pops = OrderedDict()
    for f in cases:
        case = f[:-4]
        base = base_of(raw_dir, case)
        if base is None:
            continue
        root = ET.parse(os.path.join(raw_dir, f)).getroot()
        counts = {}
        ec = root.find("errorcounts")
        if ec is not None:
            for p in ec.findall("pair"):
                counts[p.findtext("unique")] = int(p.findtext("count") or "1")
        for e in root.findall("error"):
            kind = e.findtext("kind") or ""
            if kind not in UNINIT:
                continue
            st = e.find("stack")
            if st is None:
                continue
            first = st.find("frame")
            obj = os.path.basename(first.findtext("obj") or "")
            if obj != dso_base:
                # Control contexts (the harness's own naive compare) have no
                # DSO frame; record them without a site.
                pops.setdefault(pop_of(case), OrderedDict()).setdefault(
                    ("<harness>", None), {
                        "kind": kind, "count": 0, "cases": []}
                )["count"] += counts.get(e.findtext("unique"), 1)
                continue
            off = int(first.findtext("ip"), 16) - base
            if off not in cache:
                chain = inline_chain(dwarf, off)
                crate = [(fn, loc) for fn, loc in chain
                         if CRATE_PREFIX in loc]
                cache[off] = {
                    "offset": off,
                    "innermost_crate_fn": crate[0][0] if crate else None,
                    "innermost_crate_loc": crate[0][1].split(CRATE_PREFIX, 1)[-1]
                    if crate else None,
                    "crate_chain": [
                        {"fn": fn, "loc": loc.split(CRATE_PREFIX, 1)[-1]}
                        for fn, loc in crate
                    ],
                    "rust_frames": [f"{fn}@{loc.split('/library/', 1)[-1]}"
                                    for fn, loc in chain if "/library/" in loc],
                }
            info = cache[off]
            key = (info["innermost_crate_fn"], info["innermost_crate_loc"])
            m = pops.setdefault(pop_of(case), OrderedDict()).setdefault(
                key, {"kind": kind, "count": 0, "cases": [], "offsets": []})
            m["count"] += counts.get(e.findtext("unique"), 1)
            m["cases"].append([case, counts.get(e.findtext("unique"), 1)])
            m["offsets"].append(info["offset"])

    out = {"raw_dir": raw_dir, "dwarf": dwarf, "dso_basename": dso_base,
           "populations": {}}
    for pop, merged in pops.items():
        rows = []
        for (fn, loc), m in merged.items():
            rows.append({
                "site": None if fn == "<harness>" else f"{loc}",
                "fn": fn,
                "kind": m["kind"],
                "count": m["count"],
                "contexts": len(m["cases"]),
                "cases": m["cases"],
                "offsets": [f"0x{o:x}" for o in m.get("offsets", [])],
            })
        rows.sort(key=lambda r: (r["site"] or "~", r["fn"] or ""))
        out["populations"][pop] = rows
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
