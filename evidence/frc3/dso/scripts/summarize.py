#!/usr/bin/env python3
"""Summarise the FRC-4 deployment-DSO memcheck XML runs.

Counts are per <error> context (Valgrind's deduplicated stack) and are weighted
by <errorcounts> for the occurrence total.  Only UninitCondition/UninitValue are
counted as taint contexts; leak records are counted separately.

usage: summarize.py RAW_DIR > summary.json
"""
import glob
import json
import os
import sys
import xml.etree.ElementTree as ET
from collections import Counter, OrderedDict


UNINIT = {"UninitCondition", "UninitValue"}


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


def one(path):
    r = ET.parse(path).getroot()
    counts = {}
    ec = r.find("errorcounts")
    if ec is not None:
        for pair in ec.findall("pair"):
            counts[pair.findtext("unique")] = int(pair.findtext("count") or "1")
    kinds = Counter()
    uninit = []
    leaks = 0
    for e in r.findall("error"):
        kind = e.findtext("kind") or ""
        kinds[kind] += 1
        if kind.startswith("Leak_"):
            leaks += 1
            continue
        if kind not in UNINIT:
            continue
        frames = []
        st = e.find("stack")
        if st is not None:
            for f in st.findall("frame"):
                frames.append((f.findtext("fn") or "",
                               f.findtext("ip") or "",
                               os.path.basename(f.findtext("obj") or "")))
        uninit.append({
            "unique": e.findtext("unique"),
            "kind": kind,
            "what": e.findtext("what") or "",
            "count": counts.get(e.findtext("unique"), 1),
            "frames": frames,
        })
    return {
        "file": os.path.basename(path),
        "annotation": "uninit_contexts",
        "uninit_contexts": len(uninit),
        "uninit_errors": sum(u["count"] for u in uninit),
        "leak_contexts": leaks,
        "kinds": dict(kinds),
        "signatures": len({tuple(f[0] for f in u["frames"]) for u in uninit}),
        "uninit": uninit,
    }


def main(argv):
    raw = argv[1] if len(argv) > 1 else "evidence/frc3/dso/raw"
    files = sorted(glob.glob(os.path.join(raw, "*.xml")))
    files = [f for f in files if not os.path.basename(f).startswith(("merged_", "callgrind"))]
    cases = OrderedDict()
    for path in files:
        name = os.path.basename(path)[:-4]
        cases[name] = one(path)

    pops = OrderedDict()
    for name, c in cases.items():
        p = pop_of(name)
        d = pops.setdefault(p, {
            "cases": [],
            "uninit_contexts": 0,
            "uninit_errors": 0,
            "signatures": set(),
            "top_frames": Counter(),
        })
        d["cases"].append(name)
        d["uninit_contexts"] += c["uninit_contexts"]
        d["uninit_errors"] += c["uninit_errors"]
        for u in c["uninit"]:
            d["signatures"].add(tuple(f[0] for f in u["frames"]))
            if u["frames"]:
                d["top_frames"][u["frames"][0][0]] += u["count"]

    for p, d in pops.items():
        d["unique_signatures"] = len(d["signatures"])
        d["signatures"] = sorted(" <- ".join(s[:6]) for s in d["signatures"])
        d["top_frames"] = dict(d["top_frames"])

    out = {"raw_dir": raw, "cases": cases, "populations": pops}
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
