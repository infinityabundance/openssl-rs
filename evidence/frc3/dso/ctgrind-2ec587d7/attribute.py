#!/usr/bin/env python3
"""Resolve ctgrind XML contexts for candidate 2ec587d7 to DSO offsets and
source lines, using that candidate's retained detached DWARF.

Same reduction as evidence/frc3/dso/scripts/attribute.py, parameterized for
this subject: XML <ip> values are ASLR-varied runtime addresses; each run's
stderr records `ctgrind_dso.base=<DSO load base>`, so offset = ip - base, and
addr2line against the candidate's DWARF names inlined frames and source lines.
The measurement subject remains the stripped DSO; the DWARF companion is used
only to read that build's line table.

usage: attribute.py RAW_DIR DWARF DSO_BASENAME > attribution.json
"""
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import OrderedDict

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


def base_of(raw, case):
    err = os.path.join(raw, case + ".err")
    if not os.path.exists(err):
        return None
    for line in open(err, errors="replace"):
        m = re.search(r"ctgrind_dso\.base=(0x[0-9a-fA-F]+)", line)
        if m:
            return int(m.group(1), 16)
    return None


def addrs_for(dwarf, offsets):
    if not offsets:
        return {}
    out = subprocess.check_output(["addr2line", "-f", "-C", "-e", dwarf]
                                  + [f"0x{o:x}" for o in sorted(offsets)], text=True)
    lines = out.splitlines()
    res = {}
    for i, o in enumerate(sorted(offsets)):
        fn = lines[2 * i] if 2 * i < len(lines) else "?"
        loc = lines[2 * i + 1] if 2 * i + 1 < len(lines) else "?"
        res[o] = (fn, loc)
    return res


def main(argv):
    raw_dir, dwarf, dso_base = argv[1], argv[2], argv[3]
    cases = sorted(f for f in os.listdir(raw_dir)
                   if f.endswith(".xml") and not f.startswith("merged_"))
    raw = []
    all_offsets = set()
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
            frames = []
            st = e.find("stack")
            if st is not None:
                for fr in st.findall("frame"):
                    obj = os.path.basename(fr.findtext("obj") or "")
                    ip = fr.findtext("ip") or ""
                    try:
                        off = int(ip, 16) - base
                    except ValueError:
                        off = None
                    is_dso = obj == dso_base
                    if is_dso and off is not None and 0 <= off < 0x1000000:
                        all_offsets.add(off)
                    frames.append({
                        "fn": fr.findtext("fn") or "",
                        "obj": obj,
                        "ip": ip,
                        "off": off if is_dso else None,
                        "is_dso": is_dso,
                    })
            raw.append({"case": case, "pop": pop_of(case), "kind": kind,
                        "unique": e.findtext("unique"),
                        "count": counts.get(e.findtext("unique"), 1),
                        "frames": frames})

    addrs = addrs_for(dwarf, all_offsets)
    for r in raw:
        for fr in r["frames"]:
            o = fr["off"]
            fr["dwarf_fn"], fr["dwarf_loc"] = addrs.get(o, (None, None))

    pops = OrderedDict()
    for r in raw:
        dso = [fr for fr in r["frames"] if fr["is_dso"]]
        key = tuple((fr["fn"], fr["off"]) for fr in dso) if dso else ("<harness>",)
        p = pops.setdefault(r["pop"], OrderedDict())
        m = p.setdefault(key, {
            "count": 0, "kind": r["kind"], "cases": [],
            "dso_stack": dso,
            "harness_top": r["frames"][0]["fn"] if r["frames"] else "",
        })
        m["count"] += r["count"]
        m["cases"].append((r["case"], r["count"]))

    out = {"raw_dir": raw_dir, "dwarf": dwarf, "dso_basename": dso_base,
           "populations": {}}
    for pop, merged in pops.items():
        out["populations"][pop] = []
        for key, m in merged.items():
            out["populations"][pop].append({
                "count": m["count"],
                "kind": m["kind"],
                "cases": m["cases"],
                "harness_top": m["harness_top"],
                "top": m["dso_stack"][0] if m["dso_stack"] else None,
                "stack": m["dso_stack"],
            })
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
