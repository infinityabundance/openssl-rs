#!/usr/bin/env python3
"""Map FRC-4 deployment-DSO memcheck contexts to DSO offsets and source lines.

The XML <ip> values are absolute runtime addresses, ASLR-varied per run.  Each
run's ctgrind_dso stderr records `ctgrind_dso.base=<DSO load base>`; the offset
is ip - base.  The offset is then resolved with the retained detached DWARF
(`libcrypto.so.3.debug-2c505973...`), which names inlined frames and source
lines.  This does not turn the release DSO into a debug DSO: the measurement
subject is the stripped DSO (historically 606b63c3, now the canonical 2ec587d7
file); the DWARF companion is used only to read the retained build's line table.
The DWARF path below belongs to the historical 606b63c3 raw set; attribution for
the 2ec587d7 raw set lives in ctgrind-2ec587d7/attribute.py.

Only frames whose <obj> is the retained DSO are kept for the dedup key, so the
harness frames (which differ per run only by their base-relative offset) do not
split otherwise identical contexts.
"""
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import OrderedDict

RAW = "evidence/frc3/dso/raw"
DSO_BASE = "libcrypto.so.3"
DWARF = ("court/frc4/canonical-candidate/"
         "libcrypto.so.3.debug-2c505973307fbcaf3c0c34d0419934f68debed73c5ea1b4a5ff732d543ddecc0")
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


def base_of(case):
    err = os.path.join(RAW, case + ".err")
    if not os.path.exists(err):
        return None
    for line in open(err, errors="replace"):
        m = re.search(r"ctgrind_dso\.base=(0x[0-9a-fA-F]+)", line)
        if m:
            return int(m.group(1), 16)
    return None


def addrs_for(offsets):
    if not offsets:
        return {}
    out = subprocess.check_output(["addr2line", "-f", "-C", "-e", DWARF]
                                  + [f"0x{o:x}" for o in sorted(offsets)], text=True)
    lines = out.splitlines()
    res = {}
    for i, o in enumerate(sorted(offsets)):
        fn = lines[2 * i] if 2 * i < len(lines) else "?"
        loc = lines[2 * i + 1] if 2 * i + 1 < len(lines) else "?"
        res[o] = (fn, loc)
    return res


def main():
    cases = sorted(f for f in os.listdir(RAW)
                   if f.endswith(".xml") and not f.startswith("merged_"))
    raw = []
    all_offsets = set()
    for f in cases:
        case = f[:-4]
        base = base_of(case)
        if base is None:
            continue
        root = ET.parse(os.path.join(RAW, f)).getroot()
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
                    is_dso = obj.startswith(DSO_BASE)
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

    addrs = addrs_for(all_offsets)
    for r in raw:
        for fr in r["frames"]:
            o = fr["off"]
            fr["dwarf_fn"], fr["dwarf_loc"] = addrs.get(o, (None, None))

    # Deduplicate per population by the ordered tuple of DSO (fn, offset) frames.
    pops = OrderedDict()
    for r in raw:
        dso = [fr for fr in r["frames"] if fr["is_dso"]]
        key = tuple((fr["fn"], fr["off"]) for fr in dso) if dso else ("<harness>",)
        p = pops.setdefault(r["pop"], OrderedDict())
        m = p.setdefault(key, {
            "count": 0, "kind": r["kind"], "cases": [],
            "dso_stack": dso, "harness_top": r["frames"][0]["fn"] if r["frames"] else "",
        })
        m["count"] += r["count"]
        m["cases"].append((r["case"], r["count"]))

    out = {"dwarf": DWARF, "populations": {}}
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


if __name__ == "__main__":
    raise SystemExit(main())
