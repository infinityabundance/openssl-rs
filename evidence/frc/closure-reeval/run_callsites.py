#!/usr/bin/env python3
"""Re-run the FRC-5 call-site inventory against the candidate DSO.

The established tool `forensics/tools/frc_callsites.py` pins the shipped DSO by
path and digest.  This runner imports it unchanged, overrides the artefact
identity only (DSO path + expected sha256), and diffs the candidate inventory
against the recorded shipped-DSO inventory.
"""
import hashlib
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "forensics/tools/frc_callsites.py"
CAND = ROOT / "court/frc4/canddf59/candidate/libcrypto.so.3.stripped"
RECORDED = ROOT / "evidence/frc5/CALL-SITES.json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def key(site):
    if site["provenance"] == "object":
        return ("object", site["caller"], site["callee"], site["kind"])
    return ("source", site["location"], site["callee"])


def main():
    digest = hashlib.sha256(CAND.read_bytes()).hexdigest()
    fr = load("frc_callsites", TOOL)
    fr.DSO = CAND
    fr.EXPECTED_SHA256 = digest
    doc = fr.collect(ROOT)
    doc["tools"] = {
        "objdump": fr.tool_version("objdump"),
        "nm": fr.tool_version("nm"),
        "readelf": fr.tool_version("readelf"),
        "python": sys.version.split()[0],
    }
    out = ROOT / "evidence/frc/closure-reeval/CALL-SITES-642d3e74.json"
    out.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print("candidate dso sha256:", digest)
    print("candidate build_id:", doc["dso"]["build_id"])
    print("candidate counts:", json.dumps(doc["counts"], sort_keys=True))
    print("candidate kernels:", json.dumps(doc["kernels"], sort_keys=True))
    print("candidate indirect:", json.dumps(doc["indirect_calls"], sort_keys=True))

    old = json.loads(RECORDED.read_text())
    okeys = Counter(key(s) for s in old["sites"])
    nkeys = Counter(key(s) for s in doc["sites"])
    print("\nrecorded counts:", json.dumps(old["counts"], sort_keys=True))
    print("key-set equal:", okeys == nkeys)
    only_old = sorted((okeys - nkeys).elements())
    only_new = sorted((nkeys - okeys).elements())
    print("sites only in recorded:", len(only_old))
    for s in only_old[:30]:
        print("  OLD-ONLY", s)
    print("sites only in candidate:", len(only_new))
    for s in only_new[:30]:
        print("  NEW-ONLY", s)

    old_by_key = {key(s): s for s in old["sites"]}
    status_changes = []
    for s in doc["sites"]:
        o = old_by_key.get(key(s))
        if o is not None and o.get("disposition") != s.get("disposition"):
            status_changes.append((key(s), o.get("disposition"), s.get("disposition")))
    print("disposition changes on common keys:", len(status_changes))
    for c in status_changes:
        print("  STATUS", c)

    # per-provenance disposition table
    for prov in ("object", "source"):
        c = Counter(s["disposition"] for s in doc["sites"] if s["provenance"] == prov)
        print(f"candidate {prov}: {dict(sorted(c.items()))}")


if __name__ == "__main__":
    main()
