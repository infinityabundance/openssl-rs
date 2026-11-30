#!/usr/bin/env python3
"""Re-run the FRC-6 witness search for OpenSSH and curl against the candidate DSO.

The established tool `forensics/tools/frc_consumer.py` pins the shipped DSO by
path and digest.  This runner imports it unchanged and overrides only the
artefact identity.
"""
import hashlib
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "forensics/tools/frc_consumer.py"
CAND = ROOT / "court/frc4/canddf59/candidate/libcrypto.so.3.stripped"
RECORDED = ROOT / "evidence/frc6/WITNESSES.json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    digest = hashlib.sha256(CAND.read_bytes()).hexdigest()
    fc = load("frc_consumer", TOOL)
    fc.DSO = CAND
    fc.EXPECTED_DSO = digest
    results = {}
    for family in ("family:openssh", "family:curl"):
        doc = fc.build(family)
        results[family] = doc
        print(f"== {family}")
        print("  dso:", doc["dso"])
        print("  imported:", doc["imported_symbol_count"])
        print("  counts:", doc["counts"])
        print("  kernels:", json.dumps(doc["kernels"], sort_keys=True))
        linked = [s for s in doc["sites"] if s["witness_level"] == "LINKED"]
        for s in linked[:10]:
            print("  LINKED", s["imported_symbol"], s["callee"], s["depth"])
        if len(linked) > 10:
            print(f"  ... {len(linked) - 10} more LINKED")
    results["_meta"] = {
        "tool": {"path": "forensics/tools/frc_consumer.py",
                 "override": "DSO path and expected digest only"},
        "dso": {"path": str(CAND.relative_to(ROOT)), "sha256": digest,
                "build_id": results["family:openssh"]["dso"]["build_id"]},
        "tools": {"objdump": "GNU objdump (GNU Binutils) 2.47",
                  "nm": "GNU nm (GNU Binutils) 2.47",
                  "readelf": "GNU readelf (GNU Binutils) 2.47",
                  "python": sys.version.split()[0]},
        "limits": [
            "libcrypto-only: a consumer symbol not defined in libcrypto is UNRESOLVED; curl has 60 such libssl symbols",
            "direct-call graph only; indirect dispatch is not followed",
            "executed witness ABSENT",
        ],
    }
    out = ROOT / "evidence/frc/closure-reeval/WITNESSES-642d3e74.json"
    out.write_text(json.dumps(results, indent=1) + "\n")

    old = json.loads(RECORDED.read_text())
    new = results["family:openssh"]
    o = Counter((s["imported_symbol"], s["witness_level"]) for s in old["sites"])
    n = Counter((s["imported_symbol"], s["witness_level"]) for s in new["sites"])
    print("\nopenssh: recorded counts", old["counts"], "candidate counts", new["counts"])
    print("openssh witness-level key-set equal:", o == n)
    print("old-only:", list((o - n).elements())[:10])
    print("new-only:", list((n - o).elements())[:10])


if __name__ == "__main__":
    main()
