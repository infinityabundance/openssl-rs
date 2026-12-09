#!/usr/bin/env python3
"""Re-derive the FRC-5 call-site inventory against the frozen `2ec587d7` DSO.

This runner imports `forensics/tools/frc_callsites.py` unchanged and overrides
*identity only*:

* object sites   -> `artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3`
                    (sha256 2ec587d7..., build-id 9ec9249d...)
* source sites   -> the `src/` tree of the frozen source commit
                    d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac
                    (the commit named by INSTALL-IDENTITY.json), NOT the
                    working tree.

The historical records (`evidence/frc5/CALL-SITES.json` for the shipped DSO and
`evidence/frc/closure-reeval/CALL-SITES-642d3e74.json` for candidate 642d3e74)
are read for the diff and never rewritten.  The classification logic, the
disposition rules and the refusal checks are the tool's; only the two identity
constants and two identity-bearing strings are overridden here.
"""
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "forensics/tools/frc_callsites.py"
DSO = ROOT / "artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3"
SOURCE_COMMIT = "d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac"
OUT = ROOT / "evidence/frc5/CALL-SITES-2ec587d7.json"
OLD_CANDIDATE = ROOT / "evidence/frc/closure-reeval/CALL-SITES-642d3e74.json"
OLD_SHIPPED = ROOT / "evidence/frc5/CALL-SITES.json"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def frozen_sources(commit):
    """Read `src/**.rs` from an exact commit, never from the working tree."""
    tmp = Path(tempfile.mkdtemp(prefix="frc5-src-"))
    archive = tmp / "src.tar"
    with archive.open("wb") as handle:
        subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar",
                        commit, "src"], stdout=handle, check=True)
    subprocess.run(["tar", "-xf", str(archive), "-C", str(tmp)], check=True)
    files = {}
    for path in sorted((tmp / "src").rglob("*.rs")):
        files[str(path.relative_to(tmp))] = path.read_text(encoding="utf-8").splitlines()
    return files


def key(site):
    if site["provenance"] == "object":
        return ("object", site["caller"], site["callee"], site["kind"])
    return ("source", site["location"], site["callee"])


def diff(name, new_doc, old_doc):
    new_keys = Counter(key(s) for s in new_doc["sites"])
    old_keys = Counter(key(s) for s in old_doc["sites"])
    only_old = sorted((old_keys - new_keys).elements())
    only_new = sorted((new_keys - old_keys).elements())
    old_by_key = {}
    for s in old_doc["sites"]:
        old_by_key.setdefault(key(s), s)
    changes = []
    for s in new_doc["sites"]:
        o = old_by_key.get(key(s))
        if o is not None and o.get("disposition") != s.get("disposition"):
            changes.append((key(s), o.get("disposition"), s.get("disposition")))
    print(f"\n=== delta vs {name} ===")
    print("old counts:", json.dumps(old_doc["counts"], sort_keys=True))
    print("sites only in old:", len(only_old))
    for s in only_old[:40]:
        print("  OLD-ONLY", s)
    print("sites only in new:", len(only_new))
    for s in only_new[:40]:
        print("  NEW-ONLY", s)
    print("disposition changes on common keys:", len(changes))
    for c in changes[:40]:
        print("  STATUS", c)
    return {
        "old_counts": old_doc["counts"],
        "only_old": [list(x) for x in only_old],
        "only_new": [list(x) for x in only_new],
        "status_changes": [{"site": list(k), "from": a, "to": b} for k, a, b in changes],
    }


def main():
    digest = hashlib.sha256(DSO.read_bytes()).hexdigest()
    fr = load("frc_callsites", TOOL)
    fr.DSO = DSO
    fr.EXPECTED_SHA256 = digest

    rel = str(DSO.relative_to(ROOT))
    # The tool's helper text names the shipped DSO path.  Re-point the two
    # identity-bearing strings at the frozen artifact; the reasoning is unchanged.
    old_witness = fr._witness
    old_obligation = fr._obligation

    def witness(callee):
        return old_witness(callee).replace(
            "`artifacts/phase2/install/lib/libcrypto.so.3`", f"`{rel}`")

    def obligation(callee, inlined):
        return old_obligation(callee, inlined).replace(
            "shipped DSO", "candidate DSO")

    fr._witness = witness
    fr._obligation = obligation

    objdump_text = fr._run(["objdump", "-d", "--no-show-raw-insn", str(DSO)])
    nm_text = fr._run(["nm", "--print-size", "--defined-only", str(DSO)])
    relocations = fr.parse_relocations(fr._run(["readelf", "-rW", str(DSO)]))
    source_files = frozen_sources(SOURCE_COMMIT)

    doc = fr.derive_inventory(objdump_text, nm_text, source_files, digest,
                              fr.build_id(DSO), relocations)
    doc["tools"] = {
        "objdump": fr.tool_version("objdump"),
        "nm": fr.tool_version("nm"),
        "readelf": fr.tool_version("readelf"),
        "python": sys.version.split()[0],
    }
    doc["identity"] = {
        "artifact": rel,
        "artifact_sha256": digest,
        "artifact_build_id": doc["dso"]["build_id"],
        "source_commit": SOURCE_COMMIT,
        "source_binding": "src/ read from the commit, not the working tree",
        "supersedes_source_for": "evidence/frc/closure-reeval/CALL-SITES-642d3e74.json",
        "runner": "evidence/frc5/run_callsites_2ec587d7.py",
    }
    refusals = fr.validate(doc)
    if refusals:
        for r in refusals:
            print(f"[{r.code}] {r.detail}")
        return 1
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")

    print("artifact:", rel)
    print("dso sha256:", digest)
    print("dso build_id:", doc["dso"]["build_id"])
    print("source commit:", SOURCE_COMMIT)
    print("counts:", json.dumps(doc["counts"], sort_keys=True))
    print("kernels:", json.dumps(doc["kernels"], sort_keys=True))
    print("resolution_classes:", json.dumps(doc["resolution_classes"], sort_keys=True))
    print("indirect_calls:", json.dumps(doc["indirect_calls"], sort_keys=True))
    print("kernel_slots:", json.dumps(doc["kernel_slots"], sort_keys=True))

    print("\nobject sites by callee/kind:")
    for k, n in sorted(Counter((s["callee"], s["kind"])
                               for s in doc["sites"]
                               if s["provenance"] == "object").items()):
        print(f"  {k[0]:32s} {k[1]:24s} {n}")

    print("\nobject site callers:")
    for s in doc["sites"]:
        if s["provenance"] == "object":
            print(f"  {s['location']:>10s} {s['callee']:30s} "
                  f"{s['kind']:24s} {s['caller']}")

    for provenance in ("object", "source"):
        c = Counter(s["disposition"] for s in doc["sites"]
                    if s["provenance"] == provenance)
        print(f"\n{provenance}: {json.dumps(dict(sorted(c.items())))}")

    old_candidate = json.loads(OLD_CANDIDATE.read_text())
    old_shipped = json.loads(OLD_SHIPPED.read_text())
    dc = diff("candidate 642d3e74 (superseded)", doc, old_candidate)
    ds = diff("shipped 6188dbdc", doc, old_shipped)

    summary = {
        "schema": "openssl-rs.frc5.candidate-inventory/v1",
        "artifact": doc["identity"],
        "counts": doc["counts"],
        "resolution_classes": doc["resolution_classes"],
        "indirect_calls": doc["indirect_calls"],
        "kernel_slots": doc["kernel_slots"],
        "inventory": str(OUT.relative_to(ROOT)),
        "diff_vs_642d3e74": dc,
        "diff_vs_shipped": ds,
    }
    (ROOT / "evidence/frc5/candidate-2ec587d7.delta.json").write_text(
        json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print("\nwrote", OUT.relative_to(ROOT))
    print("wrote evidence/frc5/candidate-2ec587d7.delta.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
