#!/usr/bin/env python3
"""Re-issue the non-kernel interface counts with base-type witnesses.

The earlier runner (`run_nonkernel_libssl_adc238f3.py`) named a field-dispatch
interface from the *caller module* and the *displacement*.  That is a
classification, not a witness: `ASN1_TEMPLATE.item`, `ASN1_ITEM.funcs`,
`ASN1_EXTERN_FUNCS.asn1_ex_d2i` and `ASN1_PRIMITIVE_FUNCS.prim_clear` all live
at displacement `0x20`, so the caller-prefix rule conflated them.

This runner uses the same resolver but names an interface only from a base-type
witness the binary carries (`frc_callsites.interface_name`):

  * `named-global`   — the reaching definition loaded a named writable global
                       (the allocator seam: `runtime::mem::FREE_FN`, …);
  * `named-static`   — the base register is a `lea` of a named static object.

A field-dispatch whose base is an incoming argument, a call result, or a field
of either is `UNIDENTIFIED`.  The caller module and the displacement are never
used to invent a type name.

The earlier machine inventory and report are left in place as records of the
weaker classification.  This runner writes the corrected pair:

  evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.basetype.json
  evidence/frc5/NON-KERNEL-INVENTORY-libssl-adc238f3.basetype.md
"""
import hashlib
import importlib.util
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "forensics/tools/frc_callsites.py"
DSO = ROOT / "artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3"
SOURCE_COMMIT = "d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac"
OLD = ROOT / "evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.json"
OUT = ROOT / "evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.basetype.json"
REPORT = ROOT / "evidence/frc5/NON-KERNEL-INVENTORY-libssl-adc238f3.basetype.md"

PINNED_SHA256 = "adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac"
PINNED_BUILD_ID = "9d99245edb5d200b3e9224b4dc03a04e677bc673"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    digest = hashlib.sha256(DSO.read_bytes()).hexdigest()
    if digest != PINNED_SHA256:
        print(f"REFUSAL: libssl sha256 {digest} != pinned {PINNED_SHA256}")
        return 1
    fr = load("frc_callsites", TOOL)
    build_id = fr.build_id(DSO)
    if build_id != PINNED_BUILD_ID:
        print(f"REFUSAL: libssl build-id {build_id} != pinned {PINNED_BUILD_ID}")
        return 1

    rel = str(DSO.relative_to(ROOT))
    objdump_text = fr._run(["objdump", "-d", "--no-show-raw-insn", str(DSO)])
    nm_text = fr._run(["nm", "-C", "--print-size", "--defined-only", str(DSO)])
    relocations = fr.parse_relocations_full(fr._run(["readelf", "-rW", str(DSO)]))

    doc = fr.derive_module_inventory(
        objdump_text, nm_text, relocations, fr.NON_KERNEL_GROUPS,
        dso_path=DSO, expected_sha256=digest,
        artifact_path=rel, artifact_desc="libssl DSO")
    doc["tools"] = {
        "objdump": fr.tool_version("objdump"),
        "nm": fr.tool_version("nm"),
        "readelf": fr.tool_version("readelf"),
        "python": sys.version.split()[0],
    }
    doc["identity"] = {
        "artifact": rel,
        "artifact_sha256": digest,
        "artifact_build_id": build_id,
        "source_commit": SOURCE_COMMIT,
        "source_binding": "the frozen binary; interface names now come from "
                          "base-type witnesses in the binary, not from source "
                          "caller prefixes",
        "runner": "evidence/frc5/run_nonkernel_basetype_libssl_adc238f3.py",
        "classification": "base-type-witness",
        "supersedes": "evidence/frc5/NON-KERNEL-CALL-SITES-libssl-adc238f3.json "
                      "(caller-prefix classification, retained as a record)",
    }

    interface_summary = defaultdict(lambda: {"sites": 0, "sites_application": 0,
                                             "groups": Counter(),
                                             "callers": Counter(),
                                             "witnesses": Counter()})
    for site in doc["sites"]:
        info = fr.interface_name(site)
        site["interface"] = info
        if info is None:
            continue
        if info["application_fillable"]:
            site["class"] = "application-callback"
        key = info["interface"]
        interface_summary[key]["sites"] += 1
        if info["application_fillable"]:
            interface_summary[key]["sites_application"] += 1
        interface_summary[key]["groups"][site["group"]] += 1
        interface_summary[key]["callers"][site["caller"]] += 1
        interface_summary[key]["witnesses"][info["base_type_witness"]] += 1

    group_classes: dict[str, Counter] = {group: Counter() for group in doc["groups"]}
    for site in doc["sites"]:
        group_classes[site["group"]][site["class"]] += 1
    doc["summary"] = {
        group: {"total": sum(counter.values()),
                "by_class": dict(sorted(counter.items()))}
        for group, counter in group_classes.items()
    }
    doc["interfaces"] = {
        name: {
            "sites": data["sites"],
            "sites_application_fillable": data["sites_application"],
            "groups": dict(sorted(data["groups"].items())),
            "callers": dict(sorted(data["callers"].items())),
            "base_type_witnesses": dict(sorted(data["witnesses"].items())),
        }
        for name, data in sorted(interface_summary.items())
    }

    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")

    old_interfaces = {}
    if OLD.is_file():
        old_interfaces = json.loads(OLD.read_text(encoding="utf-8")).get(
            "interfaces", {})

    print("artifact:", rel)
    print("dso sha256:", digest)
    print("dso build_id:", build_id)
    print("total indirect sites:", len(doc["sites"]))
    for group, summary in doc["summary"].items():
        print(f"\n{group}: total {summary['total']}")
        for cls, count in summary["by_class"].items():
            print(f"  {cls:26s} {count}")
    print("\ninterfaces (base-type witness):")
    for name, data in doc["interfaces"].items():
        print(f"  {name:60s} sites={data['sites']:4d} "
              f"witness={data['base_type_witnesses']}")
    print("\ndelta vs retained caller-prefix inventory:")
    keys = sorted(set(old_interfaces) | set(doc["interfaces"]))
    for key in keys:
        old = old_interfaces.get(key, {}).get("sites", 0)
        new = doc["interfaces"].get(key, {}).get("sites", 0)
        print(f"  {key:60s} {old:4d} -> {new:4d}")
    print("\nwrote", OUT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
