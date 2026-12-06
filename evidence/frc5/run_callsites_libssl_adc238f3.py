#!/usr/bin/env python3
"""Re-derive the FRC-5 call-site inventory against the frozen libssl `adc238f3`.

This is the *same* resolver and the *same* method as
`evidence/frc5/run_callsites_2ec587d7.py` (which is bound to libcrypto
`2ec587d7`).  Only the subject changes: the DSO is
`artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3`
(sha256 `adc238f3...`, build-id `9d99245e...`), from the **same** frozen source
commit `d6b0c395` as libcrypto (`INSTALL-IDENTITY.json`).

The resolver's method is subject-agnostic: the five kernels are found by their
Rust-v0-mangled suffix (no libcrypto prefix filter), and the DSO is consumed
only through `objdump -d`, `nm` and `readelf -rW`.  The subject identity is now
an explicit parameter of `derive_inventory` (`dso_path`, `expected_sha256`,
`artifact_path`, `artifact_desc`); its defaults remain the shipped libcrypto
DSO, so the historical gate is unchanged.  No second resolver is written.

Outputs:
  evidence/frc5/CALL-SITES-libssl-adc238f3.json      the libssl inventory
  evidence/frc5/candidate-libssl-adc238f3.delta.json reconciliation vs libcrypto

The reconciliation against `CALL-SITES-2ec587d7.json` (libcrypto, same source)
classifies every object site as
  * same code     — same (caller, callee, kind); both DSOs carry the same
                    Rust crate disambiguator (`Cs1uDuBDmqPpp_10openssl_rs`) and
                    the same function size, so it is the same monomorphised code
                    at a different address (layout), or
  * DSO-specific  — present in one DSO and absent in the other.
"""
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "forensics/tools/frc_callsites.py"
DSO = ROOT / "artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3"
SOURCE_COMMIT = "d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac"
OUT = ROOT / "evidence/frc5/CALL-SITES-libssl-adc238f3.json"
DELTA = ROOT / "evidence/frc5/candidate-libssl-adc238f3.delta.json"
LIBCRYPTO_INV = ROOT / "evidence/frc5/CALL-SITES-2ec587d7.json"

PINNED_SHA256 = "adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac"
PINNED_BUILD_ID = "9d99245edb5d200b3e9224b4dc03a04e677bc673"

_CRATE = re.compile(r"(C[s0-9][A-Za-z0-9]+)_10openssl_rs")
_MODULE = re.compile(r"\.llvm\.\d+")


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


def crate_hash(name):
    match = _CRATE.search(name or "")
    return match.group(1) if match else None


def reconcile(libssl_doc, libcrypto_doc, kernel_sizes):
    """Classify every object site of the two DSOs into same-code / DSO-specific."""
    def object_sites(doc):
        grouped = defaultdict(list)
        for s in doc["sites"]:
            if s["provenance"] == "object":
                grouped[key(s)].append(s)
        return grouped

    ls = object_sites(libssl_doc)
    lc = object_sites(libcrypto_doc)
    common = sorted(set(ls) & set(lc))
    only_ssl = sorted(set(ls) - set(lc))
    only_crypto = sorted(set(lc) - set(ls))

    same = []
    for k in common:
        s_sites, c_sites = ls[k], lc[k]
        same.append({
            "key": list(k),
            "libssl_locations": sorted(s["location"] for s in s_sites),
            "libcrypto_locations": sorted(s["location"] for s in c_sites),
            "libssl_count": len(s_sites),
            "libcrypto_count": len(c_sites),
            "crate_hash": crate_hash(k[1]),
            "same_crate_hash": crate_hash(k[1]) == crate_hash(c_sites[0]["caller"]),
        })

    def callers(doc):
        return {s["caller"] for s in doc["sites"]
                if s["provenance"] == "object" and s["caller"]}

    def module_hashes(doc):
        out = set()
        for s in doc["sites"]:
            if s["provenance"] == "object" and s["caller"]:
                m = _MODULE.search(s["caller"])
                if m:
                    out.add(m.group(0))
        return sorted(out)

    def describe(grouped, keys):
        return [{"key": list(k),
                 "locations": sorted(s["location"] for s in grouped[k]),
                 "crate_hash": crate_hash(k[1])} for k in keys]

    return {
        "common_same_code_sites": len(same),
        "common_detail": same,
        "only_in_libssl": len(only_ssl),
        "only_in_libssl_detail": describe(ls, only_ssl),
        "only_in_libcrypto": len(only_crypto),
        "only_in_libcrypto_detail": describe(lc, only_crypto),
        "kernel_symbols": {
            name: {"libssl": libssl_doc["kernels"][name]["address"],
                   "libcrypto": libcrypto_doc["kernels"][name]["address"],
                   "size_identical": kernel_sizes.get(name, False)}
            for name in libssl_doc["kernels"]
            if libssl_doc["kernels"][name]["present"]
        },
        "crate_disambiguator": {
            "libssl": crate_hash(next(iter(libssl_doc["kernels"].values()))["symbol"]),
            "libcrypto": crate_hash(
                next(iter(libcrypto_doc["kernels"].values()))["symbol"]),
        },
        "object_callers_identical": callers(libssl_doc) == callers(libcrypto_doc),
        "llvm_module_hashes": {
            "libssl": module_hashes(libssl_doc),
            "libcrypto": module_hashes(libcrypto_doc),
        },
    }


def main():
    digest = hashlib.sha256(DSO.read_bytes()).hexdigest()
    fr = load("frc_callsites", TOOL)
    if digest != PINNED_SHA256:
        print(f"REFUSAL: libssl sha256 {digest} != pinned {PINNED_SHA256}")
        return 1

    # Set the module-level validation pin so `validate()` accepts this subject.
    fr.EXPECTED_SHA256 = digest
    fr.DSO = DSO

    rel = str(DSO.relative_to(ROOT))
    objdump_text = fr._run(["objdump", "-d", "--no-show-raw-insn", str(DSO)])
    nm_text = fr._run(["nm", "--print-size", "--defined-only", str(DSO)])
    relocations = fr.parse_relocations(fr._run(["readelf", "-rW", str(DSO)]))
    source_files = frozen_sources(SOURCE_COMMIT)
    build_id = fr.build_id(DSO)
    if build_id != PINNED_BUILD_ID:
        print(f"REFUSAL: libssl build-id {build_id} != pinned {PINNED_BUILD_ID}")
        return 1

    doc = fr.derive_inventory(
        objdump_text, nm_text, source_files, digest, build_id, relocations,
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
        "source_binding": "src/ read from the commit, not the working tree",
        "same_source_as": "artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3",
        "runner": "evidence/frc5/run_callsites_libssl_adc238f3.py",
        "subject": ("libssl's embedded static crypto copy; the frozen pair's "
                    "libssl executes this copy, not the libcrypto DSO"),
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
    print("dso build_id:", build_id)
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

    for provenance in ("object", "source"):
        c = Counter(s["disposition"] for s in doc["sites"]
                    if s["provenance"] == provenance)
        print(f"\n{provenance}: {json.dumps(dict(sorted(c.items())))}")

    libcrypto = json.loads(LIBCRYPTO_INV.read_text())
    kernel_sizes = {
        name: (doc["kernels"][name]["size"] == libcrypto["kernels"][name]["size"])
        for name in libcrypto["kernels"]
        if name in doc["kernels"]
        and doc["kernels"][name]["present"]
        and libcrypto["kernels"][name]["present"]
    }
    rec = reconcile(doc, libcrypto, kernel_sizes)

    print("\n=== reconciliation vs libcrypto 2ec587d7 (same source) ===")
    print("crate disambiguator:", json.dumps(rec["crate_disambiguator"]))
    print("llvm module hashes:", json.dumps(rec["llvm_module_hashes"]))
    print("object callers identical:", rec["object_callers_identical"])
    print("common same-code object sites:", rec["common_same_code_sites"])
    print("only in libssl:", rec["only_in_libssl"])
    for d in rec["only_in_libssl_detail"]:
        print("  SSL-ONLY", d)
    print("only in libcrypto:", rec["only_in_libcrypto"])
    for d in rec["only_in_libcrypto_detail"]:
        print("  CRYPTO-ONLY", d)
    print("kernel symbols:")
    for name, v in rec["kernel_symbols"].items():
        print(f"  {name:32s} ssl={v['libssl']} crypto={v['libcrypto']} "
              f"size_identical={v['size_identical']}")

    summary = {
        "schema": "openssl-rs.frc5.libssl-inventory/v1",
        "artifact": doc["identity"],
        "counts": doc["counts"],
        "resolution_classes": doc["resolution_classes"],
        "indirect_calls": doc["indirect_calls"],
        "kernel_slots": doc["kernel_slots"],
        "inventory": str(OUT.relative_to(ROOT)),
        "libcrypto_inventory": str(LIBCRYPTO_INV.relative_to(ROOT)),
        "reconciliation": rec,
    }
    DELTA.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n",
                     encoding="utf-8")
    print("\nwrote", OUT.relative_to(ROOT))
    print("wrote", DELTA.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
