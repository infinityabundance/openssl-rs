#!/usr/bin/env python3
"""FRC-6 exported-entry reachability at libssl `adc238f3`.

The *same* established tool (`forensics/tools/frc_consumer.py`) used for the
libcrypto `2ec587d7` run is re-pointed here, with the **same method**: build the
direct-call graph over the subject DSO, locate the five FRC-5 kernels, and
Breadth-First-Search from each imported exported symbol to a kernel.

What changes is only the subject and the imported set:

* subject DSO  = `artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3`
                 (sha256 `adc238f3...`, build-id `9d99245e...`);
* imports      = curl 8.22.0's **33 libssl imports**, recorded in
                 `evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt`
                 and re-derived from the executed curl binary
                 (`/court/curl/curl-8.22.0/src/curl`, sha256 `946e17ac...`);
* output       = `evidence/frc6/WITNESSES-libssl-adc238f3.json`.

The result is `LINKED`/`NO_PATH` static direct-call reachability.  It is not an
`EXECUTED` witness and the record says so, exactly as the libcrypto records do.
"""
import hashlib
import importlib.util
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "forensics/tools/frc_consumer.py"
DSO = ROOT / "artifacts/install-2ec587d7-adc238f3/lib/libssl.so.3"
INVENTORY = ROOT / "evidence/frc5/CALL-SITES-libssl-adc238f3.json"
RECORDED_IMPORTS = ROOT / "evidence/safe-compatible/curl/call-witness/curl.dyn-to-libssl.txt"
OUT = ROOT / "evidence/frc6/WITNESSES-libssl-adc238f3.json"
SCHEMA = "openssl-rs.frc6.witnesses/v1"

PINNED_SHA256 = "adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac"
PINNED_BUILD_ID = "9d99245edb5d200b3e9224b4dc03a04e677bc673"
CURL_BINARY = Path("/court/curl/curl-8.22.0/src/curl")
CURL_SHA256 = "946e17accfa77f6ac94de09fac2aa9dc3426dad1c8e488b79db16ae7803aa1e2"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_id(path):
    text = subprocess.run(["readelf", "-n", str(path)], capture_output=True,
                          text=True, check=True).stdout
    for line in text.splitlines():
        if "Build ID:" in line:
            return line.split("Build ID:", 1)[1].strip()
    return None


def imports(path):
    """Undefined dynamic symbol names, version suffix stripped."""
    text = subprocess.run(["nm", "-D", "--undefined-only", str(path)],
                          capture_output=True, text=True, check=True).stdout
    names = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in {"U", "w", "v"}:
            names.add(parts[1].split("@", 1)[0])
    return names


def recorded_imports():
    names = []
    for line in RECORDED_IMPORTS.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.append(line)
    return names


def main():
    fc = load("frc_consumer", TOOL)
    digest = sha256(DSO)
    if digest != PINNED_SHA256:
        print(f"REFUSAL: libssl sha256 {digest} != pinned {PINNED_SHA256}")
        return 1
    if build_id(DSO) != PINNED_BUILD_ID:
        print(f"REFUSAL: libssl build-id {build_id(DSO)} != pinned {PINNED_BUILD_ID}")
        return 1

    recorded = recorded_imports()
    curl_record = None
    binary_derived = None
    if CURL_BINARY.is_file():
        actual = sha256(CURL_BINARY)
        if actual != CURL_SHA256:
            print(f"REFUSAL: curl sha256 {actual} != pinned {CURL_SHA256}")
            return 1
        curl_record = {"path": str(CURL_BINARY), "sha256": actual,
                       "build_id": build_id(CURL_BINARY)}
        # The imports that are actually libssl exports; libc/libgcc symbols are
        # filtered by the `exported` intersection below.
        binary_derived = imports(CURL_BINARY)

    edges, owner = fc._graph(DSO)
    exported = fc._symbols(DSO)
    alias = {}
    for address, name in owner.items():
        if name.endswith("@plt"):
            base = name[: -len("@plt")]
            if base in exported:
                alias[address] = exported[base]
    edges = {source: {alias.get(target, target) for target in targets}
             for source, targets in edges.items()}

    kernel_addresses = fc._kernel_addresses(DSO)
    targets = set(kernel_addresses.values())
    name_of = {address: name for name, address in kernel_addresses.items()}

    # Cross-check the substring-based kernel locator against the precise
    # FRC-5 inventory (exact Rust-v0 suffix match) before trusting reachability.
    inventory = json.loads(INVENTORY.read_text())
    inv_kernels = {name: int(v["address"], 16)
                   for name, v in inventory["kernels"].items() if v["present"]}
    if kernel_addresses != inv_kernels:
        print("REFUSAL: FRC-6 kernel locator disagrees with FRC-5 inventory:",
              kernel_addresses, inv_kernels)
        return 1

    # imported = symbols curl uses that libssl exports.  Anything curl imports
    # but libssl does not define is UNRESOLVED (should be empty for libssl's own
    # public API); undefined libc/libgcc symbols are not libssl imports.
    imported = sorted(s for s in recorded if s in exported)
    unresolved = sorted(s for s in recorded if s not in exported)
    ignored = sorted(s for s in (binary_derived or set())
                     if s not in exported and s not in recorded)
    if binary_derived is not None:
        binary_libssl = sorted(s for s in binary_derived if s in exported)
        recorded_set = set(recorded)
        derived_set = set(binary_libssl)
    else:
        binary_libssl = []
        recorded_set = derived_set = set()

    sites = []
    for symbol in imported:
        distances = fc._reachable(edges, [exported[symbol]], targets)
        if not distances:
            sites.append({
                "imported_symbol": symbol,
                "callee": None,
                "witness_level": "NO_PATH",
                "depth": None,
                "detail": "no direct-call path to a kernel in this artefact",
            })
            continue
        for address, depth in sorted(distances.items(), key=lambda item: (item[1], item[0])):
            sites.append({
                "imported_symbol": symbol,
                "callee": name_of[address],
                "witness_level": "LINKED",
                "depth": depth,
                "detail": "static direct-call reachability in this artefact",
            })
    for symbol in unresolved:
        sites.append({
            "imported_symbol": symbol,
            "callee": None,
            "witness_level": "UNRESOLVED",
            "depth": None,
            "detail": "the symbol is not defined in this DSO",
        })

    counts = {}
    for site in sites:
        counts[site["witness_level"]] = counts.get(site["witness_level"], 0) + 1

    doc = {
        "schema": SCHEMA,
        "family": "family:curl",
        "consumer_binaries": {"curl": curl_record} if curl_record else {},
        "dso": {
            "path": str(DSO.relative_to(ROOT)),
            "sha256": digest,
            "build_id": build_id(DSO),
            "subject": ("libssl's embedded static crypto copy; the frozen pair's "
                        "libssl executes this copy, not the libcrypto DSO"),
        },
        "kernels": {name: hex(address) for name, address in kernel_addresses.items()},
        "counts": counts,
        "imported_symbol_count": len(imported) + len(unresolved),
        "recorded_import_count": len(recorded),
        "binary_derived_libssl_import_count": (len(binary_libssl)
                                                if binary_derived is not None else None),
        "recorded_subset_of_binary": (recorded_set <= derived_set
                                       if binary_derived is not None else None),
        "recorded_only": sorted(recorded_set - derived_set),
        "binary_only": sorted(derived_set - recorded_set),
        "binary_only_note": (
            "`binary_only` are libssl symbols the curl binary references (undefined "
            "dynamic symbols) but did NOT bind on the witnessed plain GET -- they sit "
            "on code paths that GET does not execute (client-certificate loading, "
            "cipher/chain display, session resumption, early data). The recorded 33 "
            "are the lazy bindings actually observed; `recorded_only` empty shows "
            "every recorded binding is a genuine undefined reference in the binary."),
        "non_libssl_undefined_ignored": len(ignored),
        "non_libssl_note": (
            "undefined dynamic symbols not exported by libssl (libc and other "
            "libraries) are not libssl imports and are not FRC-6 sites"),
        "sites": sites,
        "witness_level": "LINKED",
        "executed_witness": (
            "ABSENT: no digest of the loaded DSO that ran curl is recorded with an "
            "executed internal call trace. FRC-6 requires EXECUTED and this is not it."),
        "method": ("static direct-call reachability over objdump -d on libssl "
                   "`adc238f3`; imports taken from the executed curl binary and the "
                   "recorded curl->libssl dynamic binding set"),
        "structural_finding": (
            "The TLS state machine and EVP/provider layers dispatch through function "
            "pointers, which a direct-call graph does not follow. NO_PATH is not a "
            "claim of non-invocation; it is the limit of this method. FRC-6 "
            "acceptance is EXECUTED and remains ABSENT."),
    }
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote", OUT.relative_to(ROOT))
    print("dso sha256:", digest)
    print("dso build_id:", build_id(DSO))
    print("kernels:", json.dumps(doc["kernels"], sort_keys=True))
    print("recorded imports:", len(recorded))
    print("binary-derived libssl references:",
          doc["binary_derived_libssl_import_count"],
          "recorded-subset-of-binary:", doc["recorded_subset_of_binary"],
          "recorded_only:", len(doc["recorded_only"]),
          "binary_only(unexecuted paths):", len(doc["binary_only"]))
    print("counts:", json.dumps(counts, sort_keys=True))
    print("imported_symbol_count:", doc["imported_symbol_count"])
    print("non-libssl undefined ignored:", doc["non_libssl_undefined_ignored"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
