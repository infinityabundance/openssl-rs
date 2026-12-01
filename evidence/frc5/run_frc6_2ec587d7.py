#!/usr/bin/env python3
"""FRC-6 exported-entry reachability at libcrypto `2ec587d7`.

The established tool `forensics/tools/frc_consumer.py` pins the shipped DSO and
takes its imported-symbol set from `forensics/downstream/usage-fingerprints.json`
(a historical consumer artifact).  This runner keeps the tool's graph and
reachability functions unchanged but:

* binds the graph to `artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3`;
* derives the imported set from the **exact** binaries the OpenSSH witness ran
  (`/court/openssh/openssh-10.5p1/{ssh,sshd,ssh-keygen}`), verified against the
  sha256 values in `evidence/safe-compatible/openssh/linked-identity.txt`;
* writes a new record and never touches `evidence/frc6/WITNESSES.json`.

The result is `LINKED`/`NO_PATH` static direct-call reachability.  It is not an
`EXECUTED` witness and the record says so.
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
DSO = ROOT / "artifacts/install-2ec587d7-adc238f3/lib/libcrypto.so.3"
OUT = ROOT / "evidence/frc6/WITNESSES-2ec587d7.json"
SCHEMA = "openssl-rs.frc6.witnesses/v1"

BINARIES = {
    "ssh": (Path("/court/openssh/openssh-10.5p1/ssh"),
            "ab8a6b4112371a1d7a02141b696c74280ab81ef5e2eb0ac6d22d93e8c71cb7c1"),
    "sshd": (Path("/court/openssh/openssh-10.5p1/sshd"),
             "15de9603be734af78e842e41753bc5e0890bc26592d9ea8f2f043d2868f97ad6"),
    "ssh-keygen": (Path("/court/openssh/openssh-10.5p1/ssh-keygen"),
                   "401cbccf1454b4bb65895e3132fbc3644400ddf8baf18d1d72e2c344936a85d1"),
}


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


def main():
    fc = load("frc_consumer", TOOL)
    digest = sha256(DSO)
    if digest != "2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb":
        print("DSO digest mismatch:", digest)
        return 1

    binary_records = {}
    imported_by = defaultdict(set)
    for name, (path, pinned) in BINARIES.items():
        actual = sha256(path)
        if actual != pinned:
            print(f"REFUSAL: {name} sha256 {actual} != pinned {pinned}")
            return 1
        binary_records[name] = {
            "path": str(path),
            "sha256": actual,
            "build_id": build_id(path),
        }
        for symbol in imports(path):
            imported_by[symbol].add(name)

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

    # Only symbols that the frozen DSO actually exports are OpenSSL imports.  The
    # undefined set also contains libc symbols; those are not FRC-6 sites and are
    # counted separately, never reported as UNRESOLVED OpenSSL imports.
    imported = sorted(s for s in imported_by if s in exported)
    ignored = sorted(s for s in imported_by if s not in exported)

    # Cross-check against the recorded OpenSSH crypto-import union.
    union_path = ROOT / "evidence/safe-compatible/openssh/imported-crypto-symbols.txt"
    union = set()
    for line in union_path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "(" not in line:
            union.add(line)
    unresolved = sorted(s for s in union if s not in exported)

    sites = []
    for symbol in imported:
        distances = fc._reachable(edges, [exported[symbol]], targets)
        binaries = sorted(imported_by[symbol])
        if not distances:
            sites.append({
                "imported_symbol": symbol,
                "imported_by": binaries,
                "callee": None,
                "witness_level": "NO_PATH",
                "depth": None,
                "detail": "no direct-call path to a kernel in this artefact",
            })
            continue
        for address, depth in sorted(distances.items(), key=lambda item: (item[1], item[0])):
            sites.append({
                "imported_symbol": symbol,
                "imported_by": binaries,
                "callee": name_of[address],
                "witness_level": "LINKED",
                "depth": depth,
                "detail": "static direct-call reachability in the frozen DSO",
            })
    for symbol in unresolved:
        sites.append({
            "imported_symbol": symbol,
            "imported_by": sorted(imported_by[symbol]),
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
        "family": "family:openssh",
        "consumer_binaries": binary_records,
        "dso": {
            "path": str(DSO.relative_to(ROOT)),
            "sha256": digest,
            "build_id": build_id(DSO),
        },
        "kernels": {name: hex(address) for name, address in kernel_addresses.items()},
        "counts": counts,
        "imported_symbol_count": len(imported) + len(unresolved),
        "recorded_union_count": len(union),
        "non_openssl_undefined_ignored": len(ignored),
        "non_openssl_note": (
            "undefined dynamic symbols not exported by the frozen DSO (libc and "
            "other libraries) are not OpenSSL imports and are not FRC-6 sites"
        ),
        "sites": sites,
        "witness_level": "LINKED",
        "executed_witness": (
            "ABSENT: no digest of the loaded binary that ran the consumer is "
            "recorded with an executed call trace. FRC-6 requires EXECUTED and "
            "this is not it."
        ),
        "method": ("static direct-call reachability over objdump -d on the frozen "
                   "DSO; imports taken from the exact OpenSSH binaries"),
        "structural_finding": (
            "The EVP and provider layers dispatch through function pointers, which "
            "a direct-call graph does not follow. NO_PATH is not a claim of "
            "non-invocation; it is the limit of this method. FRC-6 acceptance is "
            "EXECUTED and remains ABSENT."
        ),
        "per_binary_import_counts": {
            name: sum(1 for s in imported if name in imported_by[s])
            for name in BINARIES
        },
    }
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote", OUT.relative_to(ROOT))
    print("dso sha256:", digest)
    print("binaries:", json.dumps(binary_records, sort_keys=True))
    print("counts:", json.dumps(counts, sort_keys=True))
    print("imports:", doc["imported_symbol_count"])
    print("per-binary:", json.dumps(doc["per_binary_import_counts"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
