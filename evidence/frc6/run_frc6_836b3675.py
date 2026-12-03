#!/usr/bin/env python3
"""FRC-6 exported-entry reachability at candidate libcrypto `836b3675`.

This is the same runner shape as `evidence/frc5/run_frc6_2ec587d7.py`, re-bound
to the current candidate distribution pair and to the OpenSSH binaries rebuilt
against it on 2026-12-03.  The established tool
`forensics/tools/frc_consumer.py` keeps its graph and reachability functions
unchanged; only the artefact identity and the imported-symbol source change:

* DSO `artifacts/phase2/install/lib/libcrypto.so.3` (`836b3675…`);
* imports read from the exact binaries `/court/openssh/openssh-10.5p1/{ssh,
  sshd,ssh-keygen}`, whose sha256 values are pinned below and were measured by
  the rebuild in `evidence/build-window-2026-12-02/downstream-restore-openssh-*`;
* writes `evidence/frc6/WITNESSES-836b3675.json`; never touches the historical
  `WITNESSES.json`.

The result is `LINKED`/`NO_PATH` static direct-call reachability.  It is not an
`EXECUTED` witness and the record says so.
"""
import hashlib
import importlib.util
import json
import subprocess
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "forensics/tools/frc_consumer.py"
DSO = ROOT / "artifacts/phase2/install/lib/libcrypto.so.3"
DSO_SHA256 = "836b367539246e4b30e62d97859a2db4b72c5805718a62d5d57818075aa7b6c7"
OUT = ROOT / "evidence/frc6/WITNESSES-836b3675.json"
SCHEMA = "openssl-rs.frc6.witnesses/v1"

BINARIES = {
    "ssh": (Path("/court/openssh/openssh-10.5p1/ssh"),
            "e396d2d092f0fb9dd0a3084f4a2f5bb92e18d037fa92d390d2f2160616ecb17e"),
    "sshd": (Path("/court/openssh/openssh-10.5p1/sshd"),
             "0b0230542ec8da8ff50249793f14ec73c45cf414c1ed06894684f9cf8bea9078"),
    "ssh-keygen": (Path("/court/openssh/openssh-10.5p1/ssh-keygen"),
                   "c7a3490afb25bf9787e4324e15789192e30459e89ea6e2bd38672cdf40a11463"),
}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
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
    if digest != DSO_SHA256:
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

    imported = sorted(s for s in imported_by if s in exported)
    ignored = sorted(s for s in imported_by if s not in exported)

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
                "detail": "static direct-call reachability in the candidate DSO",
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
        "imported_symbol_count": len(imported),
        "non_openssl_undefined_ignored": len(ignored),
        "non_openssl_note": (
            "undefined dynamic symbols not exported by the candidate DSO (libc and "
            "other libraries) are not OpenSSL imports and are not FRC-6 sites"
        ),
        "sites": sites,
        "witness_level": "LINKED",
        "executed_witness": (
            "ABSENT: no digest of the loaded binary that ran the consumer is "
            "recorded with an executed call trace. FRC-6 requires EXECUTED and "
            "this is not it."
        ),
        "method": ("static direct-call reachability over objdump -d on the candidate "
                   "DSO; imports taken from the exact rebuilt OpenSSH binaries"),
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
    print("counts:", json.dumps(counts, sort_keys=True))
    print("imports:", doc["imported_symbol_count"])
    print("per-binary:", json.dumps(doc["per_binary_import_counts"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
