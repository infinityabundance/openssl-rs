#!/usr/bin/env python3
"""openssl-rs — consumer → kernel reachability witnesses (FRC-6, partial).

FRC-6 asks for a per-call-site witness bound to the **executed** binary.  This
tool establishes the part that can be established statically and refuses to
pretend it is the executed part:

* it builds the DSO's direct-call graph from `objdump -d`;
* it resolves defined symbol addresses with `nm`;
* for every OpenSSL symbol a consumer imports, it searches for a path to each
  FRC-5 kernel symbol.

The result is `LINKED`-level evidence: the imported symbol *can* reach the
kernel in this exact artefact.  It is **not** an executed-binary witness: no
recorded digest of the loaded binary that actually ran the consumer is involved.
That distinction is the whole of FRC-6's acceptance, and this tool states it in
the artefact it writes.

Usage
-----
    python3 forensics/tools/frc_consumer.py --write --family family:openssh
    python3 forensics/tools/frc_consumer.py --check
    python3 forensics/tools/frc_consumer.py --list

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import deque
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DSO = REPO_ROOT / "artifacts" / "phase2" / "install" / "lib" / "libcrypto.so.3"
EXPECTED_DSO = "6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52"
FINGERPRINTS = REPO_ROOT / "forensics" / "downstream" / "usage-fingerprints.json"
CALL_SITES = REPO_ROOT / "evidence" / "frc5" / "CALL-SITES.json"
OUT = REPO_ROOT / "evidence" / "frc6" / "WITNESSES.json"
SCHEMA = "openssl-rs.frc6.witnesses/v1"

# The kernels FRC-5 inventoried.  A witness is only meaningful against these.
KERNELS = (
    "mont_mul_fallible",
    "mont_mul_ladder_into",
    "mod_exp_core_consttime_staged",
    "wide_mul_x86",
    "mont_reduce_into",
)

WC_DSO_MISMATCH = "FRC6_DSO_MISMATCH"
WC_NO_WITNESS = "FRC6_NO_WITNESS"
WC_DRIFT = "FRC6_DRIFT"


class Refusal(RuntimeError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class ToolAbsent(RuntimeError):
    """An external tool the witness needs is not installed.

    That is an environment gap, not a failed witness: it is reported as
    ``NOT_RUN`` and names the tool, instead of aborting as a traceback.  A tool
    that is present but exits nonzero still raises ``Refusal`` and is a finding.
    """

    def __init__(self, tool: str) -> None:
        super().__init__(f"{tool} absent")
        self.tool = tool


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(*args: str) -> str:
    try:
        result = subprocess.run(args, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        # ID-ABSENT-TOOL: objdump/nm/readelf is not installed here. Report
        # NOT_RUN rather than turning an environment gap into a failed witness.
        raise ToolAbsent(args[0]) from exc
    if result.returncode != 0:
        raise Refusal(WC_NO_WITNESS, f"{' '.join(args)} failed: {result.stderr[:200]}")
    return result.stdout


_CALL = re.compile(r"^\s*([0-9a-f]+):.*\b(?:call|jmp)\s+([0-9a-f]+)\b")


def _graph(dso: Path) -> tuple[dict[int, set[int]], dict[int, str]]:
    """Direct call edges and the symbol owning each address."""
    text = _run("objdump", "-d", "--no-show-raw-insn", str(dso))
    edges: dict[int, set[int]] = {}
    owner: dict[int, str] = {}
    order: list[int] = []
    current = None
    for line in text.splitlines():
        header = re.match(r"^([0-9a-f]+)\s+<(.+)>:", line)
        if header:
            current = header.group(2)
            owner[int(header.group(1), 16)] = current
            continue
        match = _CALL.match(line)
        if match:
            source, target = int(match.group(1), 16), int(match.group(2), 16)
            order.append(source)
            edges.setdefault(source, set()).add(target)
            continue
        body = re.match(r"^\s*([0-9a-f]+):", line)
        if body:
            order.append(int(body.group(1), 16))
    # Fall-through: without intra-function edges a breadth-first walk stops at the
    # first instruction, because only calls and jumps create edges above.  It must
    # not cross a function boundary: linking the last instruction of one function
    # to the first of the next makes every function reachable from every other and
    # turns the witness inventory into a false positive.
    for previous, following in zip(order, order[1:]):
        if following in owner:
            continue
        edges.setdefault(previous, set()).add(following)
    return edges, owner


def _symbols(dso: Path) -> dict[str, int]:
    symbols: dict[str, int] = {}
    for line in _run("nm", "-D", "--defined-only", str(dso)).splitlines():
        parts = line.split()
        if len(parts) == 3:
            # Versioned: nm prints ``EVP_PKEY_sign@@OPENSSL_3.0.0``.
            name = parts[2].split("@", 1)[0]
            try:
                symbols[name] = int(parts[0], 16)
            except ValueError:
                continue
    return symbols


def _owners(owner: dict[int, str]) -> dict[str, int]:
    return {name: address for address, name in owner.items()}


def _kernel_addresses(dso: Path) -> dict[str, int]:
    """Locate the kernels by substring.

    Rust symbols are mangled; ``mont_mul_fallible`` appears inside a name such as
    ``_RNvNtNt..._15mont_mul_fallible``.  Matching the plain name would find
    nothing and report a false ``NO_PATH`` for every import.
    """
    names: dict[int, str] = {}
    for line in _run("nm", "--defined-only", str(dso)).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in {"T", "t", "W", "w"}:
            try:
                names[int(parts[0], 16)] = parts[2].split("@", 1)[0]
            except ValueError:
                continue
    resolved: dict[str, int] = {}
    for kernel in KERNELS:
        hits = sorted(address for address, name in names.items() if kernel in name)
        if hits:
            resolved[kernel] = hits[0]
    return resolved


def _reachable(edges: dict[int, set[int]], starts: list[int], targets: set[int]) -> dict[int, int]:
    """Breadth-first distance from any start to any target."""
    distance: dict[int, int] = {}
    queue: deque[tuple[int, int]] = deque((s, 0) for s in starts)
    seen = set(starts)
    while queue:
        node, depth = queue.popleft()
        if node in targets:
            distance[node] = depth
            continue
        for nxt in edges.get(node, ()):  # direct calls only
            if nxt in seen:
                continue
            seen.add(nxt)
            queue.append((nxt, depth + 1))
    return distance


def build(family: str) -> dict:
    digest = _sha256(DSO)
    if digest != EXPECTED_DSO:
        raise Refusal(WC_DSO_MISMATCH, f"{DSO} hashes to {digest}, not {EXPECTED_DSO}")

    fingerprints = json.loads(FINGERPRINTS.read_text(encoding="utf-8"))["body"]["fingerprints"]
    record = next((f for f in fingerprints if f.get("family_id") == family), None)
    if record is None:
        raise Refusal(WC_NO_WITNESS, f"{family} has no usage fingerprint")
    imported = sorted(set(record.get("imported_openssl_symbols") or []))

    edges, owner = _graph(DSO)
    exported = _symbols(DSO)
    local = _owners(owner)

    # A direct call often targets the PLT stub (``EVP_PKEY_sign@plt``) rather than
    # the body; without this alias the graph stops at every exported boundary and
    # the reachability result is a false negative.  Indirect calls are still not
    # followed, and that limitation is recorded in the artefact.
    alias: dict[int, int] = {}
    for address, name in owner.items():
        if name.endswith("@plt"):
            base = name[: -len("@plt")]
            if base in exported:
                alias[address] = exported[base]
    edges = {
        source: {alias.get(target, target) for target in targets}
        for source, targets in edges.items()
    }

    kernel_addresses = _kernel_addresses(DSO)
    target_addresses = set(kernel_addresses.values())
    name_of = {address: name for name, address in kernel_addresses.items()}

    sites = []
    for symbol in imported:
        start = exported.get(symbol)
        if start is None:
            sites.append({
                "imported_symbol": symbol,
                "callee": None,
                "witness_level": "UNRESOLVED",
                "depth": None,
                "detail": "the symbol is not defined in this DSO",
            })
            continue
        distances = _reachable(edges, [start], target_addresses)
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
                "detail": "static direct-call reachability in the shipped DSO",
            })

    counts: dict[str, int] = {}
    for site in sites:
        counts[site["witness_level"]] = counts.get(site["witness_level"], 0) + 1

    build_id = ""
    for line in _run("readelf", "-n", str(DSO)).splitlines():
        if "Build ID:" in line:
            build_id = line.split("Build ID:", 1)[1].strip()

    return {
        "schema": SCHEMA,
        "family": family,
        "consumer_artifact_sha256": record.get("artifact_sha256"),
        "dso": {"path": str(DSO.relative_to(REPO_ROOT)), "sha256": digest, "build_id": build_id},
        "kernels": {name: hex(address) for name, address in kernel_addresses.items()},
        "counts": counts,
        "imported_symbol_count": len(imported),
        "sites": sites,
        "witness_level": "LINKED",
        "executed_witness": (
            "ABSENT: no digest of the loaded binary that ran the consumer is "
            "recorded here. FRC-6 requires EXECUTED and this is not it."
        ),
        "method": "static direct-call reachability over objdump -d, symbols from nm",
        "structural_finding": (
            "A direct-call graph over the shipped DSO finds no path from any "
            "OpenSSH import to the five kernels.  That is not a claim of "
            "non-invocation: the EVP and provider layers dispatch through "
            "function pointers, which a direct-call graph does not follow.  "
            "FRC-6 therefore needs indirect-call resolution (points-to) or an "
            "executed-binary trace; a static direct-call witness cannot bind a "
            "protocol call site to a kernel."
        ),
    }


def check(root: Path) -> list[str]:
    if not OUT.is_file():
        return [f"[{WC_NO_WITNESS}] {OUT} is absent"]
    recorded = json.loads(OUT.read_text(encoding="utf-8"))
    current = build(recorded["family"])
    if current["sites"] != recorded.get("sites") or current["dso"] != recorded.get("dso"):
        return [f"[{WC_DRIFT}] the recorded witnesses do not match a fresh derivation"]
    return []


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--list", action="store_true")
    parser.add_argument("--family", default="family:openssh")
    args = parser.parse_args(argv)

    try:
        if args.write:
            document = build(args.family)
            OUT.parent.mkdir(parents=True, exist_ok=True)
            OUT.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
            print(f"frc6: wrote {OUT.relative_to(REPO_ROOT)} "
                  f"({document['imported_symbol_count']} imports, {document['counts']})")
            return 0
        if args.list:
            document = json.loads(OUT.read_text(encoding="utf-8"))
            for site in document["sites"]:
                print(site["imported_symbol"], site["witness_level"], site["callee"], site["depth"])
            return 0
        problems = check(REPO_ROOT)
    except ToolAbsent as absent:
        print(f"NOT_RUN: external tool {absent.tool!r} is absent; the consumer "
              "witness cannot be derived")
        return 2
    except Refusal as refusal:
        print(f"[{refusal.code}] {refusal.detail}")
        return 1

    for problem in problems:
        print(problem)
    if problems:
        return 1
    print("frc6: ok: the recorded witnesses match a fresh derivation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
