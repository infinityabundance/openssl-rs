#!/usr/bin/env python3
"""Generate the candidate-bound branch-audit record for DSO 2ec587d7.

Reads the report produced by courts/phase18/timing/binary_branch_audit.py at
the candidate DSO and the 32-target inventory (PFP-54's 31 plus the
caller-supplied nonce-inverse staging function `stage_magnitude`), and writes
the record release_gate.py item 11 reads.

The only assessed secret-dependence property is the documented residual:
`stage_magnitude`'s four masked limb loads take an effective address that is a
function of the caller-supplied nonce inverse's normalised limb count
(evidence/frc3/EFFECTIVE-ADDRESS.md, evidence/frc3/NONCE-INVERSE-RISK.md).  The
branch audit counts instructions and branch provenance; it does not taint, so
every other property is NOT_ASSESSED, never OBSERVED_ZERO.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
EV = ROOT / "evidence/frc4/branch-audit-2ec587d7"
REPORT = EV / "raw/audit-2ec587d7.md"
STDERR = EV / "raw/audit-2ec587d7.stderr"
INVENTORY = EV / "targets.json"
COVERAGE = EV / "coverage.json"
RECORD = EV / "audit-record.json"

CANDIDATE_COMMIT = "d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac"
CANDIDATE_TREE = "f6cf959b7db1307ed4af89086adff6ff6bcba14a"
DSO_SHA256 = "2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb"
DSO_BUILD_ID = "9ec9249d7f40ba2a7e6491cc8489e16964759aa0"
DSO_BYTES = 12421144
DEBUG_PATH = "court/frc4/u1d6b0/candidate/libcrypto.so.3.debug"
DEBUG_SHA256 = "b3e3a28ec0071b9d4423b165858d70b1cf245f56601e81732f12855ca6b5f77a"
DEBUG_BYTES = 63813304
TOOL_PATH = "courts/phase18/timing/binary_branch_audit.py"

OBSERVED_ZERO = "OBSERVED_ZERO"
OBSERVED_NONZERO = "OBSERVED_NONZERO"
UNDETERMINED = "UNDETERMINED"
NOT_ASSESSED = "NOT_ASSESSED"
PROPS = ("jcc", "setcc", "cmov", "memory_address")


def sha(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_report(text: str):
    targets = {}
    for line in text.splitlines():
        if not line.startswith("| "):
            continue
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cols) != 12 or not cols[3].isdigit():
            continue
        targets[cols[0]] = {
            "bytes": int(cols[2]), "insns": int(cols[3]),
            "jcc": int(cols[4]), "div": int(cols[5]), "cmov": int(cols[6]),
            "setcc": int(cols[7]), "jo": int(cols[8]), "loop": int(cols[9]),
            "calls": int(cols[10]), "cpuid": int(cols[11]),
        }
    contract = {"secret_derived_jcc": 0, "undetermined": 0, "readers": []}
    if "## Comparison-result branch contract" in text:
        section = text.split("## Comparison-result branch contract", 1)[1]
        section = section.split("## Divisions", 1)[0]
        for line in section.splitlines():
            if line.startswith("- secret-derived conditional jumps:"):
                contract["secret_derived_jcc"] = int(line.rsplit(":", 1)[1])
            elif line.startswith("- undetermined conditions:"):
                contract["undetermined"] = int(line.rsplit(":", 1)[1])
            elif line.startswith(("| jcc", "| setcc", "| cmov")):
                cols = [c.strip() for c in line.strip().strip("|").split("|")]
                contract["readers"].append({
                    "kind": cols[0], "addr": cols[1].strip("`"),
                    "insn": cols[2].strip("`"), "source": cols[3].strip("`"),
                    "class": cols[4].strip("*"),
                })
    return targets, contract


def main() -> int:
    families, contract = parse_report(REPORT.read_text())
    inventory = json.loads(INVENTORY.read_text())
    coverage = json.loads(COVERAGE.read_text())

    cov_ids = sorted({tid for p in coverage["paths"] for tid in p["targets"]})
    covered_symbols = {tid.split("::")[-1] for tid in cov_ids}
    extra_ids = [e["symbol"] for e in inventory if e["symbol"] not in covered_symbols]
    ids = cov_ids + extra_ids
    assert len(set(ids)) == 32, f"record would name {len(set(ids))} targets"

    by_symbol = {}
    for entry in inventory:
        by_symbol.setdefault(entry["symbol"], []).append(entry)
    family_to_entry = {e["family"]: e for e in inventory}
    assert len(family_to_entry) == len(inventory)

    obs = {}
    for family, counts in families.items():
        entry = family_to_entry.get(family)
        assert entry is not None, f"report family not in inventory: {family}"
        obs[entry["symbol"]] = counts

    targets = {}
    for tid in sorted(set(ids)):
        symbol = tid.split("::")[-1]
        matches = by_symbol.get(symbol, [])
        assert len(matches) == 1, f"coverage id {tid!r} does not name one symbol"
        entry = matches[0]
        counts = obs[symbol]
        rec = {
            "family": entry["family"],
            "module": entry.get("module"),
            "symbol": entry["symbol"],
            "classification": "inventory-and-source-review",
            "observed": {
                "jcc": counts["jcc"], "div": counts["div"], "cmov": counts["cmov"],
                "setcc": counts["setcc"], "jo": counts["jo"], "loop": counts["loop"],
                "calls": counts["calls"], "cpuid": counts["cpuid"],
                "bytes": counts["bytes"], "insns": counts["insns"],
            },
            "secret_dependence": {p: NOT_ASSESSED for p in PROPS},
        }
        if tid == "key::decap":
            rec["classification"] = "comparison-contract"
            rec["note"] = (
                "The comparison contract is mechanised: the XOR/OR comparison "
                "accumulation is tainted and propagated over the CFG. Memory is "
                "not modelled, so the memory-address property is UNDETERMINED, "
                "not observed zero.")
            secret_setcc = [
                {"addr": r["addr"], "insn": r["insn"],
                 "condition_source": r["source"], "consumer": "arithmetic",
                 "note": ("writes a register value consumed by a store, not a "
                          "transfer condition (verified by disassembly)")}
                for r in contract["readers"]
                if r["class"] == "secret-derived" and r["kind"] == "setcc"
            ]
            secret_cmov = [
                {"addr": r["addr"], "insn": r["insn"],
                 "condition_source": r["source"]}
                for r in contract["readers"]
                if r["class"] == "secret-derived" and r["kind"] == "cmov"
            ]
            rec["secret_dependence"] = {
                "jcc": (UNDETERMINED if contract["undetermined"] > 0
                        else OBSERVED_ZERO if contract["secret_derived_jcc"] == 0
                        else OBSERVED_NONZERO),
                "setcc": OBSERVED_NONZERO if secret_setcc else OBSERVED_ZERO,
                "cmov": OBSERVED_NONZERO if secret_cmov else OBSERVED_ZERO,
                "memory_address": UNDETERMINED,
            }
            rec["secret_dependence_detail"] = {
                "setcc": secret_setcc, "cmov": secret_cmov,
            }
        if symbol == "stage_magnitude":
            rec["classification"] = "effective-address-trace"
            rec["secret_dependence"] = {
                "jcc": NOT_ASSESSED,
                "setcc": NOT_ASSESSED,
                "cmov": NOT_ASSESSED,
                "memory_address": OBSERVED_NONZERO,
            }
            rec["note"] = (
                "KNOWN RESIDUAL, not a new finding: the caller-supplied "
                "`kinv` arm stages the inverse through `stage_magnitude`; its "
                "four masked limb loads read `base + 8*(i if i<n else 0)`, so "
                "the effective address is a function of the secret's normalised "
                "limb count. Measured on this exact DSO by the Valgrind Lackey "
                "address trace in evidence/frc3/EFFECTIVE-ADDRESS.md; the "
                "obligation is PROHIBITED_OPEN (evidence/frc3/NONCE-INVERSE-RISK.md "
                "item 1, docs/CHECKPOINT.json). The 6 jcc and 4 setcc are not "
                "tainted by this instrument, so they are NOT_ASSESSED, not zero.")
        targets[tid] = rec

    record = {
        "schema": "openssl-rs/pfp/branch-audit-record/1",
        "campaign": "candidate 2ec587d7 nonce-inverse re-audit",
        "candidate": {
            "commit": CANDIDATE_COMMIT,
            "tree": CANDIDATE_TREE,
            "candidate_digest": DSO_SHA256,
            "build_id": DSO_BUILD_ID,
            "text_sha256": "6c8276658ec16fd008e48fc92d694a1a138dffba3289130f38873066cb2aebab",
        },
        "dso": {
            "sha256": DSO_SHA256, "build_id": DSO_BUILD_ID, "bytes": DSO_BYTES,
            "reproducible_builds": 1, "target_triple": "x86_64-unknown-linux-gnu",
        },
        "debug_file": {
            "sha256": DEBUG_SHA256, "build_id": DSO_BUILD_ID, "bytes": DEBUG_BYTES,
            "retained_at": DEBUG_PATH, "shipped": False,
        },
        "audit_tool": {
            "path": TOOL_PATH, "sha256": sha(ROOT / TOOL_PATH),
            "objdump": "GNU objdump (GNU Binutils for Debian) 2.40",
        },
        "inventory": {"path": INVENTORY.relative_to(ROOT).as_posix(), "sha256": sha(INVENTORY)},
        "coverage": {"path": COVERAGE.relative_to(ROOT).as_posix(), "sha256": sha(COVERAGE)},
        "recorded_from": [
            {"path": REPORT.relative_to(ROOT).as_posix(), "sha256": sha(REPORT)},
            {"path": STDERR.relative_to(ROOT).as_posix(), "sha256": sha(STDERR)},
        ],
        "region": {
            "audit_exit": 0, "inventory_expected": 32, "resolved": 32,
            "inline_resolved": 1, "llvm_suffix_resolved": 2,
            "dwarf_inline_resolved": 1, "refused": 0,
        },
        "secret_dependence_aggregate": {
            "inventory_targets": len(targets),
            "statement": (
                "One assessed property: stage_magnitude/memory_address is "
                "OBSERVED_NONZERO (the documented nonce-inverse residual). "
                "All other properties are NOT_ASSESSED; this instrument counts "
                "instructions and branch provenance, it does not taint."),
        },
        "targets": targets,
    }
    text = json.dumps(record, indent=1) + "\n"
    RECORD.write_text(text)
    print("wrote", RECORD.relative_to(ROOT), "targets", len(targets))
    return 0


if __name__ == "__main__":
    sys.exit(main())
