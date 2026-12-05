#!/usr/bin/env python3
"""Per-site FRC dependency derivation for the FRC-5 adjudicators.

The v1 adjudicators wrote one constant dependency string into every group
(`evidence/frc/FRC-1-2-4-DECOMPOSITION.md` section 4.1). That is the
"generic contract class absorbing unrelated cases" defect: a group blocked on
the P-256 REDC remainder and a group with no FRC-1 item at all were labelled
identically (AGENTS.md section 22).

This module reads `evidence/frc/FRC-ITEM-STATUS.json`, the machine-readable
projection of the decomposition's item statuses, and corroborates FRC-2/FRC-4
against the named records (`evidence/frc2/KERNEL-SCOPE.json`,
`evidence/frc4/INLINE-EXTENTS.json`, `forensics/frc/TOOLS.json`). It derives the
dependency from the kernel a site actually targets:

* its symbol (the `callee` the resolver established),
* its algorithm family (REDC / SOS / CIOS / STAGED / WIDE-MUL / ...),
* its deployed widths.

A site whose kernel has no FRC-1 item is `BLOCKED_NO_FRC_COVERAGE`, which is a
distinct and more serious label than `BLOCKED_TECHNICAL`: it says that no
mathematical-correctness obligation exists to be partially closed, not that one
is partially closed. No site is `DISCHARGED` unless every bearing item is
established for the deployed scope *and* FRC-6 EXECUTED is present.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATUS_RECORD = ROOT / "evidence/frc/FRC-ITEM-STATUS.json"
# The decomposition names these machine-readable records; the derivation reads
# them directly so FRC-2 and FRC-4 are corroborated, not only asserted.
KERNEL_SCOPE = ROOT / "evidence/frc2/KERNEL-SCOPE.json"
INLINE_EXTENTS = ROOT / "evidence/frc4/INLINE-EXTENTS.json"
FRC_TOOLS = ROOT / "forensics/frc/TOOLS.json"

NON_BLOCKING = {"ESTABLISHED", "ESTABLISHED_SCOPED"}

# FRC-4 (source-to-binary) blocks an inlined-helper *source* site, whose helper
# has no named object extent. For an *object* site the decomposition's section 5
# reading is FRC-1 + FRC-2 + FRC-6; FRC-4's crate-wide 3.2 remains outstanding
# and is recorded, but it is not the site's kernel-specific blocker. This is the
# decomposition's distinction, reproduced here rather than widened into a single
# class.
FRC4_BLOCKS_PROVENANCE = {"source"}


def load_status(path: Path = STATUS_RECORD) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_named_records() -> dict:
    """Load the machine-readable records the decomposition names."""
    scope_doc = json.loads(KERNEL_SCOPE.read_text(encoding="utf-8"))
    extents_doc = json.loads(INLINE_EXTENTS.read_text(encoding="utf-8"))
    tools_doc = json.loads(FRC_TOOLS.read_text(encoding="utf-8"))
    scope = {k["symbol"]: k for k in scope_doc.get("kernels", [])}
    admitted_machine = [
        t for t in tools_doc.get("tools", [])
        if t.get("admission") == "ADMITTED"
        and "machine" in (t.get("theorem_class") or "").lower()
    ]
    return {
        "kernel_scope": scope,
        "inline_extents": extents_doc.get("symbols", {}),
        "inline_correspondence": extents_doc.get("correspondence"),
        "machine_code_provers_admitted": admitted_machine,
        "sources": {
            "kernel_scope": "evidence/frc2/KERNEL-SCOPE.json",
            "inline_extents": "evidence/frc4/INLINE-EXTENTS.json",
            "tools": "forensics/frc/TOOLS.json",
        },
    }


def _item(reg: dict, frc: str, item_id: str) -> dict:
    raw = reg["items"][frc][item_id]
    return {
        "frc": frc,
        "item": item_id,
        "status": raw["status"],
        "qualifier": raw.get("qualifier"),
        "scope": raw.get("scope", ""),
        "evidence": raw.get("evidence", ""),
    }


def _blocking(items: list[dict]) -> list[dict]:
    return [i for i in items if i["status"] not in NON_BLOCKING]


def derive_kernel(reg: dict, kernel: str | None, provenance: str,
                  records: dict | None = None) -> dict:
    """Derive one site's dependency from the kernel it targets.

    `provenance` is the resolver's `object` or `source`. `records` is the
    output of `load_named_records()`; when given, the FRC-2 kernel-scope and
    FRC-4 instrument statuses are corroborated against the named records.
    """
    scope = records["kernel_scope"].get(kernel) if (records and kernel) else None
    frc2_source_record = {
        "record": "evidence/frc2/KERNEL-SCOPE.json",
        "symbol": kernel,
        "present": scope is not None,
        "matches_expectation": scope.get("matches_expectation") if scope else None,
        "unsafe_tokens_in_code": scope.get("unsafe_tokens_in_code") if scope else None,
        "expected_unsafe_tokens": scope.get("expected_unsafe_tokens") if scope else None,
    }
    frc4_instrument = {
        "record": "evidence/frc4/INLINE-EXTENTS.json; forensics/frc/TOOLS.json",
        "inline_extent": records["inline_extents"].get(kernel) if records else None,
        "inline_correspondence": records["inline_correspondence"] if records else None,
        "machine_code_provers_admitted": (
            [t.get("name") for t in records["machine_code_provers_admitted"]]
            if records else None
        ),
    }

    meta = reg["kernel_coverage"].get(kernel) if kernel else None
    if meta is None:
        return {
            "kernel": kernel,
            "kernel_family": None,
            "deployed_widths_limbs": [],
            "frc1": [],
            "frc2": [],
            "frc2_source_record": frc2_source_record if kernel else None,
            "frc4": {"applicable": provenance in FRC4_BLOCKS_PROVENANCE, "items": []},
            "frc4_crate_wide": [],
            "frc4_instrument": frc4_instrument if kernel else None,
            "frc6": reg["items"]["FRC-6"]["EXECUTED"]["status"],
            "coverage": "NONE",
            "classification": "BLOCKED_NO_FRC_COVERAGE",
            "blocking": [],
            "reason": (
                "no kernel_coverage entry: this symbol is not one of the FRC-5 "
                "kernels or their inlined helpers, so no FRC status names it"
            ),
        }

    frc1 = [_item(reg, "FRC-1", i) for i in meta.get("frc1_items", [])]
    frc2 = [_item(reg, "FRC-2", i) for i in meta.get("frc2_items", [])]
    # The stricter reading governs: if KERNEL-SCOPE.json does not confirm the
    # symbol and its 0-unsafe expectation, 2.4 is NOT_RUN for this kernel even
    # though the projection says ESTABLISHED_SCOPED.
    if records is not None and (scope is None or scope.get("matches_expectation") is not True):
        frc2 = [dict(i) for i in frc2]
        for i in frc2:
            if i["item"] == "2.4":
                i["status"] = "NOT_RUN"
                i["scope"] = "KERNEL-SCOPE.json does not confirm the symbol's 0-unsafe expectation"
    frc4_all = [_item(reg, "FRC-4", i) for i in meta.get("frc4_items", [])]
    frc4_applicable = provenance in FRC4_BLOCKS_PROVENANCE
    frc4 = frc4_all if frc4_applicable else []
    frc6 = reg["items"]["FRC-6"]["EXECUTED"]["status"]

    blocking = _blocking(frc1 + frc2 + frc4)
    if frc6 != "EXECUTED":
        blocking.append(
            {"frc": "FRC-6", "item": "EXECUTED", "status": frc6,
             "qualifier": None, "scope": "", "evidence": ""}
        )

    if not frc1:
        coverage = "NONE"
    elif blocking:
        coverage = "PARTIAL"
    else:
        coverage = "ESTABLISHED"

    if coverage == "NONE":
        classification = "BLOCKED_NO_FRC_COVERAGE"
    elif blocking:
        classification = "BLOCKED_TECHNICAL"
    else:
        classification = "DISCHARGED"

    return {
        "kernel": kernel,
        "kernel_family": meta.get("family"),
        "algorithm": meta.get("algorithm"),
        "deployed_widths_limbs": meta.get("deployed_widths_limbs", []),
        "frc1": frc1,
        "frc2": frc2,
        "frc2_source_record": frc2_source_record,
        "frc4": {"applicable": frc4_applicable, "items": frc4},
        "frc4_crate_wide": frc4_all,
        "frc4_instrument": frc4_instrument,
        "frc6": frc6,
        "coverage": coverage,
        "classification": classification,
        "blocking": blocking,
        "reason": meta.get("basis", ""),
    }


def derive_mechanism(reg: dict, name: str | None) -> dict:
    """Derive a non-kernel mechanism's dependency.

    These groups (curl's TLS handshake, record layer, chain verification and
    X.509 parse) execute code that is not an FRC-5 kernel. The v1 adjudicator
    wrote a kernel-shaped PARTIAL dependency into them; here they are
    `BLOCKED_NO_FRC_COVERAGE`, with the mechanism's own witness.
    """
    meta = reg.get("mechanism_coverage", {}).get(name) if name else None
    if meta is None:
        return {
            "kernel": None,
            "kernel_family": None,
            "deployed_widths_limbs": [],
            "frc1": [],
            "frc2": [],
            "frc4": {"applicable": False, "items": []},
            "frc4_crate_wide": [],
            "frc6": reg["items"]["FRC-6"]["EXECUTED"]["status"],
            "coverage": "NONE",
            "classification": "BLOCKED_NO_FRC_COVERAGE",
            "blocking": [],
            "reason": "no mechanism_coverage entry: no FRC item names this mechanism",
        }
    return {
        "kernel": None,
        "kernel_family": None,
        "deployed_widths_limbs": [],
        "frc1": [],
        "frc2": [],
        "frc4": {"applicable": False, "items": []},
        "frc4_crate_wide": [],
        "frc6": meta.get("frc6", reg["items"]["FRC-6"]["EXECUTED"]["status"]),
        "coverage": "NONE",
        "classification": "BLOCKED_NO_FRC_COVERAGE",
        "blocking": [],
        "reason": meta.get("note", "no FRC-1/2/4 item names this mechanism"),
    }


def _fmt_items(items: list[dict]) -> str:
    if not items:
        return "none"
    return "; ".join(
        f"{i['frc']} {i['item']} {i['status']}"
        + (f" ({i['qualifier']})" if i.get("qualifier") else "")
        + (f" -- {i['scope']}" if i.get("scope") else "")
        for i in items
    )


def dependency_text(derived: dict) -> str:
    """Render a derived dependency as the human-readable group string.

    This replaces the v1 `COMMON_DEPENDENCY` / `KERNEL_DEPENDENCY` constants.
    """
    if derived["classification"] == "BLOCKED_NO_FRC_COVERAGE":
        return (
            "BLOCKED_NO_FRC_COVERAGE: no FRC-1 mathematical-correctness item in "
            "evidence/frc/FRC-ITEM-STATUS.json names this "
            f"{'kernel' if derived.get('kernel') else 'mechanism'}"
            + (f" `{derived['kernel']}`" if derived.get("kernel") else "")
            + ". This is more serious than a partial FRC: there is no item to be "
            "partially closed. FRC-2 items bearing on it: "
            + _fmt_items(derived["frc2"])
            + "; FRC-4: "
            + _fmt_items(derived["frc4_crate_wide"])
            + f"; FRC-6 EXECUTED {derived['frc6']}. "
            + (derived.get("reason") or "")
        )

    frc2_corroboration = ""
    rec = derived.get("frc2_source_record")
    if rec and rec.get("present"):
        frc2_corroboration = (
            f" (KERNEL-SCOPE.json: present, matches_expectation={rec['matches_expectation']}, "
            f"unsafe_tokens_in_code={rec['unsafe_tokens_in_code']})")
    inst = derived.get("frc4_instrument") or {}
    frc4_corroboration = ""
    if inst.get("inline_extent"):
        frc4_corroboration = (
            f" (INLINE-EXTENTS.json {derived['kernel']}: "
            f"{inst['inline_extent'].get('resolution')})")
    if inst.get("machine_code_provers_admitted") is not None:
        frc4_corroboration += (
            f" (machine-code provers admitted: "
            f"{inst['machine_code_provers_admitted'] or 'none'})")
    frc4_clause = (
        "; FRC-4 (source-to-binary) is a site blocker for an inlined-helper "
        "source site: " + _fmt_items(derived["frc4"])
        if derived["frc4"]["applicable"]
        else "; FRC-4 is not the site's kernel-specific blocker for an object "
        "site (decomposition section 5); crate-wide it is "
        + _fmt_items(derived["frc4_crate_wide"])
    )
    return (
        "Per-kernel dependency derived from evidence/frc/FRC-ITEM-STATUS.json: "
        f"FRC-1 items {_fmt_items(derived['frc1'])}; "
        f"FRC-2 items {_fmt_items(derived['frc2'])}"
        + frc2_corroboration
        + frc4_clause
        + frc4_corroboration
        + f"; FRC-6 EXECUTED {derived['frc6']}. "
        + "The outstanding items are the site's blocking dependency; a "
        "per-call-site target witness is not a discharged precondition "
        "(AGENTS.md section 7 / section 22)."
    )


def _self_test() -> int:
    reg = load_status()
    records = load_named_records()
    errors = []

    # The named records must corroborate the projection.
    for kernel in reg["kernel_coverage"]:
        scope = records["kernel_scope"].get(kernel)
        if not scope or scope.get("matches_expectation") is not True:
            errors.append(f"{kernel}: KERNEL-SCOPE.json missing or not matching")
    if (records["machine_code_provers_admitted"]
            and reg["items"]["FRC-4"]["3.1"]["status"] == "BLOCKED_ABSENT_INSTRUMENT"):
        errors.append("FRC-4 3.1 says absent but TOOLS.json admits a machine-code prover")
    if (records["inline_correspondence"] == "EXTENT_UNRESOLVED_EMBEDDED_DWARF_ABSENT"
            and reg["items"]["FRC-4"]["3.6"]["status"] != "BLOCKED_ABSENT_INSTRUMENT"):
        errors.append("INLINE-EXTENTS.json says unresolved but FRC-4 3.6 is not blocked")

    # Every referenced item exists.
    for kernel, meta in reg["kernel_coverage"].items():
        for frc, key in (("FRC-1", "frc1_items"), ("FRC-2", "frc2_items"),
                         ("FRC-4", "frc4_items")):
            for item in meta.get(key, []):
                if item not in reg["items"][frc]:
                    errors.append(f"{kernel}: missing {frc} {item}")

    # The generic CIOS kernel has no FRC-1 item: the finding this derivation
    # exists to surface.
    if derive_kernel(reg, "mont_mul_cios_into", "source", records)["classification"] != \
            "BLOCKED_NO_FRC_COVERAGE":
        errors.append("mont_mul_cios_into must be BLOCKED_NO_FRC_COVERAGE")

    # The REDC object sites are blocked on FRC-1 1.11-1.15, not on a constant.
    redc = derive_kernel(reg, "mont_reduce_into", "object", records)
    if redc["classification"] != "BLOCKED_TECHNICAL":
        errors.append("mont_reduce_into object must be BLOCKED_TECHNICAL")
    blocking_ids = {b["item"] for b in redc["blocking"]}
    if not {"1.11", "1.12", "1.13", "1.14", "1.15"} <= blocking_ids:
        errors.append("mont_reduce_into must block on 1.11-1.15")

    # FRC-2 kernel path is established and must not block; FRC-4 must block a
    # source site and not an object site.
    if any(b["frc"] == "FRC-2" for b in redc["blocking"]):
        errors.append("FRC-2 kernel path must not block")
    if any(b["frc"] == "FRC-4" for b in redc["blocking"]):
        errors.append("FRC-4 must not block an object site")
    source = derive_kernel(reg, "mont_reduce_into", "source", records)
    if not any(b["frc"] == "FRC-4" for b in source["blocking"]):
        errors.append("FRC-4 must block a source site")

    # The non-kernel mechanisms have no FRC coverage.
    for name in ("TLS-HANDSHAKE", "TLS-RECORD", "CERT-CHAIN-VERIFY", "X509-PARSE"):
        if derive_mechanism(reg, name)["classification"] != "BLOCKED_NO_FRC_COVERAGE":
            errors.append(f"{name} must be BLOCKED_NO_FRC_COVERAGE")

    if errors:
        for e in errors:
            print("FAIL", e)
        return 1
    print("frc_status: self-test OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
