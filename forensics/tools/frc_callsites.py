#!/usr/bin/env python3
"""FRC-5 — a mechanically checked call-site inventory for the cryptographic kernels.

The compositional obligation FRC-5 must make mechanical is

    ∀ c ∈ ReachableCallSites(K) : Pre(c) ⇒ P

for every kernel K on the operation's path.  This tool derives the *inventory* of
those call sites — it does not discharge the obligation.  Each site is classified
exactly one of three ways, and the classification is honest about what is not yet
done:

  * ``DISCHARGED`` — the callee's FRC-1 / FRC-2 obligation is actually discharged
    and the caller is shown to establish ``P``.  **This is never assigned here**,
    because FRC-1 and FRC-2 are both ``PARTIAL`` (see ``evidence/frc1/RECEIPT.md``
    and ``evidence/frc2/RECEIPT.md``); a site may not be marked discharged on the
    strength of anything this slice records.
  * ``EXCLUDED`` — the site carries a written witness naming why it cannot violate
    the precondition.  In this slice the only mechanically supported exclusion is
    a test-only source call site: the enclosing item is ``#[cfg(test)]`` / inside a
    ``mod tests`` block and is not compiled into the shipped DSO, so the site is
    outside ``ReachableCallSites(K)``.
  * ``BLOCKED`` — a reachable site whose precondition is not established; the
    record names the obligation that would discharge it.

The inventory is derived from two sources, and both identities are recorded:

  * **object code** — ``objdump -d`` of ``artifacts/phase2/install/lib/libcrypto.so.3``
    (its sha256 is verified against the pinned digest first).  Direct ``call``/``jmp``
    edges whose target is the entry address of one of the five surviving kernel
    symbols, plus indirect calls resolved by an immediately preceding register load
    of a kernel address, are attributed to the enclosing DSO function.
  * **source** — a grep of ``src/`` for calls to the same five kernel names and to
    their inlined helpers (which have no symbol in the DSO).

The kernels are the five that survive as symbols in the shipped DSO
(``mont_mul_fallible``, ``mod_exp_core_consttime_staged``, ``wide_mul_x86``,
``mont_reduce_into``, ``mont_mul_ladder_into``); the inlined helpers are the
schedule / primitive functions those kernels call and which the optimiser inlined
(no ``nm`` entry), matching ``evidence/frc4/INLINE-EXTENTS.json``.

Usage
-----
    python3 forensics/tools/frc_callsites.py --write
    python3 forensics/tools/frc_callsites.py --check
    python3 forensics/tools/frc_callsites.py --list
    python3 forensics/tools/frc_callsites.py --self-test

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DSO = REPO_ROOT / "artifacts/phase2/install/lib/libcrypto.so.3"
OUT = REPO_ROOT / "evidence/frc5/CALL-SITES.json"
SCHEMA = "openssl-rs.frc5.call-sites/v1"

EXPECTED_SHA256 = "6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52"

# The five kernels whose preconditions exist (FRC-1 / FRC-2) and which survive as
# out-of-line symbols in the shipped DSO.
KERNELS = (
    "mont_mul_fallible",
    "mod_exp_core_consttime_staged",
    "wide_mul_x86",
    "mont_reduce_into",
    "mont_mul_ladder_into",
)

# Inlined helpers the five kernels call, which the optimiser inlined (no symbol).
# ``mont_n0`` and ``mul_add_carry`` are the FRC-1 / FRC-11 proved primitives named
# by evidence/frc4/INLINE-EXTENTS.json; the rest are the Montgomery schedule /
# REDC helpers the kernels dispatch to.
INLINED_HELPERS = (
    "mont_n0",
    "mul_add_carry",
    "mont_mul_sos_into",
    "mont_mul_cios_into",
    "mont_mul_cios_fixed",
    "mont_mul_cios_dispatch",
    "mont_mul_fallible_with",
    "redc_into",
)

DISPOSITIONS = ("DISCHARGED", "EXCLUDED", "BLOCKED")

# Refusal codes (stable, with one firing control each in the test module).
FRC5_DSO_ABSENT = "FRC5_DSO_ABSENT"
FRC5_DSO_DIGEST_MISMATCH = "FRC5_DSO_DIGEST_MISMATCH"
FRC5_MISSING = "FRC5_MISSING"
FRC5_SCHEMA_DRIFT = "FRC5_SCHEMA_DRIFT"
FRC5_SITE_NO_DISPOSITION = "FRC5_SITE_NO_DISPOSITION"
FRC5_SITE_BAD_DISPOSITION = "FRC5_SITE_BAD_DISPOSITION"
FRC5_DISCHARGED_UNSUPPORTED = "FRC5_DISCHARGED_UNSUPPORTED"
FRC5_EXCLUDED_WITHOUT_WITNESS = "FRC5_EXCLUDED_WITHOUT_WITNESS"
FRC5_BLOCKED_WITHOUT_OBLIGATION = "FRC5_BLOCKED_WITHOUT_OBLIGATION"
FRC5_COUNT_MISMATCH = "FRC5_COUNT_MISMATCH"
FRC5_DRIFT = "FRC5_DRIFT"


class Refusal(RuntimeError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------------------
# subprocess helpers (measured, never retyped)
# ---------------------------------------------------------------------------

def _run(argv: list[str]) -> str:
    return subprocess.run(argv, capture_output=True, text=True, check=True).stdout


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_id(dso: Path) -> str | None:
    notes = _run(["readelf", "-n", str(dso)])
    match = re.search(r"Build ID:\s*([0-9a-f]+)", notes)
    return match.group(1) if match else None


def tool_version(tool: str) -> str:
    return _run([tool, "--version"]).splitlines()[0]


# ---------------------------------------------------------------------------
# nm: the surviving kernel symbols
# ---------------------------------------------------------------------------

def parse_nm(nm_text: str, kernels: tuple[str, ...]) -> dict[str, dict]:
    """Return, for each kernel name, its mangled symbol, entry address and size.

    Expects GNU ``nm --print-size --defined-only`` output (``addr size kind name``).
    Rust v0 mangling encodes the final identifier as ``<len><name>``, so a symbol
    matches a kernel name exactly when it ends with ``str(len(name)) + name``.
    """
    symbols: dict[str, dict] = {}
    for name in kernels:
        symbols[name] = {"name": name, "symbol": None, "address": None,
                         "size": None, "present": False}
    encodings = {name: f"{len(name)}{name}" for name in kernels}
    for line in nm_text.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        address, size, kind, mangled = fields[0], fields[1], fields[2].lower(), fields[3]
        if kind not in ("t", "w", "T", "W"):
            continue
        for name, encoding in encodings.items():
            if mangled.endswith(encoding):
                symbols[name] = {
                    "name": name,
                    "symbol": mangled,
                    "address": f"0x{int(address, 16):x}",
                    "size": size,
                    "present": True,
                }
    return symbols


def _is_hex(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]+", text))


# ---------------------------------------------------------------------------
# objdump: direct and indirect call / jmp edges
# ---------------------------------------------------------------------------

FN_HEADER = re.compile(r"^([0-9a-f]{16}) <([^>]+)>:$")
INSN = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")
INDIRECT = re.compile(r"^\*%([a-z0-9]+)$")


def parse_objdump(objdump_text: str, kernel_symbols: dict[str, dict]) -> dict:
    """Parse ``objdump -d --no-show-raw-insn`` text into kernel call edges.

    Returns ``{"edges": [...], "indirect": [...], "functions": [...]}``.  A direct
    ``call``/``jmp`` is a kernel edge exactly when its target address equals a
    kernel entry address.  An indirect ``call *%reg`` is resolved to a kernel only
    when the immediately preceding instruction loads that kernel's address into the
    same register (the Rust dispatch pattern); every other indirect transfer is
    recorded but not resolved.
    """
    by_address = {int(k["address"], 16): k["name"]
                  for k in kernel_symbols.values() if k["address"]}
    by_symbol = {k["symbol"]: k["name"]
                 for k in kernel_symbols.values() if k["symbol"]}

    instructions: list[dict] = []
    current_function: str | None = None
    for line in objdump_text.splitlines():
        header = FN_HEADER.match(line)
        if header:
            current_function = header.group(2)
            continue
        insn = INSN.match(line)
        if not insn:
            continue
        address = int(insn.group(1), 16)
        text = insn.group(2)
        parts = text.split(None, 1)
        mnemonic = parts[0] if parts else ""
        operand = parts[1] if len(parts) > 1 else ""
        instructions.append({
            "address": address,
            "mnemonic": mnemonic,
            "operand": operand,
            "function": current_function,
        })

    edges: list[dict] = []
    indirect: list[dict] = []
    for index, insn in enumerate(instructions):
        if insn["mnemonic"] not in ("call", "jmp"):
            continue
        operand = insn["operand"]
        if operand.startswith("*"):
            resolved = _resolve_indirect(instructions, index, by_symbol)
            record = {
                "address": f"0x{insn['address']:x}",
                "caller": insn["function"],
                "operand": operand.split("#")[0].strip(),
                "resolved_callee": resolved,
            }
            indirect.append(record)
            if resolved is not None and insn["function"] != kernel_symbols[resolved]["symbol"]:
                edges.append({
                    "address": f"0x{insn['address']:x}",
                    "caller": insn["function"],
                    "callee": resolved,
                    "kind": "indirect-resolved",
                })
            continue
        target = _direct_target(operand)
        if target is None:
            continue
        if target in by_address and insn["function"] != kernel_symbols[by_address[target]]["symbol"]:
            edges.append({
                "address": f"0x{insn['address']:x}",
                "caller": insn["function"],
                "callee": by_address[target],
                "kind": "direct",
            })

    # De-duplicate by (address, caller, callee) to be safe; deterministic order.
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict] = []
    for edge in edges:
        key = (edge["address"], edge["caller"] or "", edge["callee"])
        if key not in seen:
            seen.add(key)
            unique.append(edge)
    return {"edges": unique, "indirect": indirect}


def _direct_target(operand: str) -> int | None:
    """Return the target address of a direct call/jmp operand, else None."""
    operand = operand.strip()
    if not operand:
        return None
    first = operand.split()[0]
    if not _is_hex(first):
        return None
    return int(first, 16)


def _resolve_indirect(instructions: list[dict], index: int,
                      by_symbol: dict[str, str]) -> str | None:
    """Resolve ``call *%reg`` to a kernel when the immediately preceding
    instruction loads that kernel's address into the same register."""
    insn = instructions[index]
    operand = insn["operand"].split("#")[0].strip()
    match = INDIRECT.match(operand)
    if match is None:
        return None
    register = match.group(1)
    if index == 0:
        return None
    prev = instructions[index - 1]
    if prev["mnemonic"] not in ("lea", "mov", "movabs"):
        return None
    prev_operand_full = prev["operand"]
    for mangled, name in by_symbol.items():
        if mangled in prev_operand_full:
            prev_operand = prev_operand_full.split("#")[0]
            destination = prev_operand.split(",")[-1].strip()
            if destination == f"%{register}":
                return name
    return None


# ---------------------------------------------------------------------------
# source: call sites to kernels and inlined helpers
# ---------------------------------------------------------------------------

def source_call_sites(files: dict[str, list[str]],
                      targets: tuple[str, ...]) -> list[dict]:
    """Grep source text for calls to ``targets``; classify test-only by scope.

    A call site is a line matching ``name(`` that is not the function's own
    definition and not inside a comment.  ``test_only`` is true when the line lies
    inside a ``mod tests { ... }`` block or an item carrying ``#[cfg(test)]`` or
    ``#[cfg(kani)]`` (neither is compiled into the shipped DSO).
    """
    sites: list[dict] = []
    pattern = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(re.escape(t) for t in targets) + r")\s*\(")
    for path, lines in files.items():
        test_ranges = _test_only_ranges(lines)
        enclosing = _enclosing_functions(lines)
        for lineno, line in enumerate(lines, start=1):
            for match in pattern.finditer(line):
                callee = match.group(1)
                if _is_definition(line, callee) or _is_comment(line):
                    continue
                sites.append({
                    "file": path,
                    "line": lineno,
                    "caller": enclosing.get(lineno),
                    "callee": callee,
                    "test_only": any(lo <= lineno <= hi for lo, hi in test_ranges),
                })
    return sites


_DEFN = re.compile(
    r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?(?:const\s+)?fn\s+")


def _is_definition(line: str, name: str) -> bool:
    return bool(_DEFN.match(line) and re.match(rf"{_DEFN.pattern}{re.escape(name)}\s*\(", line))


def _is_comment(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")


def _enclosing_functions(lines: list[str]) -> dict[int, str]:
    """Map line number -> nearest preceding ``fn NAME`` declaration (best-effort)."""
    fn_re = re.compile(r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]")
    enclosing: dict[int, str] = {}
    current: str | None = None
    for lineno, line in enumerate(lines, start=1):
        match = fn_re.match(line)
        if match:
            current = match.group(1)
        enclosing[lineno] = current
    return enclosing


def _test_only_ranges(lines: list[str]) -> list[tuple[int, int]]:
    """Return (start, end) line ranges that are inside ``mod tests`` or a
    ``#[cfg(test)]`` / ``#[cfg(kani)]`` item.  Conservative: only positively
    identified ranges."""
    ranges: list[tuple[int, int]] = []
    before, after = _line_depths(lines)
    length = len(lines)
    index = 0
    while index < length:
        line = lines[index]
        stripped = line.strip()
        if stripped.startswith("#[cfg(test)]") or stripped.startswith("#[cfg(kani)]"):
            # The attribute applies to the next item; find its opening ``{``.
            open_line = _next_open_brace(lines, index + 1)
            end = _block_end(before, after, open_line) if open_line else None
            if end is not None:
                ranges.append((index + 1, end))
                index = end
                continue
        if re.match(r"^\s*mod\s+tests\s*\{", line):
            end = _block_end(before, after, index + 1)
            if end is not None:
                ranges.append((index + 1, end))
                index = end
                continue
        index += 1
    return ranges


def _line_depths(lines: list[str]) -> tuple[list[int], list[int]]:
    """Brace depth at the start and end of each line, ignoring line comments,
    block comments and string/char literals.  Raw-string delimiters are handled
    approximately (backslash is literal after an ``r`` prefix)."""
    before: list[int] = []
    after: list[int] = []
    depth = 0
    in_block_comment = False
    for line in lines:
        before.append(depth)
        depth = _scan_line(line, depth, in_block_comment)
        in_block_comment = _ends_in_block_comment(line, in_block_comment)
        after.append(depth)
    return before, after


def _scan_line(line: str, depth: int, in_block_comment: bool) -> int:
    i = 0
    n = len(line)
    raw_prefix = False
    while i < n:
        if in_block_comment:
            if line[i] == "*" and i + 1 < n and line[i + 1] == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        char = line[i]
        if char == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if char == "/" and i + 1 < n and line[i + 1] == "*":
            in_block_comment = True
            i += 2
            continue
        if char == "r" and i + 1 < n and (line[i + 1] in "\"'#"):
            raw_prefix = True
            i += 1
            continue
        if char in "\"'":
            quote = char
            i += 1
            while i < n:
                if not raw_prefix and line[i] == "\\":
                    i += 2
                    continue
                if line[i] == quote:
                    i += 1
                    break
                i += 1
            raw_prefix = False
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        raw_prefix = False
        i += 1
    return depth


def _ends_in_block_comment(line: str, in_block_comment: bool) -> bool:
    i = 0
    n = len(line)
    while i < n:
        if in_block_comment:
            if line[i] == "*" and i + 1 < n and line[i + 1] == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if line[i] == "/" and i + 1 < n and line[i + 1] == "/":
            return False
        if line[i] == "/" and i + 1 < n and line[i + 1] == "*":
            in_block_comment = True
            i += 2
            continue
        i += 1
    return in_block_comment


def _next_open_brace(lines: list[str], start: int) -> int | None:
    """First 1-based line at or after ``start`` whose code contains ``{``."""
    for lineno in range(start, len(lines) + 1):
        if "{" in lines[lineno - 1]:
            return lineno
    return None


def _block_end(before: list[int], after: list[int], open_line: int) -> int | None:
    """1-based line of the ``}`` matching the opening ``{`` on ``open_line``."""
    if open_line is None or open_line < 1 or open_line > len(after):
        return None
    base = before[open_line - 1]
    for lineno in range(open_line, len(after) + 1):
        if after[lineno - 1] == base:
            return lineno
    return None


# ---------------------------------------------------------------------------
# disposition
# ---------------------------------------------------------------------------

def _obligation(callee: str, inlined: bool) -> str:
    base = (f"FRC-1 mathematical correctness and FRC-2 memory correctness of "
            f"`{callee}` are not discharged; the caller's Pre(c) => P is not "
            f"established at this call site")
    if inlined:
        base += (f"; `{callee}` is inlined in the shipped DSO (no symbol), so "
                 f"FRC-4 source-to-binary correspondence is additionally unresolved")
    return base


def _witness(callee: str) -> str:
    return (f"test-only source: the enclosing item is `#[cfg(test)]` / `#[cfg(kani)]` "
            f"/ inside a `mod tests` block and is not compiled into "
            f"`artifacts/phase2/install/lib/libcrypto.so.3`, so the site is outside "
            f"ReachableCallSites(`{callee}`) and cannot violate the precondition in "
            f"the shipped artefact")


def _assign(site: dict) -> dict:
    callee = site["callee"]
    inlined = callee in INLINED_HELPERS
    if site["provenance"] == "object":
        return {"disposition": "BLOCKED", "obligation": _obligation(callee, inlined),
                "witness": None}
    if site["test_only"]:
        return {"disposition": "EXCLUDED", "obligation": None, "witness": _witness(callee)}
    return {"disposition": "BLOCKED", "obligation": _obligation(callee, inlined),
            "witness": None}


# ---------------------------------------------------------------------------
# the derivation pipeline (pure over strings; tests feed synthetic input)
# ---------------------------------------------------------------------------

def derive_inventory(objdump_text: str, nm_text: str,
                     source_files: dict[str, list[str]],
                     dso_sha256: str, dso_build_id: str | None) -> dict:
    kernels = parse_nm(nm_text, KERNELS)
    parsed = parse_objdump(objdump_text, kernels)
    object_sites = []
    for edge in parsed["edges"]:
        object_sites.append({
            "provenance": "object",
            "location": edge["address"],
            "caller": edge["caller"],
            "callee": edge["callee"],
            "kind": edge["kind"],
        })

    source_sites = []
    for site in source_call_sites(source_files, KERNELS + INLINED_HELPERS):
        source_sites.append({
            "provenance": "source",
            "location": f"{site['file']}:{site['line']}",
            "caller": site["caller"],
            "callee": site["callee"],
            "test_only": site["test_only"],
        })

    sites: list[dict] = []
    for site in object_sites + source_sites:
        record = dict(site)
        record.update(_assign(site))
        sites.append(record)

    # Deterministic ordering: object sites by address, source sites by file:line.
    def sort_key(site: dict) -> tuple:
        if site["provenance"] == "object":
            return (0, int(site["location"], 16), site["callee"], site["caller"] or "")
        return (1, site["location"], site["callee"], site["caller"] or "")

    sites.sort(key=sort_key)

    counts = {"total": len(sites), "discharged": 0, "excluded": 0, "blocked": 0,
              "object": 0, "source": 0}
    for site in sites:
        counts[site["disposition"].lower()] += 1
        counts[site["provenance"]] += 1

    resolved_indirect = [i for i in parsed["indirect"] if i["resolved_callee"]]
    indirect_summary = {
        "total": len(parsed["indirect"]),
        "resolved_to_kernel": len(resolved_indirect),
        "unresolved": len(parsed["indirect"]) - len(resolved_indirect),
        "note": ("unresolved indirect call/jmp instructions are attributed to their "
                 "enclosing function but cannot be resolved to a kernel target, so "
                 "they are counted here and not listed as kernel sites"),
    }

    return {
        "schema": SCHEMA,
        "purpose": (
            "mechanically derived call-site inventory for the cryptographic "
            "kernels, with each site DISCHARGED, EXCLUDED (written witness), or "
            "BLOCKED (named obligation). FRC-1 / FRC-2 are PARTIAL, so no site is "
            "DISCHARGED; a BLOCKED site is not a discharged precondition."),
        "dso": {
            "path": str(DSO.relative_to(REPO_ROOT)),
            "sha256": dso_sha256,
            "build_id": dso_build_id,
        },
        "expected_sha256": EXPECTED_SHA256,
        "kernels": kernels,
        "inlined_helpers": list(INLINED_HELPERS),
        "sites": sites,
        "indirect_calls": indirect_summary,
        "indirect_resolved_to_kernel": resolved_indirect,
        "counts": counts,
        "limits": [
            "extent resolution is not refinement; this inventory names call sites, "
            "it proves nothing about the bytes",
            "DISCHARGED is never assigned: FRC-1 and FRC-2 are PARTIAL, so a "
            "BLOCKED site is not a discharged precondition",
            "an indirect call is resolved to a kernel only from the immediately "
            "preceding instruction's register load of that kernel's address; other "
            "indirect dispatch (PLT/GOT, trait-object vtables) is enumerated but "
            "unresolved",
            "source test-only detection is conservative: a site is EXCLUDED only "
            "when positively inside `mod tests` / a `#[cfg(test)]` / `#[cfg(kani)]` "
            "item, so an unrecognised test site is BLOCKED, never falsely EXCLUDED",
            "only this DSO digest and these five kernels (and their inlined "
            "helpers) are covered",
        ],
    }


# ---------------------------------------------------------------------------
# validation (used by --check and the tests)
# ---------------------------------------------------------------------------

def validate(document: dict) -> list[Refusal]:
    findings: list[Refusal] = []
    if document.get("schema") != SCHEMA:
        findings.append(Refusal(FRC5_SCHEMA_DRIFT,
                                f"schema is {document.get('schema')!r}"))
    if document.get("dso", {}).get("sha256") != EXPECTED_SHA256:
        findings.append(Refusal(FRC5_DSO_DIGEST_MISMATCH,
                                "the recorded DSO sha256 does not match the pinned digest"))
    sites = document.get("sites")
    if not isinstance(sites, list):
        findings.append(Refusal(FRC5_COUNT_MISMATCH, "`sites` is not a list"))
        return findings

    counts = document.get("counts", {})
    for disposition in ("DISCHARGED", "EXCLUDED", "BLOCKED"):
        key = disposition.lower()
        expected = sum(1 for s in sites if s.get("disposition") == disposition)
        if counts.get(key) != expected:
            findings.append(Refusal(FRC5_COUNT_MISMATCH,
                                    f"counts.{key} is {counts.get(key)!r}, expected {expected}"))
    if counts.get("total") != len(sites):
        findings.append(Refusal(FRC5_COUNT_MISMATCH,
                                f"counts.total is {counts.get('total')!r}, expected {len(sites)}"))

    for site in sites:
        disposition = site.get("disposition")
        if disposition is None:
            findings.append(Refusal(FRC5_SITE_NO_DISPOSITION,
                                    f"site {site.get('location')!r} has no disposition"))
            continue
        if disposition not in DISPOSITIONS:
            findings.append(Refusal(FRC5_SITE_BAD_DISPOSITION,
                                    f"site {site.get('location')!r} has disposition {disposition!r}"))
            continue
        if disposition == "DISCHARGED":
            findings.append(Refusal(FRC5_DISCHARGED_UNSUPPORTED,
                                    f"site {site.get('location')!r} is DISCHARGED, which no "
                                    f"FRC-1/FRC-2 evidence supports"))
        elif disposition == "EXCLUDED" and not site.get("witness"):
            findings.append(Refusal(FRC5_EXCLUDED_WITHOUT_WITNESS,
                                    f"site {site.get('location')!r} is EXCLUDED without a witness"))
        elif disposition == "BLOCKED" and not site.get("obligation"):
            findings.append(Refusal(FRC5_BLOCKED_WITHOUT_OBLIGATION,
                                    f"site {site.get('location')!r} is BLOCKED without an obligation"))
    return findings


# ---------------------------------------------------------------------------
# collection and CLI
# ---------------------------------------------------------------------------

def collect(root: Path) -> dict:
    dso = root / DSO.relative_to(REPO_ROOT)
    if not dso.is_file():
        raise Refusal(FRC5_DSO_ABSENT, f"{dso} is absent")
    digest = sha256(dso)
    if digest != EXPECTED_SHA256:
        raise Refusal(FRC5_DSO_DIGEST_MISMATCH,
                      f"{dso} sha256 is {digest}, expected {EXPECTED_SHA256}")

    objdump_text = _run(["objdump", "-d", "--no-show-raw-insn", str(dso)])
    nm_text = _run(["nm", "--print-size", "--defined-only", str(dso)])

    source_files: dict[str, list[str]] = {}
    src = root / "src"
    for path in sorted(src.rglob("*.rs")):
        relative = str(path.relative_to(root))
        source_files[relative] = path.read_text(encoding="utf-8").splitlines()

    return derive_inventory(objdump_text, nm_text, source_files, digest, build_id(dso))


def _write(root: Path) -> Path:
    document = collect(root)
    refusals = validate(document)
    if refusals:
        raise refusals[0]
    document["tools"] = {
        "objdump": tool_version("objdump"),
        "nm": tool_version("nm"),
        "readelf": tool_version("readelf"),
        "python": sys.version.split()[0],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")
    return OUT


def _check(root: Path) -> list[Refusal]:
    if not OUT.is_file():
        return [Refusal(FRC5_MISSING, f"{OUT} is absent")]
    document = json.loads(OUT.read_text(encoding="utf-8"))
    findings = validate(document)
    if findings:
        return findings
    derived = collect(root)
    derived["tools"] = document.get("tools", {})
    current = json.dumps(derived, indent=1, sort_keys=True)
    recorded = json.dumps(document, indent=1, sort_keys=True)
    if current != recorded:
        findings.append(Refusal(FRC5_DRIFT,
                                "the recorded inventory no longer matches the derived one"))
    return findings


def _self_test() -> int:
    synthetic_objdump = """\
artifacts/phase2/install/lib/libcrypto.so.3:     file format elf64-x86-64

Disassembly of section .text:

0000000000161120 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith17mont_mul_fallible>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000192c30 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith20mont_mul_ladder_into>:
  192c30:\tsub    $0x8,%rsp
  192c37:\tret

0000000000200000 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith15run_mont_ladder>:
  200000:\tcall   161120 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith17mont_mul_fallible>
  200005:\tcall   192c30 <_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith20mont_mul_ladder_into>
  20000a:\tcall   *%rax
  20000b:\tret
"""
    synthetic_nm = """\
0000000000161120 0000000000000791 t _RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith17mont_mul_fallible
0000000000192c30 0000000000001edf t _RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith20mont_mul_ladder_into
"""
    kernels = parse_nm(synthetic_nm, ("mont_mul_fallible", "mont_mul_ladder_into"))
    parsed = parse_objdump(synthetic_objdump, kernels)
    edges = parsed["edges"]
    caller = "_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith15run_mont_ladder"
    expected = [
        ("0x200000", caller, "mont_mul_fallible"),
        ("0x200005", caller, "mont_mul_ladder_into"),
    ]
    got = sorted((e["address"], e["caller"] or "", e["callee"]) for e in edges)
    if got != expected:
        print(f"self-test FAILED: edges {got} != expected {expected}")
        return 1

    # A site without a disposition must be refused.
    document = {
        "schema": SCHEMA,
        "dso": {"sha256": EXPECTED_SHA256},
        "sites": [{"location": "0x1", "caller": "f", "callee": "mont_mul_fallible"}],
        "counts": {"total": 1, "discharged": 0, "excluded": 0, "blocked": 0},
    }
    refusals = validate(document)
    if not any(r.code == FRC5_SITE_NO_DISPOSITION for r in refusals):
        print("self-test FAILED: a site without a disposition was not refused")
        return 1

    print("self-test: ok (parser edges and missing-disposition refusal)")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.self_test:
        return _self_test()

    try:
        if args.write:
            path = _write(root)
            document = json.loads(path.read_text(encoding="utf-8"))
            counts = document["counts"]
            print(f"frc-callsites: wrote {path.relative_to(root)} "
                  f"({counts['total']} sites: {counts['discharged']} discharged, "
                  f"{counts['excluded']} excluded, {counts['blocked']} blocked)")
            return 0
        if args.list:
            if not OUT.is_file():
                raise Refusal(FRC5_MISSING, f"{OUT} is absent")
            document = json.loads(OUT.read_text(encoding="utf-8"))
            for site in document["sites"]:
                print(f"{site['location']}\t{site['caller']}\t{site['callee']}\t"
                      f"{site['disposition']}")
            return 0
        refusals = _check(root)
    except Refusal as refusal:
        print(f"[{refusal.code}] {refusal.detail}")
        return 1

    for refusal in refusals:
        print(f"[{refusal.code}] {refusal.detail}")
    if refusals:
        return 1
    print("frc-callsites: ok: the recorded call-site inventory matches the derived one")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
