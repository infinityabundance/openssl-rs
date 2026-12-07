#!/usr/bin/env python3
"""openssl-rs — a cross-DSO symbol must be declared before it can be exported.

Why this gate exists
--------------------
The runtime partition gives libcrypto one authoritative implementation and lets
libssl call through the crypto ABI. A symbol that lives in libcrypto but is only
`#[no_mangle]` is *not* exported: the generated version script ends with
`local: *;`, so the linker makes it `LOCAL` (readelf type `t`, absent from
`.dynsym`). In a two-DSO link libssl's reference then fails to resolve. In the
current monolithic build the defect is invisible because both sides are the same
object.

`phase2_courts.court_abi_symbol` cannot see this class: it compares the
*exported* surface against the authority, and a symbol that never appears in the
candidate's dynamic table is simply not part of either set. The recurrence is
therefore caught statically, from the two declarations that must agree:

* every `extern "C"` declaration in `src/crypto_abi.rs` that is not an authority
  symbol (and is defined in a crypto-only module) is a foreign call libssl makes
  into libcrypto, so it must be listed in `internal_exports.INTERNAL_EXPORTS`;
* a non-authority `#[no_mangle]`/`#[export_name]` definition on one side of the
  artifact boundary that is referenced from the other side must likewise be
  listed, unless it is explicitly declared deliberately single-artifact.

`ABI-SYMBOL` then proves the declared extras really are `FUNC/GLOBAL` in
`OPENSSL_RS_INTERNAL_1.0`; this gate proves nothing was left out of that list.

Modes
-----
    python3 forensics/tools/internal_export_check.py            # static + DSO
    python3 forensics/tools/internal_export_check.py --static-only
    python3 forensics/tools/internal_export_check.py --negative-control

`--static-only` needs no build and is what `docs_consistency.py` wires in. The
DSO and version-script checks read the already-built `artifacts/phase2` output;
when that output is absent they report `NOT_RUN` with the reason and do not turn
into a silent pass.

Exit codes: 0 pass, 1 a finding, 2 the static inputs are missing (cannot run).

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from atlas_common import (  # noqa: E402
    PRODUCTION_AUTHORITY,
    authority_atlas_dir,
    read_dynsyms,
)
from internal_exports import INTERNAL_EXPORTS, INTERNAL_EXPORT_NODE  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC = REPO_ROOT / "src"
PHASE2 = REPO_ROOT / "artifacts" / "phase2"
LIBS = {"libcrypto": "libcrypto.so.3", "libssl": "libssl.so.3"}

# Modules compiled into *both* artifacts. A definition here is present in each
# DSO, so it is not a cross-DSO reference and needs no internal export. The list
# is the split's shared-boundary set (see forensics/rt-split/ARCHIVE-SPLIT-
# BREAKDOWN-2.md); `ffi_guard` is the stateless unwind leaf and `dso_shared` is
# the dynamic-lookup boundary that resolves the thread/panic accessors.
SHARED_MODULE_FILES = frozenset({
    "src/crypto_abi.rs",
    "src/evp_leaf.rs",
    "src/asn1_leaf.rs",
    "src/asn1_flags.rs",
    "src/err_shim.rs",
    "src/err_reasons.rs",
    "src/ffi_guard.rs",
    "src/runtime/dso_shared.rs",
})

# A symbol in one of these positions needs the internal node. The two rows are
# the only legitimate reasons to omit a foreign declaration from the node; an
# entry must name the symbol explicitly rather than widen a class.
DELIBERATELY_SINGLE_ARTIFACT: dict[str, str] = {}

_FN_DEF = re.compile(
    r"(?m)^[ \t]*#\[no_mangle\][ \t]*\n"
    r"(?:[ \t]*(?://[^\n]*|/\*.*?\*/|#!?\[[^\]]*\])\n)*"
    r"[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:extern\s+\"C\"\s+)?fn\s+([A-Za-z0-9_]+)"
)
_STATIC_DEF = re.compile(
    r"(?m)^[ \t]*#\[no_mangle\][ \t]*\n"
    r"(?:[ \t]*(?://[^\n]*|#!?\[[^\]]*\])\n)*"
    r"[ \t]*(?:pub(?:\([^)]*\))?\s+)?static\s+(?:mut\s+)?([A-Za-z0-9_]+)"
)
_EXPORT_NAME = re.compile(
    r"(?m)^[ \t]*#\[export_name\s*=\s*\"([^\"]+)\"\][ \t]*\n"
    r"(?:[ \t]*(?://[^\n]*|#!?\[[^\]]*\])\n)*"
    r"[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:extern\s+\"C\"\s+)?fn\s+([A-Za-z0-9_]+)"
)
_EXTERN_DECL = re.compile(r"pub\(crate\) unsafe fn ([A-Za-z0-9_]+)\s*[<(]")


def _side(rel: str) -> str:
    if rel in SHARED_MODULE_FILES:
        return "shared"
    if rel.startswith("src/ssl/") or rel.startswith("src/apps/"):
        return "ssl"
    return "crypto"


def _source_texts() -> dict[str, str]:
    return {
        path.relative_to(REPO_ROOT).as_posix(): path.read_text(errors="replace")
        for path in SRC.rglob("*.rs")
    }


def _definitions(texts: dict[str, str]) -> dict[str, set[str]]:
    """Exported name -> the source files that define it."""
    defs: dict[str, set[str]] = {}
    for rel, text in texts.items():
        for pattern, group in ((_FN_DEF, 1), (_STATIC_DEF, 1), (_EXPORT_NAME, 1)):
            for match in pattern.finditer(text):
                defs.setdefault(match.group(group), set()).add(rel)
    return defs


def _crypto_abi_foreign_decls(texts: dict[str, str]) -> set[str]:
    """Names declared inside `unsafe extern "C" { ... }` in crypto_abi.rs.

    Brace matching matters: a plain regex over the file would also pick up local
    helpers such as `cleanse`, which are definitions, not foreign declarations.
    """
    text = texts.get("src/crypto_abi.rs", "")
    names: set[str] = set()
    for match in re.finditer(r"unsafe extern \"C\"\s*\{", text):
        depth = 1
        idx = match.end()
        while idx < len(text) and depth:
            if text[idx] == "{":
                depth += 1
            elif text[idx] == "}":
                depth -= 1
            idx += 1
        names.update(_EXTERN_DECL.findall(text[match.end():idx - 1]))
    return names


def _authority_symbols() -> dict[str, set[str]]:
    atlas = authority_atlas_dir(PRODUCTION_AUTHORITY)
    out: dict[str, set[str]] = {}
    for lib in LIBS:
        doc = __import__("json").loads((atlas / f"symbols-{lib}.json").read_text())
        out[lib] = {
            record["symbol"]
            for record in doc["body"]["records"]
            if (record.get("dso") or {}).get("present")
        }
    return out


def check_static(extra_foreign: frozenset[str] = frozenset()) -> tuple[list[str], dict]:
    """Declared-vs-referenced consistency. Needs no build."""
    texts = _source_texts()
    defs = _definitions(texts)
    authority = _authority_symbols()
    findings: list[str] = []

    for lib, declared in INTERNAL_EXPORTS.items():
        for sym in declared:
            if sym in authority.get(lib, set()):
                findings.append(
                    f"{lib}: {sym} is declared in {INTERNAL_EXPORT_NODE} but is an "
                    "authority symbol; it belongs in an authority node only")
            if sym not in defs:
                findings.append(
                    f"{lib}: {sym} is declared in {INTERNAL_EXPORT_NODE} but no "
                    "#[no_mangle]/#[export_name] definition exists in src/")

    foreign = _crypto_abi_foreign_decls(texts) | set(extra_foreign)
    for sym in sorted(foreign):
        if sym in authority["libcrypto"]:
            continue  # resolved from the authority node, not the internal one
        sides = {_side(rel) for rel in defs.get(sym, ())}
        if sides == {"shared"}:
            continue  # compiled into both artifacts
        if sym in DELIBERATELY_SINGLE_ARTIFACT:
            continue
        if sym not in INTERNAL_EXPORTS["libcrypto"]:
            where = ", ".join(sorted(defs.get(sym, ()))) or "no in-crate definition"
            findings.append(
                f"libcrypto: {sym} is called across the DSO boundary (crypto_abi "
                f"declaration; definition: {where}) but is not in "
                f"{INTERNAL_EXPORT_NODE}; the linker will make it LOCAL and libssl "
                "will not resolve it")

    # Direct references that bypass the crypto_abi seam. Tokenise the other side
    # once and intersect, rather than searching each name over every file. Only
    # underscore-bearing C-style names are considered: Rust helper names on a
    # `#[no_mangle]` (there are a few) would otherwise collide with ordinary
    # identifiers and make the gate cry wolf.
    ident = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
    declared_crypto = set(INTERNAL_EXPORTS.get("libcrypto", ())) | set(
        DELIBERATELY_SINGLE_ARTIFACT)
    declared_ssl = set(INTERNAL_EXPORTS.get("libssl", ())) | set(
        DELIBERATELY_SINGLE_ARTIFACT)
    crypto_defs = {n for n, fs in defs.items()
                   if "_" in n and n not in declared_crypto
                   and n not in authority["libcrypto"] | authority["libssl"]
                   and "shared" not in {_side(f) for f in fs}
                   and "crypto" in {_side(f) for f in fs}}
    ssl_defs = {n for n, fs in defs.items()
                if "_" in n and n not in declared_ssl
                and n not in authority["libcrypto"] | authority["libssl"]
                and {_side(f) for f in fs} == {"ssl"}}
    for rel, text in texts.items():
        side = _side(rel)
        if side == "ssl":
            leaked = crypto_defs & set(ident.findall(text))
            if leaked:
                findings.append(
                    "crypto-only symbols referenced from the SSL artifact without "
                    f"an internal export: {', '.join(sorted(leaked))} ({rel})")
        elif side == "crypto":
            leaked = ssl_defs & set(ident.findall(text))
            if leaked:
                findings.append(
                    "SSL-only symbols referenced from the crypto artifact without "
                    f"an internal export: {', '.join(sorted(leaked))} ({rel})")

    counts = {
        "definitions": len(defs),
        "authority": len(authority["libcrypto"]) + len(authority["libssl"]),
        "non_authority_definitions": sum(
            1 for n in defs if n not in authority["libcrypto"] | authority["libssl"]),
        "declared_internal": sum(len(v) for v in INTERNAL_EXPORTS.values()),
        "crypto_abi_foreign": len(_crypto_abi_foreign_decls(texts)),
    }
    return findings, counts


def check_version_scripts() -> tuple[list[str], list[str]]:
    findings: list[str] = []
    notes: list[str] = []
    for lib, declared in INTERNAL_EXPORTS.items():
        if not declared:
            continue
        script = PHASE2 / f"{lib}.ld"
        if not script.is_file():
            notes.append(f"{script.relative_to(REPO_ROOT)}: NOT_RUN (not generated)")
            continue
        text = script.read_text(errors="replace")
        start = text.find(f"{INTERNAL_EXPORT_NODE} {{")
        if start < 0:
            findings.append(f"{script.relative_to(REPO_ROOT)}: node "
                            f"{INTERNAL_EXPORT_NODE} is absent")
            continue
        block = text[start:text.find("};", start)]
        for sym in declared:
            if not re.search(rf"^\s*{re.escape(sym)};", block, re.MULTILINE):
                findings.append(f"{script.relative_to(REPO_ROOT)}: {sym} is declared "
                                f"internal but not emitted in {INTERNAL_EXPORT_NODE}")
    return findings, notes


def _read_dynsyms_or_reason(dso: Path) -> tuple[list | None, str | None]:
    """Read a DSO's dynamic symbol table, or explain why it cannot be read.

    A present DSO is not enough: the table is read through ``readelf``.  When
    that tool is absent (``FileNotFoundError``), is not a usable executable
    (``ENOEXEC``) or otherwise cannot be started, an ``OSError`` is raised.  That
    is an environment gap and must be recorded as ``NOT_RUN`` -- it is neither a
    pass nor the source-level finding this gate exists to raise.  The exact same
    class was previously mis-handled here, turning an absent ``readelf`` into a
    crash instead of a negative result.
    """
    try:
        return read_dynsyms(dso), None
    except OSError as exc:
        return None, str(exc) or exc.__class__.__name__


def check_emitted_dso() -> tuple[list[str], list[str]]:
    findings: list[str] = []
    notes: list[str] = []
    for lib, declared in INTERNAL_EXPORTS.items():
        if not declared:
            continue
        dso = PHASE2 / "install" / "lib" / LIBS[lib]
        if not dso.is_file():
            notes.append(f"{dso.relative_to(REPO_ROOT)}: NOT_RUN (not built)")
            continue
        symbols, unreadable = _read_dynsyms_or_reason(dso)
        if symbols is None:
            notes.append(f"{dso.relative_to(REPO_ROOT)}: NOT_RUN (dynamic symbol "
                         f"table unreadable: {unreadable})")
            continue
        actual = {
            sym.name: sym
            for sym in symbols
            if sym.defined and sym.bind in ("GLOBAL", "WEAK") and sym.ndx != "ABS"
        }
        for sym in declared:
            got = actual.get(sym)
            if got is None:
                findings.append(f"{lib}: {sym} is declared internal but absent from "
                                f"the built DSO's dynamic symbol table (LOCAL)")
            elif got.bind != "GLOBAL" or got.stype != "FUNC":
                findings.append(f"{lib}: {sym} is {got.stype}/{got.bind}, expected "
                                "FUNC/GLOBAL")
            elif got.version != INTERNAL_EXPORT_NODE:
                findings.append(f"{lib}: {sym} is versioned {got.version!r}, expected "
                                f"{INTERNAL_EXPORT_NODE!r}")
    return findings, notes


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--static-only", action="store_true",
                    help="skip the built-DSO and version-script checks (no build needed)")
    ap.add_argument("--negative-control", action="store_true",
                    help="inject a synthetic cross-DSO declaration missing from the "
                         "node and confirm the static check refuses it")
    args = ap.parse_args(argv)

    try:
        findings, counts = check_static()
    except FileNotFoundError as exc:
        print(f"internal-export-check: NOT_RUN: missing static input: {exc}")
        return 2

    if args.negative_control:
        # `openssl_rs_store_vctrl` is a real crypto-only `#[no_mangle]` definition
        # that is not in the internal node. Declaring it as a foreign call must
        # produce a finding; if it does not, the check cannot detect the class.
        injected = "openssl_rs_store_vctrl"
        control_findings, _ = check_static(frozenset({injected}))
        fired = any(injected in f for f in control_findings)
        if not fired:
            print("internal-export-check: negative control FAILED: injecting "
                  f"{injected} as a foreign declaration produced no finding")
            return 1
        print(f"internal-export-check: negative control fired ({injected} refused)")
        return 0

    notes: list[str] = []
    if not args.static_only:
        for check in (check_version_scripts, check_emitted_dso):
            more_findings, more_notes = check()
            findings.extend(more_findings)
            notes.extend(more_notes)

    print("internal-export-check: "
          f"{counts['definitions']} exported definitions, "
          f"{counts['non_authority_definitions']} non-authority, "
          f"{counts['declared_internal']} declared internal, "
          f"{counts['crypto_abi_foreign']} crypto_abi foreign declarations")
    for note in notes:
        print(f"internal-export-check: {note}")
    for finding in findings:
        print(f"internal-export-check: FAIL: {finding}")
    if findings:
        print("internal-export-check: a cross-DSO symbol must be in "
              f"{INTERNAL_EXPORT_NODE}; add it to forensics/tools/internal_exports.py "
              "and regenerate the version script, or record why it is deliberately "
              "single-artifact (DELIBERATELY_SINGLE_ARTIFACT)")
        return 1
    print("internal-export-check: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
