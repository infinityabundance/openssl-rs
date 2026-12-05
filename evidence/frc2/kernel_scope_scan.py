#!/usr/bin/env python3
"""Mechanical memory-boundary scan for the five FRC-5 kernel symbols.

This is the instrument behind `evidence/frc2/KERNEL-PATH-CONTRACT.md`.  It does
not prove anything by itself: it extracts the *exact source span* of each kernel
(by name, brace-matched), strips comments and string literals, counts the
`unsafe` tokens in the remaining code, and records the geometry checks present
in the span.  The claim it supports is narrow and checkable:

  * every kernel body except `wide_mul_x86` contains no `unsafe` operation, so
    the Rust type system -- not a proof campaign -- is what makes its interior
    memory-safe;
  * `wide_mul_x86` is the one `unsafe fn`, with a `#[target_feature]` and a
    `# Safety` section, reached only through `Arch`, whose constructor requires
    the recorded CPU capability predicate.

Controls (both mandatory):
  POSITIVE: a body that *does* contain `unsafe` must be reported non-zero
            (the scan is run over `wide_mul_x86` itself and over
            `runtime::secret`'s cleanse wrapper).
  NEGATIVE: a comment-only occurrence of the word "unsafe" must not count.

Usage:
    python3 evidence/frc2/kernel_scope_scan.py            # print + write JSON
    python3 evidence/frc2/kernel_scope_scan.py --check    # recompute, refuse drift
    python3 evidence/frc2/kernel_scope_scan.py --self-test
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent / "KERNEL-SCOPE.json"

# (symbol, file, declaration regex, expected interior unsafe count)
# The count is the number of `unsafe` tokens in code (comments/strings removed).
KERNELS = [
    ("mont_reduce_into", "src/ec/p256.rs", r"^fn mont_reduce_into\(", 0),
    ("wide_mul_into", "src/ec/p256.rs", r"^fn wide_mul_into\(", 0),
    ("mont_n0", "src/bn/arith.rs", r"^fn mont_n0\(", 0),
    ("mul_add_carry", "src/bn/arith.rs", r"^fn mul_add_carry\(", 0),
    ("wide_mul_x86", "src/ec/p256.rs", r"^unsafe fn wide_mul_x86\(", 1),
    ("mont_mul_sos_into", "src/bn/arith.rs", r"^fn mont_mul_sos_into\(", 0),
    ("redc_into", "src/bn/arith.rs", r"^fn redc_into\(", 0),
    ("mont_mul_cios_into", "src/bn/arith.rs", r"^fn mont_mul_cios_into\(", 0),
    ("mont_mul_cios_fixed", "src/bn/arith.rs", r"^fn mont_mul_cios_fixed<", 0),
    ("mont_mul_cios_dispatch", "src/bn/arith.rs", r"^fn mont_mul_cios_dispatch\(", 0),
    ("mont_mul_ladder_into", "src/bn/arith.rs", r"^fn mont_mul_ladder_into\(", 0),
    ("mont_mul_fallible", "src/bn/arith.rs", r"^pub\(crate\) fn mont_mul_fallible\(", 0),
    ("mont_mul_fallible_with", "src/bn/arith.rs", r"^pub\(crate\) fn mont_mul_fallible_with\(", 0),
    ("mod_exp_core_consttime_staged", "src/bn/arith.rs",
     r"^fn mod_exp_core_consttime_staged\(", 0),
    ("add_carry", "src/ec/p256.rs", r"^fn add_carry\(", 0),
    ("sub_borrow", "src/ec/p256.rs", r"^fn sub_borrow\(", 0),
    # positive control: this body carries one `unsafe { ... }` block
    ("cleanse_allocation", "src/runtime/secret.rs", r"^fn cleanse_allocation", 1),
]

GEOMETRY = {
    "mont_mul_sos_into": ["mont_geometry_ok("],
    "mont_mul_cios_into": ["mont_geometry_ok("],
    "mont_mul_cios_dispatch": ["mont_geometry_ok("],
    "mont_mul_cios_fixed": ["try_from(", "ACC < N + 2"],
    "mont_mul_fallible_with": ["checked_mul(", "checked_add("],
}


def strip_comments_and_strings(text: str) -> str:
    """Remove //, /* */ and string/char literals so word counts are code-only."""
    out = []
    i, n = 0, len(text)
    state = "code"
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line"
                i += 2
                continue
            if c == "/" and nxt == "*":
                state = "block"
                i += 2
                continue
            if c == '"':
                state = "string"
                i += 1
                continue
            if c == "'" and nxt not in (" ", ""):
                # char literal or lifetime; only treat a closed one-char literal as a string
                j = i + 1
                if j + 1 < n and text[j + 1] == "'":
                    i = j + 2
                    continue
            out.append(c)
            i += 1
        elif state == "line":
            if c == "\n":
                state = "code"
                out.append(c)
            i += 1
        elif state == "block":
            if c == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
            i += 1
        else:  # string
            if c == "\\":
                i += 2
                continue
            if c == '"':
                state = "code"
            i += 1
    return "".join(out)


def extract_span(lines: list[str], pattern: str):
    rx = re.compile(pattern)
    for i, line in enumerate(lines):
        if rx.search(line):
            depth = 0
            started = False
            for j in range(i, len(lines)):
                depth += lines[j].count("{") - lines[j].count("}")
                if "{" in lines[j]:
                    started = True
                if started and depth <= 0:
                    return i + 1, j + 1, "\n".join(lines[i : j + 1])
            return i + 1, len(lines), "\n".join(lines[i:])
    return None


def count_unsafe(code: str) -> int:
    return len(re.findall(r"\bunsafe\b", code))


# Constructs that would move the memory obligation into a raw/unsafe operation.
# Every one must be absent from the safe kernel bodies; `wide_mul_x86` is the one
# body expected to be an `unsafe fn` and is reported separately.
FORBIDDEN = {
    "MaybeUninit": r"\bMaybeUninit\b",
    "transmute": r"\btransmute\b",
    "from_raw_parts": r"\bfrom_raw_parts(_mut)?\b",
    "get_unchecked": r"\bget_unchecked(_mut)?\b",
    "set_len": r"\bset_len\b",
    "raw_mut_ptr": r"\*mut\s+[A-Za-z_]",
    "raw_const_ptr": r"\*const\s+[A-Za-z_]",
}


def scan() -> dict:
    records = []
    sources = {}
    for name, path, pattern, expected in KERNELS:
        p = ROOT / path
        raw = p.read_text()
        sources[path] = hashlib.sha256(raw.encode()).hexdigest()
        lines = raw.splitlines()
        span = extract_span(lines, pattern)
        if span is None:
            records.append({"symbol": name, "file": path, "found": False})
            continue
        start, end, text = span
        code = strip_comments_and_strings(text)
        found = count_unsafe(code)
        rec = {
            "symbol": name,
            "file": path,
            "start_line": start,
            "end_line": end,
            "sha256_of_span": hashlib.sha256(text.encode()).hexdigest(),
            "unsafe_tokens_in_code": found,
            "expected_unsafe_tokens": expected,
            "found": True,
            "matches_expectation": found == expected,
        }
        for check in GEOMETRY.get(name, []):
            rec.setdefault("geometry_checks", []).append(
                {"text": check, "present": check in code}
            )
        rec["forbidden_constructs"] = {
            key: len(re.findall(rx, code)) for key, rx in FORBIDDEN.items()
        }
        records.append(rec)

    controls = {
        "positive": {
            "description": "wide_mul_x86 and cleanse_allocation contain `unsafe` and are reported non-zero",
            "symbols": ["wide_mul_x86", "cleanse_allocation"],
            "fired": all(
                r.get("unsafe_tokens_in_code", 0) > 0
                for r in records
                if r["symbol"] in ("wide_mul_x86", "cleanse_allocation")
            ),
        },
        "negative": {
            "description": "a comment-only `unsafe` token is not counted",
            "sample": "// SAFETY: unsafe is a word in this comment\nfn f() {}",
            "count": count_unsafe(
                strip_comments_and_strings(
                    "// SAFETY: unsafe is a word in this comment\nfn f() {}"
                )
            ),
            "fired": count_unsafe(
                strip_comments_and_strings(
                    "// SAFETY: unsafe is a word in this comment\nfn f() {}"
                )
            )
            == 0,
        },
    }
    return {
        "schema": "openssl-rs.frc2.kernel-scope-scan/v1",
        "purpose": (
            "enumerate the unsafe operations in the five FRC-5 kernel bodies; "
            "the claim is that only wide_mul_x86 has one, so the others are "
            "memory-safe by the Rust type system"
        ),
        "source_sha256": sources,
        "kernels": records,
        "controls": controls,
        "all_expectations_match": all(r.get("matches_expectation") for r in records),
        "geometry_all_present": all(
            all(c["present"] for c in r.get("geometry_checks", []))
            for r in records
        ),
        "forbidden_constructs_absent": all(
            all(n == 0 for n in r.get("forbidden_constructs", {}).values())
            for r in records
        ),
    }


def main() -> int:
    doc = scan()
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--self-test" in sys.argv:
        ok = (
            doc["all_expectations_match"]
            and doc["controls"]["positive"]["fired"]
            and doc["controls"]["negative"]["fired"]
            and doc["geometry_all_present"]
            and doc["forbidden_constructs_absent"]
        )
        print("self-test:", "ok" if ok else "FAILED")
        return 0 if ok else 1
    if "--check" in sys.argv:
        if not OUT.exists():
            print("missing", OUT)
            return 1
        if OUT.read_text() != text:
            print("DRIFT", OUT)
            return 1
        print("ok", OUT.relative_to(ROOT))
        return 0
    OUT.write_text(text)
    for r in doc["kernels"]:
        if r.get("found"):
            print(
                f"  {r['symbol']:32s} {r['file']}:{r['start_line']}-{r['end_line']}"
                f"  unsafe={r['unsafe_tokens_in_code']}"
            )
    print("controls:", doc["controls"]["positive"]["fired"], doc["controls"]["negative"]["fired"])
    print("forbidden constructs absent:", doc["forbidden_constructs_absent"])
    print("wrote", OUT.relative_to(ROOT))
    return 0 if doc["all_expectations_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
