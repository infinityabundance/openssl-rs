#!/usr/bin/env python3
"""Append the recorded Witness records to WITNESSES. Data-only insertion.

Verifies the tuple boundaries, appends exactly the literal's entries before the
closing ')', checks the resulting count, and py_compiles the gate.  It does not
alter patterns, categories, thresholds or acceptance logic.
"""
import py_compile
from pathlib import Path

gate = Path("forensics/tools/ct_release_gate.py")
lit = Path("evidence/release-split/runs/witnesses-147b7b72.err")

lines = gate.read_text().splitlines(keepends=True)
litl = lit.read_text().splitlines(keepends=True)

assert litl[0].startswith("WITNESSES: tuple[Witness"), repr(litl[0])
assert litl[-1].strip() == ")", repr(litl[-1])
entries = [e for e in litl[1:-1] if e.strip()]
assert entries, "no witness entries in literal"
assert all(e.startswith("    Witness(") or e.startswith("            ") for e in entries), \
    "unexpected indentation in literal"

hdrs = [i for i, l in enumerate(lines) if l.startswith("WITNESSES: tuple[Witness")]
assert len(hdrs) == 1, f"expected one WITNESSES header, got {hdrs}"
h = hdrs[0]
close = next(i for i in range(h + 1, len(lines)) if lines[i].rstrip("\n") == ")")

old = sum(1 for l in lines if l.startswith("    Witness("))
new = lines[:close] + entries + lines[close:]
gate.write_text("".join(new))
tot = sum(1 for l in new if l.startswith("    Witness("))
assert tot == old + len(entries), (old, len(entries), tot)
py_compile.compile(str(gate), doraise=True)
print(f"inserted {len(entries)} witness lines; WITNESSES now {tot} (was {old}); py_compile OK")
