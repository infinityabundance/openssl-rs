#!/usr/bin/env python3
"""Append the witnesses recorded for the CT-DH-EXTERNAL candidate digest to
ct_release_gate.py's WITNESSES tuple.

The upstream table is preserved verbatim; only the entries for the new DSO
digest are inserted, so every earlier candidate keeps its own witnesses. The
recorder itself never accepts anything: this only moves measured contexts into
the table, and the gate still requires the run's digest, address range and
callers to match.
"""
import json
import re
from pathlib import Path

NEW = "ef493bc686b32d4fd1ea0b4eec27210a702887080ffa2cd1009ee35e15ee3ef0"
TARGET = Path("/work/forensics/tools/ct_release_gate.py")
SOURCE = Path("/work/court/tmp/ct-dh-external/witnesses.json")


def literal(entry):
    callers = ", ".join(
        f"({c['pattern']!r}, {int(c['range'][0], 16):#x}, {int(c['range'][1], 16):#x})"
        for c in entry["caller_frames"]
    )
    tail = ", inline_top=True" if entry["inline_top"] else ""
    lo = int(entry["instruction_range"][0], 16)
    hi = int(entry["instruction_range"][1], 16)
    return (
        f"    Witness({entry['dso_sha256']!r}, {entry['profile']!r}, {entry['pattern']!r},\n"
        f"            {entry['category']!r}, {entry['attribution']!r},\n"
        f"            {lo:#x}, {hi:#x}, ({callers},){tail}),"
    )


data = json.loads(SOURCE.read_text())
selected = [entry for entry in data if entry["dso_sha256"] == NEW]
if not selected:
    raise SystemExit("no witnesses for the candidate digest")

text = TARGET.read_text()
if NEW in text:
    raise SystemExit("candidate digest already present; refusing to duplicate")
start = text.index("WITNESSES: tuple[Witness, ...] = (")
match = re.search(r"^\)\n", text[start:], re.MULTILINE)
if match is None:
    raise SystemExit("could not find the end of the WITNESSES tuple")
end = start + match.start()
block = "\n".join(literal(entry) for entry in selected)
TARGET.write_text(text[:end] + block + "\n" + text[end:])
print(f"inserted {len(selected)} witnesses for {NEW[:12]}")
