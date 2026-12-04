#!/usr/bin/env python3
"""Record ``ct_release_gate`` witnesses from a retained, measured run.

This tool does **not** accept anything.  It reads a retained run directory
(``report.json`` plus ``logs/``), derives one `Witness` per non-carrier,
non-recombination context using the gate's symbol catalogue, and prints the
result as JSON and as a Python literal for ``WITNESSES`` in
``ct_release_gate.py``.

Acceptance remains in the gate: a witness is only used when the run's
``libcrypto`` digest equals the witness's ``dso_sha256``, the instruction
address is inside the recorded range, and the recorded caller frames match.

Usage:
    python3 forensics/tools/ct_witness_record.py \
        --run forensics/ct-release-gate/runs/<identity> [--run ...] \
        [--out witnesses.json] [--python]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import ct_release_gate as gate  # noqa: E402


def symbol_pattern(text: str) -> str:
    """A regex that matches the symbol part of a valgrind frame, not its path."""
    symbol = text.split(" (", 1)[0].strip()
    return r"\b" + re.escape(symbol) + r"\b"


def row_digest(row: dict, subject: str, canary: str) -> str:
    return canary if row["name"].startswith("control-canary") else subject


def witnesses_from_run(run: Path) -> list[gate.Witness]:
    report = json.loads((run / "report.json").read_text())
    subject = report["subject"]["libcrypto_sha256"]
    canary = report["canary"]["sha256"]
    logs = run / "logs"
    found: dict[tuple, gate.Witness] = {}
    for row in report["rows"]:
        profile = row["profile"]
        digest = row_digest(row, subject, canary)
        log = logs / f"{row['name']}.log"
        if not log.is_file():
            continue
        for frames in gate.iter_contexts_addressed(log):
            top = frames[0]
            if gate.CARRIER_RE.search(top.text):
                continue
            if gate.is_recombination_context(top.text, [f.text for f in frames]):
                continue
            entry = None
            for pattern, category, attribution in gate.SYMBOL_REGISTRY.get(profile, ()):
                if re.search(pattern, top.text):
                    entry = (pattern, category, attribution)
                    break
            if entry is None:
                raise SystemExit(
                    f"unattributed context in {run.name}/{row['name']}: {top.text}"
                )
            pattern, category, attribution = entry
            callers = tuple(
                (symbol_pattern(f.text), f.addr, f.addr) for f in frames[1:]
            )
            w = gate.Witness(digest, profile, pattern, category, attribution,
                             top.addr, top.addr, callers)
            found.setdefault(w.key(), w)
    return list(found.values())


def python_literal(witnesses: list[gate.Witness]) -> str:
    lines = ["WITNESSES: tuple[Witness, ...] = ("]
    for w in witnesses:
        callers = ", ".join(
            f"({p!r}, {lo:#x}, {hi:#x})" for p, lo, hi in w.callers
        )
        lines.append(
            f"    Witness({w.dso_sha256!r}, {w.profile!r}, {w.pattern!r},\n"
            f"            {w.category!r}, {w.attribution!r},\n"
            f"            {w.lo:#x}, {w.hi:#x}, ({callers},)),"
        )
    lines.append(")")
    return "\n".join(lines)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--run", action="append", required=True,
                   help="retained run directory (repeatable)")
    p.add_argument("--out", default=None, help="write JSON here")
    p.add_argument("--python", action="store_true",
                   help="also print the Python table literal")
    args = p.parse_args()

    merged: dict[tuple, gate.Witness] = {}
    for run in args.run:
        for w in witnesses_from_run(Path(run)):
            merged.setdefault(w.key(), w)
    witnesses = sorted(merged.values(), key=lambda w: (
        w.dso_sha256, w.profile, w.pattern, w.lo, w.callers))
    payload = [
        {
            "dso_sha256": w.dso_sha256,
            "profile": w.profile,
            "pattern": w.pattern,
            "category": w.category,
            "attribution": w.attribution,
            "instruction_range": [f"0x{w.lo:x}", f"0x{w.hi:x}"],
            "caller_frames": [
                {"pattern": p, "range": [f"0x{lo:x}", f"0x{hi:x}"]}
                for p, lo, hi in w.callers
            ],
        }
        for w in witnesses
    ]
    text = json.dumps(payload, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text)
    else:
        sys.stdout.write(text)
    if args.python:
        sys.stderr.write(python_literal(witnesses) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
