#!/usr/bin/env python3
"""Bind each Campaign-B assumption-graph mechanism to a source witness.

Standard library only. For every mechanism in the graph, this tool checks the
mechanism's `source_refs` array (added to `docs/CAMPAIGN-B/assumptions.json` as
the AGENTS.md section 22 "witness" requirement). Each entry is the string
`"path::symbol"` and means:

  * the file `path` (resolved against --root) exists, and
  * it contains the literal `symbol` (a substring match).

A mechanism with no `source_refs` is reported **UNBOUND**: that is a listing, not
a failure, so an honest gap is visible rather than silently counted as bound. A
mechanism whose `absence_notes` array is present has an explicitly ABSENT layer
recorded (for the hybrid KEMs, the TLS handshake consumption that the provider
rows do not reach); that field is surfaced in the table but does not change the
binding verdict.

The exit status is nonzero if **any** binding fails (a missing file or an absent
symbol), and zero otherwise. A non-bound mechanism does not, on its own, make the
run fail -- the caller (the compact reproduction entry point and the
docs-consistency gate) decides how to treat UNBOUND.

Usage
-----
    python3 forensics/tools/graph_source_bind.py
    python3 forensics/tools/graph_source_bind.py --graph G --root .

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# forensics/tools/graph_source_bind.py -> repository root.
DEFAULT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GRAPH = "docs/CAMPAIGN-B/assumptions.json"

BOUND = "BOUND"
UNBOUND = "UNBOUND"
FAILED = "FAILED"


class Binding:
    """One mechanism's binding verdict."""

    __slots__ = ("mechanism", "status", "detail", "absent")

    def __init__(self, mechanism: str, status: str, detail: str, absent: int):
        self.mechanism = mechanism
        self.status = status
        self.detail = detail
        self.absent = absent


def _check_ref(ref: str, root: Path) -> str | None:
    """Return an error string if `ref` does not bind, else None."""
    path, sep, symbol = ref.partition("::")
    if not sep or not path or not symbol:
        return f"malformed ref {ref!r} (expected 'path::symbol')"
    candidate = root / path
    if not candidate.is_file():
        return f"missing file {path!r} for ref {ref!r}"
    try:
        text = candidate.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:  # pragma: no cover - defensive
        return f"unreadable file {path!r} for ref {ref!r}: {exc}"
    if symbol not in text:
        return f"symbol {symbol!r} not found in {path!r} (ref {ref!r})"
    return None


def bind(graph: dict, root: Path) -> list[Binding]:
    """Compute one Binding per mechanism, in graph order."""
    results: list[Binding] = []
    for mechanism in graph.get("mechanisms", []):
        if not isinstance(mechanism, dict):
            results.append(Binding("(malformed)", FAILED, "mechanism is not an object", 0))
            continue
        mid = mechanism.get("id", "(no-id)")
        refs = mechanism.get("source_refs")
        absent = len(mechanism.get("absence_notes") or [])
        if not refs:
            detail = "no source_refs"
            if absent:
                detail += f" (ABSENT layer noted: {absent})"
            results.append(Binding(mid, UNBOUND, detail, absent))
            continue
        if not isinstance(refs, list):
            results.append(Binding(mid, FAILED, "source_refs is not an array", absent))
            continue
        errors = [err for ref in refs if isinstance(ref, str)
                  for err in [_check_ref(ref, root)] if err]
        # A non-string entry is itself a failure.
        for index, ref in enumerate(refs):
            if not isinstance(ref, str):
                errors.append(f"source_refs[{index}] is not a string")
        if errors:
            results.append(Binding(mid, FAILED, "; ".join(errors), absent))
        else:
            detail = f"{len(refs)} ref(s)"
            if absent:
                detail += f" (ABSENT layer noted: {absent})"
            results.append(Binding(mid, BOUND, detail, absent))
    return results


def render(results: list[Binding]) -> None:
    """Print a compact mechanism/status table and a summary."""
    width = max([len(b.mechanism) for b in results] + [len("mechanism")])
    print(f"{'mechanism':<{width}}  {'status':<7}  detail")
    print(f"{'-' * width}  {'-' * 7}  {'-' * 40}")
    for b in results:
        print(f"{b.mechanism:<{width}}  {b.status:<7}  {b.detail}")

    failed = [b for b in results if b.status == FAILED]
    if failed:
        print("")
        print("FAILED BINDINGS:")
        for b in failed:
            print(f"  {b.mechanism}: {b.detail}")

    bound = sum(1 for b in results if b.status == BOUND)
    unbound = sum(1 for b in results if b.status == UNBOUND)
    absent = sum(b.absent for b in results)
    print("")
    print(f"SUMMARY bound={bound} unbound={unbound} failed={len(failed)} "
          f"absence_notes={absent}")
    print("RESULT: " + ("FAIL" if failed else "PASS"))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Bind Campaign-B mechanisms to source witnesses (path::symbol).")
    parser.add_argument("--graph", default=None,
                        help=f"assumption graph (default: {DEFAULT_GRAPH} under --root)")
    parser.add_argument("--root", default=str(DEFAULT_ROOT),
                        help="repository root for resolving path refs "
                             "(default: this script's repository root)")
    args = parser.parse_args(argv[1:])

    root = Path(args.root).resolve()
    graph_path = Path(args.graph) if args.graph else (root / DEFAULT_GRAPH)
    try:
        graph = json.loads(graph_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"graph-source-bind: FAIL: cannot load {graph_path}: {exc}",
              file=sys.stderr)
        return 2
    if not isinstance(graph, dict):
        print(f"graph-source-bind: FAIL: {graph_path} is not a JSON object",
              file=sys.stderr)
        return 2

    results = bind(graph, root)
    render(results)
    return 1 if any(b.status == FAILED for b in results) else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
