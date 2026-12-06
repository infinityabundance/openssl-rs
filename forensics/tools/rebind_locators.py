#!/usr/bin/env python3
"""Re-bind moved source locators in evidence JSON documents.

A locator is a JSON object carrying ``path``, ``line``, ``symbol`` and
``token``.  The validator in ``forensics/tools/side_channel_erasure.py``
accepts the locator when ``token`` occurs in a small window around ``line``
(``lines[max(0, line - 4):line + 3]``).

This tool only moves ``line``.  It never edits a token, a symbol, a path or
any narrative field.

Rules (fail closed):

* token already inside the validator window at the recorded line -> unchanged;
* otherwise the whole file is searched for the token.  Exactly one occurrence
  is a mechanical re-bind; zero or more than one is ``cannot-rebind`` and the
  locator is left untouched.  A unique occurrence that does not itself fit the
  validator window is also ``cannot-rebind`` (the line number is not the only
  thing that would have to change).

Exit codes:

* ``0`` nothing would change (and no unresolved locator exists);
* ``1`` a re-bind is pending or any ``cannot-rebind`` locator exists;
* ``2`` the tool could not run (bad arguments, unreadable input, write error).

Re-binding re-establishes only that *the token is in this file at this line*.
It does not make the surrounding evidence current; candidate-bound digests and
cryptographic observations still require a deliberate re-freeze.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

# Mirrors forensics/tools/side_channel_erasure.py::_check_source.
WINDOW_BEFORE = 4
WINDOW_AFTER = 3

UNCHANGED = "unchanged"
REBIND = "rebound"
CANNOT = "cannot-rebind"


def _validator_window(lines: list[str], line: int) -> str:
    return "\n".join(lines[max(0, line - WINDOW_BEFORE) : line + WINDOW_AFTER])


def _token_at_line(lines: list[str], line: Any, token: str) -> bool:
    if not isinstance(line, int) or isinstance(line, bool):
        return False
    if not token or not 1 <= line <= len(lines):
        return False
    return token in _validator_window(lines, line)


def _occurrence_starts(text: str, token: str) -> list[int]:
    """Return the 1-based start line of every literal occurrence of token."""
    if not token:
        return []
    starts: list[int] = []
    index = text.find(token)
    while index != -1:
        starts.append(text.count("\n", 0, index) + 1)
        index = text.find(token, index + len(token))
    return starts


def _walk_locators(
    node: Any, context: str = "", entry_id: str | None = None
) -> Iterator[tuple[dict[str, Any], str, str | None]]:
    """Yield every locator-shaped dict, with its JSON path and nearest id."""
    if isinstance(node, dict):
        local_id = node.get("id")
        if isinstance(local_id, str) and local_id:
            entry_id = local_id
        if "path" in node and ("line" in node or "token" in node or "symbol" in node):
            yield node, context, entry_id
        for key, value in node.items():
            yield from _walk_locators(value, f"{context}/{key}", entry_id)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk_locators(value, f"{context}[{index}]", entry_id)


def _classify(
    locator: dict[str, Any], repo_root: Path
) -> dict[str, Any]:
    """Return a receipt entry for one locator; does not mutate it."""
    source_path = locator.get("path")
    token = locator.get("token")
    old_line = locator.get("line")
    entry: dict[str, Any] = {
        "source_path": source_path,
        "symbol": locator.get("symbol"),
        "token": token,
        "old_line": old_line,
        "new_line": old_line,
        "status": CANNOT,
        "reason": "",
        "occurrences": None,
    }

    if not isinstance(source_path, str) or not source_path:
        entry["new_line"] = None
        entry["reason"] = "malformed locator: missing or non-string path"
        return entry
    if not isinstance(token, str):
        entry["new_line"] = None
        entry["reason"] = "malformed locator: missing or non-string token"
        return entry

    target = repo_root / source_path
    if not target.is_file():
        entry["new_line"] = None
        entry["reason"] = f"source file does not exist: {source_path}"
        return entry

    text = target.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    if _token_at_line(lines, old_line, token):
        entry["status"] = UNCHANGED
        entry["reason"] = "token present within the validator window at the recorded line"
        return entry

    starts = _occurrence_starts(text, token)
    entry["occurrences"] = len(starts)
    if not starts:
        entry["new_line"] = None
        entry["reason"] = "token absent from the recorded file (0 occurrences)"
        return entry
    if len(starts) > 1:
        entry["new_line"] = None
        entry["reason"] = (
            f"ambiguous: token occurs {len(starts)} times "
            f"(lines {', '.join(str(n) for n in starts)})"
        )
        return entry

    new_line = starts[0]
    if not _token_at_line(lines, new_line, token):
        entry["new_line"] = None
        entry["reason"] = (
            f"unique occurrence at line {new_line} does not fit the validator window"
        )
        return entry

    entry["status"] = REBIND
    entry["new_line"] = new_line
    entry["reason"] = f"token absent at {old_line}; unique occurrence at {new_line}"
    return entry


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _read_document(path: Path) -> tuple[dict[str, Any], str]:
    raw = path.read_text(encoding="utf-8")
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise ValueError("top-level JSON value is not an object")
    return document, raw


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Re-bind moved source locators in evidence JSON documents."
    )
    parser.add_argument("files", nargs="+", metavar="EVIDENCE_JSON")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check",
        action="store_true",
        help="report what would change; do not write the evidence files",
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="apply mechanical re-binds to the evidence files",
    )
    parser.add_argument(
        "--receipt",
        metavar="PATH",
        help="write a JSON receipt describing every locator decision",
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        metavar="DIR",
        help="repository root used to resolve locator paths (default: .)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    repo_root = Path(args.repo_root).resolve()
    if not repo_root.is_dir():
        print(f"rebind_locators: repo root not found: {repo_root}", file=sys.stderr)
        return 2

    # De-duplicate inputs while preserving order.
    input_paths: list[Path] = []
    seen: set[Path] = set()
    for raw in args.files:
        path = Path(raw)
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        input_paths.append(path)

    try:
        documents: list[tuple[Path, dict[str, Any]]] = []
        for path in input_paths:
            if not path.is_file():
                print(f"rebind_locators: input not found: {path}", file=sys.stderr)
                return 2
            document, _ = _read_document(path)
            documents.append((path, document))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"rebind_locators: cannot read input: {exc}", file=sys.stderr)
        return 2

    entries: list[dict[str, Any]] = []
    planned: list[tuple[dict[str, Any], dict[str, Any]]] = []
    summary = {UNCHANGED: 0, REBIND: 0, CANNOT: 0}

    for path, document in documents:
        for locator, context, entry_id in _walk_locators(document):
            decision = _classify(locator, repo_root)
            decision["file"] = str(path)
            decision["context"] = context
            decision["id"] = entry_id
            if decision["status"] != UNCHANGED and decision["new_line"] is not None:
                planned.append((locator, decision))
            summary[decision["status"]] += 1
            entries.append(decision)

    if args.write:
        for locator, decision in planned:
            locator["line"] = decision["new_line"]
        for path, document in documents:
            text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
            try:
                _write_atomic(path, text)
            except OSError as exc:
                print(f"rebind_locators: cannot write {path}: {exc}", file=sys.stderr)
                return 2

    if args.receipt:
        receipt = {
            "tool": "forensics/tools/rebind_locators.py",
            "mode": "write" if args.write else "check",
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "repo_root": str(repo_root),
            "files": [str(path) for path, _ in documents],
            "summary": {
                "total": len(entries),
                UNCHANGED: summary[UNCHANGED],
                (REBIND if args.write else "would-rebind"): summary[REBIND],
                CANNOT: summary[CANNOT],
            },
            "entries": entries,
        }
        try:
            _write_atomic(
                Path(args.receipt),
                json.dumps(receipt, indent=2, ensure_ascii=False) + "\n",
            )
        except OSError as exc:
            print(f"rebind_locators: cannot write receipt: {exc}", file=sys.stderr)
            return 2

    label = "rebound" if args.write else "would-rebind"
    print(
        f"locators: {len(entries)} total, {summary[UNCHANGED]} unchanged, "
        f"{summary[REBIND]} {label}, {summary[CANNOT]} cannot-rebind"
    )
    for entry in entries:
        if entry["status"] == CANNOT:
            print(
                f"  cannot-rebind: {entry['file']} {entry['context']} "
                f"{entry['source_path']}:{entry['old_line']} "
                f"token={entry['token']!r}: {entry['reason']}"
            )

    unresolved = summary[CANNOT] > 0
    pending = (not args.write) and summary[REBIND] > 0
    return 1 if (unresolved or pending) else 0


if __name__ == "__main__":
    raise SystemExit(main())
