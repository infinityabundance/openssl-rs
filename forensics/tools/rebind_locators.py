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
* when the token occurs more than once, ``symbol`` is used as a scope.  The
  enclosing item of ``symbol`` is derived by locating its definition (``fn``,
  ``struct``, ``enum``, ``union``, ``trait``, ``type``, ``impl ... for``, a
  ``static``/``const``, or the first field/``let`` binding) and taking the
  balanced-brace block from there (a field binding uses its enclosing item).
  The locator is re-bound only when **exactly one** token occurrence lies
  inside that region.  Zero occurrences, more than one, or a region that
  cannot be established leave it ``cannot-rebind`` and say which.

A wrong re-bind writes a false locator into evidence; refusing is always
preferable to guessing.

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
import re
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


def _strip_code(raw: str, in_block: bool) -> tuple[str, bool]:
    """Remove line/block comments and double-quoted strings from one line.

    Braces that survive this are structural.  Character literals and lifetimes
    are left alone; they do not carry block delimiters in this codebase.
    """
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    escaped = False
    while i < n:
        if in_block:
            if raw.startswith("*/", i):
                in_block = False
                i += 2
            else:
                i += 1
            continue
        ch = raw[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if raw.startswith("//", i):
            break
        if raw.startswith("/*", i):
            in_block = True
            i += 2
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), in_block


def _code_lines(lines: list[str]) -> list[str]:
    code_lines: list[str] = []
    in_block = False
    for raw in lines:
        code, in_block = _strip_code(raw, in_block)
        code_lines.append(code)
    return code_lines


def _indent(raw: str) -> int:
    return len(raw) - len(raw.lstrip())


def _brace_region(code_lines: list[str], start: int) -> tuple[int, int] | None:
    """Return the (start, end) 0-based span of the block opened at/after start."""
    depth = 0
    opened = False
    for index in range(start, len(code_lines)):
        for ch in code_lines[index]:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    return None
                if opened and depth == 0:
                    return start, index
    return None


def _enclosing_item_start(
    code_lines: list[str], raw_lines: list[str], index: int
) -> int | None:
    """Find the item that encloses a field/let binding at ``index``."""
    indent = _indent(raw_lines[index])
    for candidate in range(index - 1, -1, -1):
        if not raw_lines[candidate].strip():
            continue
        if _indent(raw_lines[candidate]) >= indent:
            continue
        text = code_lines[candidate].strip()
        if not text or text.startswith("#["):
            continue
        opener = re.match(
            r"(?:(?:pub(?:\([^)]*\))?|unsafe|extern\s+\"[^\"]*\"|async|const)\s+)*"
            r"(?:fn|struct|enum|union|trait|impl|mod|type)\b",
            text,
        )
        if opener is None and not text.endswith("{"):
            continue
        region = _brace_region(code_lines, candidate)
        if region is not None and region[0] <= index <= region[1]:
            return candidate
    return None


def _symbol_region(lines: list[str], symbol: Any) -> tuple[tuple[int, int] | None, str]:
    """Derive the 1-based inclusive region of the item that defines ``symbol``."""
    if not isinstance(symbol, str) or not symbol.strip():
        return None, "locator has no symbol to scope by"

    code_lines = _code_lines(lines)
    cleaned = re.sub(r"<[^<>]*>", "", symbol).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    impl_for = cleaned.rsplit(" for ", 1)[1].strip() if " for " in cleaned else None
    name = cleaned.split("::")[-1].strip()
    if not name:
        return None, f"symbol {symbol!r} has no name to locate"

    def find(pattern: str) -> int | None:
        regex = re.compile(pattern)
        for index, code in enumerate(code_lines):
            if regex.search(code):
                return index
        return None

    located: tuple[int, str] | None = None
    if impl_for is not None:
        index = find(r"\bimpl\b.*\bfor\s+" + re.escape(impl_for) + r"\b")
        if index is not None:
            located = (index, "impl")
    if located is None:
        for kind in ("fn", "struct", "enum", "union", "trait", "type"):
            index = find(r"\b" + kind + r"\s+" + re.escape(name) + r"\b")
            if index is not None:
                located = (index, kind)
                break
    if located is None:
        index = find(r"\b(?:static|const)\s+(?:mut\s+)?" + re.escape(name) + r"\b")
        if index is not None:
            located = (index, "static/const")
    if located is None:
        index = find(r"\b" + re.escape(name) + r"\s*:")
        if index is not None:
            located = (index, "field")
    if located is None:
        index = find(r"\blet\s+(?:mut\s+)?" + re.escape(name) + r"\b")
        if index is not None:
            located = (index, "let")
    if located is None:
        return None, f"cannot locate a definition or first binding of symbol {symbol!r}"

    def_index, kind = located
    if kind in ("field", "let"):
        start = _enclosing_item_start(code_lines, lines, def_index)
        if start is None:
            return None, (
                f"found the {kind} binding of {symbol!r} at line {def_index + 1} "
                "but could not establish its enclosing item"
            )
    else:
        start = def_index

    region = _brace_region(code_lines, start)
    if region is None:
        region = (start, start)
    return (region[0] + 1, region[1] + 1), (
        f"{kind} definition at line {def_index + 1}; "
        f"region lines {region[0] + 1}-{region[1] + 1}"
    )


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
        "region": None,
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
        region, description = _symbol_region(lines, locator.get("symbol"))
        entry["region"] = list(region) if region is not None else None
        if region is None:
            entry["new_line"] = None
            entry["reason"] = (
                f"ambiguous: token occurs {len(starts)} times "
                f"(lines {', '.join(str(n) for n in starts)}); "
                f"symbol-scoped disambiguation refused: {description}"
            )
            return entry
        start, end = region
        inside = [n for n in starts if start <= n <= end]
        if len(inside) > 1:
            entry["new_line"] = None
            entry["reason"] = (
                f"ambiguous within the symbol region: token occurs {len(inside)} "
                f"times inside lines {start}-{end} "
                f"(lines {', '.join(str(n) for n in inside)}); {description}"
            )
            return entry
        if not inside:
            entry["new_line"] = None
            entry["reason"] = (
                f"token occurs {len(starts)} times but none inside the symbol "
                f"region lines {start}-{end}; {description}"
            )
            return entry
        new_line = inside[0]
        if not _token_at_line(lines, new_line, token):
            entry["new_line"] = None
            entry["reason"] = (
                f"symbol-scoped unique occurrence at line {new_line} does not fit "
                f"the validator window; {description}"
            )
            return entry
        entry["status"] = REBIND
        entry["new_line"] = new_line
        entry["reason"] = (
            f"token absent at {old_line}; symbol {locator.get('symbol')!r} scopes "
            f"the token to its unique occurrence at {new_line} ({description})"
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
