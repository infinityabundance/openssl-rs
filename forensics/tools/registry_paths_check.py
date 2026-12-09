#!/usr/bin/env python3
"""openssl-rs — a committed registry may not name a source path that is gone.

Why this gate exists
--------------------
Twice in the Safe-33 campaign a committed registry kept naming a file after that
file had moved: `scheduling.SHARED_MECHANISMS` still named
`src/runtime/bio/owned.rs` after the BIO-owned types moved to
`src/bio_owned_leaf.rs`, and the ETP-T7 secret register still named
`src/runtime/secret.rs` after `SecretBuf`/`SecretArray` moved to
`src/owned_leaf/secret.rs`. Both were discovered by an unrelated test failing,
not by a check designed to find them.

A file move changes a build-relevant input and therefore invalidates dependent
evidence (AGENTS.md §6 reuse rule), so it needs a standing control. This tool is
that control: it walks the declared registry roots, parses each JSON file, finds
every string value that looks like a repository-relative source path, and
refuses a registry that names a path which does not exist.

What it does and does not prove
-------------------------------
It checks that a declared path *exists*. It does **not** check that a locator
*inside* that path (a line number, a symbol, a `::` component) is correct. A
registry may name an existing file at a stale line and pass this gate; that
requires a separate, locator-aware check.

Modes
-----
    python3 forensics/tools/registry_paths_check.py              # summary
    python3 forensics/tools/registry_paths_check.py --check       # exit 1 on missing
    python3 forensics/tools/registry_paths_check.py --live-only   # declared live list only
    python3 forensics/tools/registry_paths_check.py --list        # per-registry inventory
    python3 forensics/tools/registry_paths_check.py --receipt P   # write JSON receipt
    python3 forensics/tools/registry_paths_check.py --negative-control

`--root DIR` (repeatable) overrides the declared roots, for narrow runs and for
the negative control. `--max-findings N` bounds printed findings (`0` = all).

Exit codes: 0 pass, 1 a missing path under `--check`, 2 cannot run (unreadable
root or an unparseable registry — fail closed).

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Registry roots to walk. Add a root here when a new committed registry family
# starts naming source paths.
DEFAULT_ROOTS: tuple[str, ...] = ("evidence", "forensics")

# `--live-only` reads this reviewed list instead of walking the roots. A registry
# belongs there only when it asserts that its paths exist *today*; historical and
# label registries are excluded deliberately (see the file's own header).
LIVE_REGISTRIES_FILE = "forensics/tools/live-registries.txt"

# A value is a repository-relative source path when its leading token starts
# with one of these directory prefixes, or equals one of these root files.
DIR_PREFIXES: tuple[str, ...] = (
    "src/",
    "docs/",
    "forensics/",
    "courts/",
    "evidence/",
    "tests/",
    "docker/",
)
FILE_TOKENS: tuple[str, ...] = ("Cargo.toml", "Cargo.lock", "build.rs")

# The path token ends at the first locator/format separator. `:` covers both
# `src/x.rs:247` and `src/x.rs::SYMBOL`; whitespace covers `... at ...` prose.
_TOKEN_SPLIT = re.compile(r"[:#@\s,;()\[\]\"'`]")


def path_token(value: str) -> str | None:
    """Return the repository-relative path a string value begins with, if any.

    `src/ct/ct_sct.rs:247-249`, `src/foo.rs::SYMBOL` and
    `evidence/x.json at 0000` all yield their leading path. A value that is not
    path-like (or looks like a glob) yields None.
    """
    if not isinstance(value, str):
        return None
    s = value.lstrip()
    if s.startswith("./"):
        s = s[2:]
    token = _TOKEN_SPLIT.split(s, 1)[0]
    if not token:
        return None
    if any(ch in token for ch in "*?{}") or "..." in token:
        return None
    # A token followed by prose ("docs/phase seals") is not a path unless it
    # carries a file extension; this keeps prose from becoming a false finding.
    if token != s:
        basename = token.rstrip("/").rsplit("/", 1)[-1]
        if "." not in basename and not token.endswith("/"):
            return None
    if token in FILE_TOKENS:
        return token
    if token.startswith(DIR_PREFIXES):
        return token
    return None


def format_locator(segments: list[tuple[str, object]]) -> str:
    """Format a short JSON pointer like `$.a[3].source_witness`."""
    out = ["$"]
    for kind, value in segments:
        if kind == "i":
            out.append(f"[{value}]")
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(value)):
            out.append(f".{value}")
        else:
            out.append(f"[{json.dumps(value)}]")
    return "".join(out)


def _within_repo(token: str) -> bool:
    if os.path.isabs(token):
        return False
    norm = os.path.normpath(token)
    return norm != ".." and not norm.startswith(".." + os.sep)


def load_live_registries() -> list[Path]:
    """Read the reviewed list of registries that must name existing paths today.

    A declared entry that is not a repo-relative JSON file is `_CannotRun` (exit
    2): a malformed declaration must not pass vacuously.
    """
    listing = REPO_ROOT / LIVE_REGISTRIES_FILE
    try:
        text = listing.read_text(encoding="utf-8")
    except OSError as exc:
        raise _CannotRun(
            f"cannot read the declared live-registry list {LIVE_REGISTRIES_FILE}: {exc}"
        ) from exc
    declared: list[Path] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.endswith(".json"):
            raise _CannotRun(
                f"{LIVE_REGISTRIES_FILE}:{lineno}: declared live registry is not a "
                f"JSON file: {line}"
            )
        if not _within_repo(line):
            raise _CannotRun(
                f"{LIVE_REGISTRIES_FILE}:{lineno}: declared live registry is outside "
                f"the repository: {line}"
            )
        declared.append(REPO_ROOT / line)
    if not declared:
        raise _CannotRun(
            f"the declared live-registry list {LIVE_REGISTRIES_FILE} is empty; an "
            "empty declaration would pass vacuously"
        )
    return declared


def scan(roots: list[Path], files: list[Path] | None = None) -> dict:
    """Walk `roots` (or read the declared `files`), parse JSON registries, and
    return counts and missing paths.

    Raises `_CannotRun` (exit 2) for an unreadable root or a registry that cannot
    be parsed: a registry this tool cannot read is not silently skipped. When
    `files` is given the walk is skipped, so `--live-only` checks exactly the
    declared registries and nothing else.
    """
    files_scanned = 0
    values_checked = 0
    existence: dict[str, bool] = {}
    missing: dict[tuple[str, str], dict] = {}
    walk_errors: list[str] = []

    def onerror(exc: OSError) -> None:
        walk_errors.append(str(exc))

    def exists(token: str) -> bool:
        cached = existence.get(token)
        if cached is None:
            cached = _within_repo(token) and os.path.exists(
                os.path.join(str(REPO_ROOT), token)
            )
            existence[token] = cached
        return cached

    def visit(value: object, segments: list[tuple[str, object]], registry: str) -> None:
        nonlocal values_checked
        if isinstance(value, dict):
            for key, child in value.items():
                segments.append(("k", key))
                visit(child, segments, registry)
                segments.pop()
        elif isinstance(value, list):
            for index, child in enumerate(value):
                segments.append(("i", index))
                visit(child, segments, registry)
                segments.pop()
        elif isinstance(value, str):
            token = path_token(value)
            if token is None:
                return
            values_checked += 1
            if exists(token):
                return
            key = (registry, token)
            entry = missing.get(key)
            if entry is None:
                missing[key] = {
                    "registry": registry,
                    "locator": format_locator(segments),
                    "path": token,
                    "occurrences": 1,
                }
            else:
                entry["occurrences"] += 1

    registry_files: list[str] = []
    if files is not None:
        for declared in files:
            full = str(declared)
            if not os.path.isfile(full):
                raise _CannotRun(
                    f"declared live registry is not a readable file: {full}"
                )
            registry_files.append(full)
    else:
        for root in roots:
            root_str = str(root)
            if not os.path.isdir(root_str):
                raise _CannotRun(
                    f"registry root is not a readable directory: {root_str}"
                )
            for dirpath, _dirnames, filenames in os.walk(root_str, onerror=onerror):
                for filename in filenames:
                    if filename.endswith(".json"):
                        registry_files.append(os.path.join(dirpath, filename))
        if walk_errors:
            raise _CannotRun(
                "unreadable registry tree: " + "; ".join(walk_errors[:5])
            )

    for full in registry_files:
        try:
            with open(full, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _CannotRun(f"cannot parse registry {full}: {exc}") from exc
        files_scanned += 1
        registry = os.path.relpath(full, str(REPO_ROOT))
        try:
            visit(data, [], registry)
        except RecursionError as exc:
            raise _CannotRun(
                f"registry nesting too deep to walk: {full}"
            ) from exc

    ordered = sorted(missing.values(), key=lambda m: (m["registry"], m["path"]))
    return {
        "files_scanned": files_scanned,
        "values_checked": values_checked,
        "distinct_paths": len(existence),
        "missing": ordered,
    }


class _CannotRun(Exception):
    """The check cannot run; this is a refusal, never a pass (exit 2)."""


def _print_result(result: dict, max_findings: int) -> None:
    missing = result["missing"]
    shown = missing if max_findings <= 0 else missing[:max_findings]
    for entry in shown:
        print(
            f"registry-paths-check: MISSING: {entry['registry']} "
            f"{entry['locator']} -> {entry['path']}"
        )
    if max_findings > 0 and len(missing) > len(shown):
        print(
            f"registry-paths-check: ... {len(missing) - len(shown)} more missing "
            "entr(ies); rerun with --max-findings 0 to print all"
        )


def _write_receipt(
    path: Path, roots: list[Path], result: dict, files: list[Path] | None = None
) -> None:
    receipt = {
        "tool": "forensics/tools/registry_paths_check.py",
        "mode": "live-only" if files is not None else "walk",
        "roots": (
            [str(r.relative_to(REPO_ROOT)) if _is_under(r) else str(r) for r in roots]
            if files is None
            else []
        ),
        "declared_live": (
            [os.path.relpath(str(f), str(REPO_ROOT)) for f in files]
            if files is not None
            else []
        ),
        "registries_scanned": result["files_scanned"],
        "path_like_values": result["values_checked"],
        "distinct_paths": result["distinct_paths"],
        "missing_count": len(result["missing"]),
        "status": "FAIL" if result["missing"] else "PASS",
        "missing": result["missing"],
        "limitation": (
            "Checks that a declared path exists, not that a locator inside it "
            "(line, symbol, :: component) is correct."
        ),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(receipt, handle, indent=2, sort_keys=False)
        handle.write("\n")


def _is_under(path: Path) -> bool:
    try:
        path.resolve().relative_to(REPO_ROOT)
        return True
    except ValueError:
        return False


def negative_control() -> int:
    """Inject a synthetic missing path through the full pipeline and confirm it fires."""
    synthetic = "src/__registry_paths_negative_control__.rs"
    present = "forensics/tools/docs_consistency.py"
    with tempfile.TemporaryDirectory() as tmp:
        registry = os.path.join(tmp, "registry.json")
        with open(registry, "w", encoding="utf-8") as handle:
            json.dump({"present": present, "absent": synthetic}, handle)
        result = scan([Path(tmp)])
    found = {entry["path"] for entry in result["missing"]}
    fired = synthetic in found and present not in found
    if not fired:
        print(
            "registry-paths-check: negative control FAILED: injecting "
            f"{synthetic} did not produce the expected finding (missing={sorted(found)})"
        )
        return 1
    print(
        "registry-paths-check: negative control fired "
        f"({synthetic} refused; {present} accepted)"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if any declared path is missing")
    parser.add_argument("--live-only", action="store_true",
                        help="check only the declared live registries (implies --check)")
    parser.add_argument("--list", action="store_true",
                        help="print each registry and how many path-like values it holds")
    parser.add_argument("--receipt", metavar="PATH",
                        help="write a JSON receipt of the scan")
    parser.add_argument("--root", action="append", metavar="DIR",
                        help="registry root to walk (repeatable; default: declared roots)")
    parser.add_argument("--max-findings", type=int, default=0, metavar="N",
                        help="print at most N missing findings (0 = all)")
    parser.add_argument("--negative-control", action="store_true",
                        help="inject a synthetic missing path and confirm the check fires")
    args = parser.parse_args(argv)

    if args.negative_control:
        return negative_control()

    if args.live_only and args.root:
        parser.error("--live-only cannot be combined with --root")

    files: list[Path] | None = None
    if args.live_only:
        try:
            files = load_live_registries()
        except _CannotRun as exc:
            print(f"registry-paths-check: NOT_RUN: {exc}")
            return 2
        roots: list[Path] = []
    else:
        roots = [Path(r) for r in (args.root or DEFAULT_ROOTS)]
        # Accept repo-relative roots as written on the command line.
        roots = [r if r.is_absolute() else REPO_ROOT / r for r in roots]

    try:
        result = scan(roots, files)
    except _CannotRun as exc:
        print(f"registry-paths-check: NOT_RUN: {exc}")
        return 2

    if args.list:
        per_registry: dict[str, int] = {}
        if files is not None:
            scanned = [
                (str(f), os.path.relpath(str(f), str(REPO_ROOT))) for f in files
            ]
        else:
            scanned = []
            # Re-walk lightly to report per-registry totals without storing them.
            for root in roots:
                for dirpath, _dirnames, filenames in os.walk(str(root)):
                    for filename in sorted(filenames):
                        if not filename.endswith(".json"):
                            continue
                        full = os.path.join(dirpath, filename)
                        scanned.append(
                            (full, os.path.relpath(full, str(REPO_ROOT)))
                        )
        for full, registry in scanned:
            per_registry[registry] = per_registry.get(registry, 0) + _count_in_file(full)
        for registry in sorted(per_registry):
            print(f"registry-paths-check: {per_registry[registry]:>7}  {registry}")

    _print_result(result, args.max_findings)
    print(
        f"registry-paths-check: {result['files_scanned']} registries scanned, "
        f"{result['values_checked']} path-like values, "
        f"{result['distinct_paths']} distinct paths, "
        f"{len(result['missing'])} missing"
    )

    if args.receipt:
        _write_receipt(Path(args.receipt), roots, result, files)

    if result["missing"] and (args.check or args.live_only):
        return 1
    return 0


def _count_in_file(path: str) -> int:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return 0
    count = 0
    stack = [data]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
        elif isinstance(value, str) and path_token(value) is not None:
            count += 1
    return count


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
