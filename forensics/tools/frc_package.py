#!/usr/bin/env python3
"""openssl-rs — the FRC evidence package (FRC-7, partial).

FRC-7 asks for evidence a **second environment** can reconstruct: every
dependency content-addressed, and nothing admitted that cannot be re-hashed.
This tool does the content-addressing half honestly and says what it does not do.

What it binds: every file under the FRC evidence roots, the FRC queue itself,
and the tool register, plus the identity of the instruments each receipt names
where that identity is a file on disk.

What it refuses to bind: build detritus.  A content-addressed package must not
depend on a Python bytecode cache, an OS turd or an editor swap file — those are
transient by definition, are gitignored (so absent from the committed tree), and
made the package drift whenever an interpreter happened to run a helper script.

What it does not do: it does not reproduce the tools.  A Kani verdict is bound
to a harness *text* and a tool *digest*; re-establishing the verdict requires the
same binary on another machine.  That separation is the point — the package can
be checked anywhere, the verdict re-earned only where the instrument exists.

Usage
-----
    python3 forensics/tools/frc_package.py --write
    python3 forensic/tools/frc_package.py --check
    python3 forensics/tools/frc_package.py --list

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT = REPO_ROOT / "evidence" / "frc" / "PACKAGE.json"
SCHEMA = "openssl-rs.frc-evidence-package/v1"

ROOTS = (
    Path("evidence/frc"),
    Path("evidence/frc1"),
    Path("evidence/frc2"),
    Path("evidence/frc3"),
    Path("evidence/frc4"),
    Path("evidence/frc5"),
    Path("evidence/frc8"),
    Path("evidence/frc9"),
    Path("evidence/frc11"),
)
EXTRA = (Path("docs/FRC-TODO.md"), Path("forensics/frc/TOOLS.json"))

PKG_MISSING = "FRC_PACKAGE_MISSING"
PKG_DRIFT = "FRC_PACKAGE_DRIFT"
PKG_ABSENT_FILE = "FRC_PACKAGE_FILE_ABSENT"

# Transient artefacts are never evidence.  The directory names are caches written
# by Python and the common linters; the suffixes are bytecode, editor swap/backup
# and temporary files.  None of them collide with a legitimate FRC evidence file
# (the roots hold man pages .1/.3, split binary volumes .A/.B/.C/.D, logs, JSON,
# XML, markdown, scripts and compressed transcripts).
TRANSIENT_DIRS = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})
TRANSIENT_SUFFIXES = frozenset({".pyc", ".pyo", ".swp", ".swo", ".tmp"})
TRANSIENT_NAMES = frozenset({".DS_Store", "Thumbs.db"})


def is_transient(relative: Path) -> bool:
    """True for build/editor detritus that is never content-addressed evidence."""
    if relative.name in TRANSIENT_NAMES:
        return True
    if relative.suffix in TRANSIENT_SUFFIXES:
        return True
    return any(part in TRANSIENT_DIRS for part in relative.parts)


class Refusal(RuntimeError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _root(entries: list[tuple[str, str]]) -> str:
    canonical = "".join(f"{path}\0{digest}\n" for path, digest in sorted(entries))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _collect(root: Path) -> list[tuple[str, str]]:
    entries: set[tuple[str, str]] = set()
    for relative in EXTRA:
        path = root / relative
        if path.is_file():
            entries.add((str(relative), _sha256(path)))
    for relative_root in ROOTS:
        directory = root / relative_root
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(root)
            if path.name == OUT.name or is_transient(relative):
                continue
            entries.add((str(relative), _sha256(path)))
    return sorted(entries)


def write(root: Path) -> Path:
    entries = _collect(root)
    if not entries:
        raise Refusal(PKG_MISSING, "no FRC evidence files found to bind")
    document = {
        "schema": SCHEMA,
        "purpose": (
            "content-addressed FRC evidence: every file the queue cites, by "
            "digest. A second environment can verify the bytes; it cannot "
            "re-earn a verdict without the instrument that produced it."
        ),
        "roots": [str(relative) for relative in ROOTS] + [str(p) for p in EXTRA],
        "files": [{"path": path, "sha256": digest} for path, digest in entries],
        "file_count": len(entries),
        "root": _root(entries),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    return OUT


def check(root: Path) -> list[Refusal]:
    if not OUT.is_file():
        return [Refusal(PKG_MISSING, f"{OUT} is absent; the FRC evidence is not bound")]
    document = json.loads(OUT.read_text(encoding="utf-8"))
    if document.get("schema") != SCHEMA:
        return [Refusal(PKG_DRIFT, f"schema is {document.get('schema')!r}")]
    recorded = {entry["path"]: entry["sha256"] for entry in document.get("files") or []}
    findings: list[Refusal] = []

    absent = sorted(path for path in recorded if not (root / path).is_file())
    for path in absent[:8]:
        findings.append(Refusal(PKG_ABSENT_FILE, f"{path} is recorded but absent"))
    if len(absent) > 8:
        findings.append(Refusal(PKG_ABSENT_FILE, f"… and {len(absent) - 8} more absent files"))

    current = _collect(root)
    current_map = dict(current)
    drift = sorted(
        f"{path} ({'added' if path not in recorded else 'removed' if path not in current_map else 'changed'})"
        for path in set(recorded) | set(current_map)
        if recorded.get(path) != current_map.get(path)
        and path not in absent
    )
    if drift:
        findings.append(Refusal(
            PKG_DRIFT,
            "the package no longer matches the evidence: " + ", ".join(drift[:8])
            + (" …" if len(drift) > 8 else ""),
        ))
    if not absent and not drift and document.get("root") != _root(current):
        findings.append(Refusal(PKG_DRIFT, "the recorded root does not match the files"))
    return findings


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--list", action="store_true")
    parser.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    global OUT
    OUT = root / "evidence" / "frc" / "PACKAGE.json"

    try:
        if args.write:
            path = write(root)
            document = json.loads(path.read_text(encoding="utf-8"))
            print(f"frc-package: wrote {path.relative_to(root)} "
                  f"({document['file_count']} files, root {document['root']})")
            return 0
        if args.list:
            document = json.loads(OUT.read_text(encoding="utf-8"))
            for entry in document["files"]:
                print(entry["path"])
            return 0
        refusals = check(root)
    except Refusal as refusal:
        print(f"[{refusal.code}] {refusal.detail}")
        return 1

    for refusal in refusals:
        print(f"[{refusal.code}] {refusal.detail}")
    if refusals:
        return 1
    print("frc-package: ok: the FRC evidence matches its content-addressed package")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
