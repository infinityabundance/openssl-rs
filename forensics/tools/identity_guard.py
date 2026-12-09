#!/usr/bin/env python3
"""identity_guard.py -- resolve a *measured* identity, or refuse.

A generated record that declares a source identity must declare the identity of
the tree whose bytes it read. Stamping a fixed commit, or HEAD from a tree whose
measured paths have uncommitted changes, makes the record describe no single
commit: the commit names bytes other than the ones the run hashed. That is the
``describe-no-single-commit`` defect class (``forensics/INSTRUMENT-DEFECTS.md``,
``forensics/INSTRUMENT-DEFECT-AUDIT.md`` under ``ID-STALE-PRODUCER``).

This module is the one place a producer derives that identity. It is
fail-closed: it either returns ``git rev-parse HEAD`` for a tree whose measured
paths are clean and tracked, or it raises :class:`IdentityRefusal`. It never
returns a placeholder such as ``"unknown"`` for a producer to write.

The clean-tree check is scoped to the *measured* paths, not the whole checkout:
an uncommitted edit to the producer itself does not change the bytes of the
records or implementation it measures. Every measured path must also be tracked,
so an uncommitted or absent measured input is a refusal rather than a silently
empty clean set.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

# Identity could not be established: no git checkout, no resolvable HEAD, or a
# measured path the commit does not contain. The producer must not emit.
IDENTITY_UNAVAILABLE = "IDENTITY_UNAVAILABLE"
# The measured paths have uncommitted changes, so HEAD does not describe them.
IDENTITY_TREE_DIRTY = "IDENTITY_TREE_DIRTY"

_COMMIT = re.compile(r"^[0-9a-f]{40}$")


class IdentityRefusal(Exception):
    """A measured identity could not be established; the caller must not emit."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


def _git(root: Path, *args: str) -> str:
    """Run one git query in ``root`` and return stdout, or refuse with its reason."""
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise IdentityRefusal(
            IDENTITY_UNAVAILABLE,
            f"git could not be executed in {root}: {error}",
        ) from error
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise IdentityRefusal(
            IDENTITY_UNAVAILABLE,
            f"git {' '.join(args)} failed in {root}: "
            f"{detail[-1] if detail else 'no output'}",
        )
    return proc.stdout


def commit_of(root: Path | str) -> str:
    """The 40-hex commit of ``root``'s HEAD, or a refusal."""
    root = Path(root)
    commit = _git(root, "rev-parse", "--verify", "HEAD^{commit}").strip()
    if not _COMMIT.match(commit):
        raise IdentityRefusal(
            IDENTITY_UNAVAILABLE,
            f"{root} does not resolve HEAD to a 40-hex commit: {commit!r}",
        )
    return commit


def _dirty_paths(root: Path, paths: Sequence[str]) -> list[str]:
    """Tracked paths under ``paths`` with uncommitted changes (untracked ignored)."""
    args = ["status", "--porcelain", "-z", "--untracked-files=no"]
    if paths:
        args += ["--", *paths]
    raw = _git(root, *args)
    dirty: set[str] = set()
    for entry in raw.split("\0"):
        if len(entry) > 3:
            dirty.add(entry[3:])
    return sorted(dirty)


def _require_tracked(root: Path, paths: Iterable[str]) -> None:
    for path in paths:
        tracked = _git(root, "ls-files", "-z", "--", path)
        if not tracked.strip("\0"):
            raise IdentityRefusal(
                IDENTITY_UNAVAILABLE,
                f"measured path {path!r} is not tracked in {root}",
            )


def resolve_identity(
    root: Path | str,
    *,
    paths: Sequence[str] = (),
    generated_at: str | None = None,
) -> dict[str, str]:
    """Return the identity of the tree being measured, or raise.

    ``paths`` are the checkout-relative inputs the run actually reads. They must
    be tracked and clean at HEAD; otherwise HEAD does not describe the bytes that
    were measured and the call refuses. ``generated_at`` exists so a deterministic
    caller can pin the generation date; it is the current UTC date by default and
    is *not* an observation time for any earlier commit.
    """
    root = Path(root)
    commit = commit_of(root)
    _require_tracked(root, paths)
    dirty = _dirty_paths(root, paths)
    if dirty:
        listed = ", ".join(dirty[:8])
        more = "" if len(dirty) <= 8 else f" (+{len(dirty) - 8} more)"
        raise IdentityRefusal(
            IDENTITY_TREE_DIRTY,
            f"HEAD {commit[:9]} does not describe the measured paths in {root}: "
            f"uncommitted change(s) in {listed}{more}",
        )
    moment = generated_at or datetime.now(timezone.utc).date().isoformat()
    return {"commit": commit, "short": commit[:9], "generatedAt": moment}
