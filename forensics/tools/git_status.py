#!/usr/bin/env python3
"""Parse ``git status --porcelain=v1 -z`` without losing a path.

Why this exists
---------------
The ``-z`` form is the only safe machine format: paths are NUL-terminated and
never quoted, so spaces, tabs, newlines and non-UTF-8 bytes arrive intact.  The
usual mistake is to split the stream on NUL and then apply ``text[3:]`` to every
field, as though each field carried its own ``XY `` prefix.  Rename and copy
entries do not: they are two consecutive fields, ``XY <destination>`` followed by
``<source>`` (the ``->`` separator is omitted and the order is reversed relative
to the line-based form).  Applying ``text[3:]`` to the second field truncates the
source path by three bytes and drops short sources entirely, so a driver's
dirty-tree refusal can miss the renamed-from path.

The parser below consumes exactly one status field, optionally one extra path
field for a rename/copy, and returns **both** endpoints.  It never invokes a
shell.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

#: Index or work-tree status letters that carry a second path field in ``-z``.
TWO_PATH_STATUSES = frozenset("RC")


class GitStatusError(RuntimeError):
    """The git invocation failed or its ``-z`` stream was malformed."""


def parse_porcelain_v1_z(data: bytes) -> list[str]:
    """Every path in a ``git status --porcelain=v1 -z`` stream.

    Ordinary entries yield one path.  Rename (``R``) and copy (``C``) entries
    yield both endpoints: the destination first (the path git prints first in
    ``-z``), then the source.  Paths are decoded with ``surrogateescape`` so a
    non-UTF-8 name round-trips instead of raising.

    Raises :class:`GitStatusError` for a stream that is not a sequence of
    ``XY <path>`` records.
    """
    fields = data.split(b"\0")
    paths: list[str] = []
    index = 0
    while index < len(fields):
        field = fields[index]
        index += 1
        if not field:
            continue
        if len(field) < 4 or field[2:3] != b" ":
            raise GitStatusError(
                f"malformed porcelain v1 -z field: {field[:40]!r}"
            )
        status = field[:2].decode("ascii", "replace")
        paths.append(field[3:].decode("utf-8", "surrogateescape"))
        if status[0] in TWO_PATH_STATUSES or status[1] in TWO_PATH_STATUSES:
            if index >= len(fields) or not fields[index]:
                raise GitStatusError(
                    "rename/copy entry is missing its second path field"
                )
            paths.append(fields[index].decode("utf-8", "surrogateescape"))
            index += 1
    return paths


def status_paths(repo: str | Path, *options: str) -> list[str]:
    """Run ``git status --porcelain=v1 -z`` in ``repo`` and parse every path.

    ``options`` are appended verbatim, so a caller keeps its own policy for
    untracked and ignored files (for example ``--untracked-files=no``).
    """
    proc = subprocess.run(
        ["git", "status", "--porcelain=v1", "-z", *options],
        cwd=str(repo),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise GitStatusError(detail or f"git status exited {proc.returncode}")
    return parse_porcelain_v1_z(proc.stdout)
