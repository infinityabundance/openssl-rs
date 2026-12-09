#!/usr/bin/env python3
"""Content-addressed index of compact git-object facts (no object bytes).

The index answers two questions without re-reading a blob:

* ``oid -> (sha256, size, media_type)`` -- the immutable content facts of a
  git object (a blob, tree, commit or tag), and
* ``(commit, path) -> oid`` -- which object a path resolves to in a commit.

Both mappings are immutable for a given repository object: a commit's tree
cannot change, and an object id names exactly one content byte string.  The
index therefore stores *facts only* -- six short columns per row.  It never
stores blob bytes, a parsed document or a path list.

Correctness never depends on a stale row.  A read may pass the object id and
size observed through ``git cat-file --batch-check`` (which reads no content);
a fact is served only when both agree with the row, and a disagreeing row is
removed rather than returned.  A caller that does not pass them gets the row
only if it is internally valid; the caller is expected to confirm the object
id through git before trusting a warm result (``Repo.batch_sha256`` does).

Crash safety is transactional: every fact is written inside one
``BEGIN IMMEDIATE`` transaction with ``synchronous=FULL`` on a WAL database,
so an interrupted write leaves either the whole fact or no fact -- never a
partially written one.  A schema-version mismatch rebuilds the cache (facts
are a cache, not an authority); no other implicit invalidation happens.

Usage::

    from evidence_index import EvidenceIndex
    with EvidenceIndex("/tmp/evidence-index.sqlite") as index:
        index.put(commit, path, oid, sha256, size)
        fact = index.facts_for(f"{commit}:{path}",
                               expected_oid=oid, expected_size=size)
        print(index.stats())

Run by name (tests): ``python3 -m unittest forensics.tools.tests.test_evidence_index``
"""

from __future__ import annotations

import contextlib
import os
import re
import sqlite3
import subprocess
from typing import Iterable, Iterator, NamedTuple

SCHEMA_VERSION = "evidence-index/1"
DEFAULT_MEDIA_TYPE = "application/octet-stream"

# Git object ids are SHA-1 (40 hex) or SHA-256 (64 hex).
_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SPEC_RE = re.compile(r"^(?P<commit>[0-9a-f]{40}(?:[0-9a-f]{24})?):(?P<path>.+)$")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS object_facts (
    oid        TEXT PRIMARY KEY,
    sha256     TEXT NOT NULL,
    size       INTEGER NOT NULL CHECK (size >= 0),
    media_type TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS commit_paths (
    commit_id TEXT NOT NULL,
    path      TEXT NOT NULL,
    oid       TEXT NOT NULL,
    PRIMARY KEY (commit_id, path)
);
CREATE INDEX IF NOT EXISTS commit_paths_oid ON commit_paths (oid);
"""


class EvidenceIndexError(RuntimeError):
    """The index cannot be used; the caller must not treat it as a pass."""


class Fact(NamedTuple):
    """A verified ``(commit, path)`` fact."""

    commit: str
    path: str
    oid: str
    sha256: str
    size: int
    media_type: str


class ObjectCheck(NamedTuple):
    """What ``git cat-file --batch-check`` reports, without reading content."""

    oid: str
    object_type: str
    size: int


def parse_spec(spec: str | tuple[str, str]) -> tuple[str, str]:
    """Split ``"<commit>:<path>"`` (first colon) or accept a pair."""
    if isinstance(spec, tuple):
        commit, path = spec
        if not _OID_RE.match(commit):
            raise ValueError(f"not a full git object id: {commit!r}")
        if not path:
            raise ValueError("empty path")
        return commit, path
    match = _SPEC_RE.match(spec)
    if match is None:
        raise ValueError(f"not an indexed spec (full commit hash required): {spec!r}")
    return match.group("commit"), match.group("path")


def is_indexable(spec: str) -> bool:
    """True when a spec names a full commit hash, so its mapping is immutable."""
    return bool(_SPEC_RE.match(spec))


class EvidenceIndex:
    """SQLite-backed, facts-only content index.  Not thread-safe."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = os.fspath(path)
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent and not os.path.isdir(parent):
            raise EvidenceIndexError(f"index directory does not exist: {parent}")
        self._counters = {
            "lookups": 0,
            "hits": 0,
            "misses": 0,
            "invalid": 0,
            "writes": 0,
            "conflicts": 0,
            "rebuilds": 0,
        }
        try:
            self._conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._ensure_schema()
        except sqlite3.DatabaseError as exc:
            raise EvidenceIndexError(f"cannot open index {self.path!r}: {exc}") from exc

    # -- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "EvidenceIndex":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    @contextlib.contextmanager
    def _transaction(self) -> Iterator[None]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        else:
            self._conn.execute("COMMIT")

    def _ensure_schema(self) -> None:
        self._conn.executescript(_SCHEMA_SQL)
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'"
        ).fetchone()
        if row is None:
            with self._transaction():
                self._conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('schema_version', ?)",
                    (SCHEMA_VERSION,),
                )
        elif row[0] != SCHEMA_VERSION:
            # Facts are a cache, not an authority: an old schema is discarded
            # rather than reinterpreted.  This is the only implicit rebuild.
            self._clear()
            with self._transaction():
                self._conn.execute(
                    "UPDATE meta SET value = ? WHERE key = 'schema_version'",
                    (SCHEMA_VERSION,),
                )
            self._counters["rebuilds"] += 1

    def _clear(self) -> None:
        with self._transaction():
            self._conn.execute("DELETE FROM commit_paths")
            self._conn.execute("DELETE FROM object_facts")

    # -- reads -------------------------------------------------------------

    def facts_for(
        self,
        spec: str | tuple[str, str],
        *,
        expected_oid: str | None = None,
        expected_size: int | None = None,
    ) -> Fact | None:
        """Return a verified fact, or ``None``.

        ``expected_oid``/``expected_size`` come from ``git cat-file
        --batch-check`` (no content read).  When supplied, a row is served only
        if it agrees; a disagreeing or malformed row is removed and counted as
        ``invalid``.  Without them the row is still checked for internal
        validity, but the caller remains responsible for confirming the object
        id before trusting it.
        """
        commit, path = parse_spec(spec)
        self._counters["lookups"] += 1
        try:
            row = self._conn.execute(
                "SELECT o.oid, o.sha256, o.size, o.media_type "
                "FROM commit_paths AS c JOIN object_facts AS o ON o.oid = c.oid "
                "WHERE c.commit_id = ? AND c.path = ?",
                (commit, path),
            ).fetchone()
        except sqlite3.Error as exc:
            raise EvidenceIndexError(f"cannot read index: {exc}") from exc
        if row is None:
            self._counters["misses"] += 1
            return None
        oid, sha256, size, media_type = row
        reason = _invalid_reason(
            oid,
            sha256,
            size,
            media_type,
            expected_oid=expected_oid,
            expected_size=expected_size,
        )
        if reason is not None:
            self._counters["invalid"] += 1
            self._counters["misses"] += 1
            # An oid mismatch means the link is stale, not the object fact;
            # every other reason means the object row itself is malformed.
            self._discard(commit, path, oid, drop_object=reason != "oid-mismatch")
            return None
        self._counters["hits"] += 1
        return Fact(commit, path, oid, sha256, int(size), media_type)

    def _discard(self, commit: str, path: str, oid: str, *, drop_object: bool) -> None:
        try:
            with self._transaction():
                self._conn.execute(
                    "DELETE FROM commit_paths WHERE commit_id = ? AND path = ?",
                    (commit, path),
                )
                if drop_object:
                    self._conn.execute("DELETE FROM object_facts WHERE oid = ?", (oid,))
        except sqlite3.Error as exc:
            raise EvidenceIndexError(f"cannot discard invalid fact: {exc}") from exc

    # -- writes ------------------------------------------------------------

    def put(
        self,
        commit: str,
        path: str,
        oid: str,
        sha256: str,
        size: int,
        media_type: str = DEFAULT_MEDIA_TYPE,
    ) -> None:
        """Record one fact in a single transaction (object + link together)."""
        _validate_arguments(oid, sha256, size, media_type)
        if not _OID_RE.match(commit):
            raise EvidenceIndexError(f"not a full git object id: {commit!r}")
        if not path:
            raise EvidenceIndexError("empty path")
        try:
            with self._transaction():
                previous = self._conn.execute(
                    "SELECT sha256, size FROM object_facts WHERE oid = ?", (oid,)
                ).fetchone()
                if previous is not None and tuple(previous) != (sha256, size):
                    # An object id names one content string; a differing fact is
                    # a corruption.  The freshly hashed value is trustworthy.
                    self._counters["conflicts"] += 1
                self._conn.execute(
                    "INSERT INTO object_facts (oid, sha256, size, media_type) "
                    "VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(oid) DO UPDATE SET "
                    "sha256 = excluded.sha256, size = excluded.size, "
                    "media_type = excluded.media_type",
                    (oid, sha256, int(size), media_type),
                )
                self._conn.execute(
                    "INSERT INTO commit_paths (commit_id, path, oid) VALUES (?, ?, ?) "
                    "ON CONFLICT(commit_id, path) DO UPDATE SET oid = excluded.oid",
                    (commit, path, oid),
                )
        except sqlite3.Error as exc:
            raise EvidenceIndexError(f"cannot record fact: {exc}") from exc
        self._counters["writes"] += 1

    def invalidate(self) -> None:
        """Remove every fact (the schema and counters stay)."""
        self._clear()

    def rebuild(self) -> None:
        """Discard every fact and re-assert the schema version."""
        self._clear()
        with self._transaction():
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES ('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (SCHEMA_VERSION,),
            )
        self._counters["rebuilds"] += 1

    # -- statistics --------------------------------------------------------

    def stats(self) -> dict[str, int]:
        """Row counts and lifetime counters for this open index.

        ``hits`` is the number of facts served without rehashing (the
        hash-count saved); ``misses``/``invalid`` are facts that had to be
        recomputed; ``writes`` is the number of hashed facts recorded.
        """
        objects = self._conn.execute("SELECT COUNT(*) FROM object_facts").fetchone()[0]
        links = self._conn.execute("SELECT COUNT(*) FROM commit_paths").fetchone()[0]
        return {
            "object_facts": int(objects),
            "commit_paths": int(links),
            **{key: int(value) for key, value in self._counters.items()},
        }


def _invalid_reason(
    oid: object,
    sha256: object,
    size: object,
    media_type: object,
    *,
    expected_oid: str | None,
    expected_size: int | None,
) -> str | None:
    if not isinstance(oid, str) or not _OID_RE.match(oid):
        return "oid"
    if expected_oid is not None and oid != expected_oid:
        return "oid-mismatch"
    if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
        return "sha256"
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        return "size"
    if expected_size is not None and size != expected_size:
        return "size-mismatch"
    if not isinstance(media_type, str) or not media_type:
        return "media-type"
    return None


def _validate_arguments(oid: str, sha256: str, size: int, media_type: str) -> None:
    if not _OID_RE.match(oid):
        raise EvidenceIndexError(f"not a git object id: {oid!r}")
    if not _SHA256_RE.match(sha256):
        raise EvidenceIndexError(f"not a sha256 digest: {sha256!r}")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise EvidenceIndexError(f"invalid object size: {size!r}")
    if not isinstance(media_type, str) or not media_type:
        raise EvidenceIndexError("empty media type")


class GitCheckError(RuntimeError):
    """``git cat-file --batch-check`` failed (maps to fail-closed exit 2)."""


def batch_object_checks(
    root: str, specs: Iterable[str]
) -> dict[str, ObjectCheck | None]:
    """Resolve specs through one ``git cat-file --batch-check`` child.

    No object content is read.  Missing objects map to ``None``; the result
    has exactly the requested specs.  Output is one short line per spec, so
    memory tracks the number of specs, never the object population.
    """
    unique = list(dict.fromkeys(specs))
    if not unique:
        return {}
    for spec in unique:
        if "\n" in spec or "\r" in spec or "\0" in spec:
            raise GitCheckError(f"spec contains a line separator: {spec!r}")
    payload = ("\n".join(unique) + "\n").encode("utf-8", "surrogateescape")
    try:
        proc = subprocess.run(
            [
                "git",
                "cat-file",
                "--batch-check=%(objectname) %(objecttype) %(objectsize)",
            ],
            cwd=root,
            input=payload,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise GitCheckError(f"cannot run git cat-file: {exc}") from exc
    if proc.returncode != 0:
        raise GitCheckError(
            "git cat-file --batch-check failed: "
            + proc.stderr.decode("utf-8", "replace").strip()
        )
    lines = proc.stdout.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if len(lines) != len(unique):
        raise GitCheckError(
            f"git cat-file --batch-check returned {len(lines)} lines for "
            f"{len(unique)} specs"
        )
    checks: dict[str, ObjectCheck | None] = {}
    for spec, raw in zip(unique, lines):
        if raw.endswith(b" missing"):
            checks[spec] = None
            continue
        parts = raw.split(b" ")
        if len(parts) != 3:
            raise GitCheckError(f"malformed batch-check line: {raw!r}")
        oid, object_type, size = (part.decode("ascii", "replace") for part in parts)
        if not _OID_RE.match(oid):
            raise GitCheckError(f"malformed object id: {oid!r}")
        try:
            size_int = int(size)
        except ValueError as exc:
            raise GitCheckError(f"malformed object size: {size!r}") from exc
        if size_int < 0:
            raise GitCheckError(f"negative object size: {size_int}")
        checks[spec] = ObjectCheck(oid, object_type, size_int)
    return checks
