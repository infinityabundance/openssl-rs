#!/usr/bin/env python3
"""evidence_currency.py -- classify evidence records by the identity they declare.

Why this exists
---------------
The frozen-record tests are red for two different reasons, and a red suite that
mixes them is not actionable:

* **Expected drift.**  A record declares the commit it describes (for example
  A15 pins ``b099cd59``, A16 ``e946294f``).  ``HEAD`` is not that commit, so the
  record's recorded digests naturally differ from the working tree.  The record
  is not wrong; it describes a different identity.
* **Real inconsistency.**  A record does not reproduce *even at its own declared
  base commit*.  That is the defect class: the record is corrupt, or its
  producer has changed since the record was written.

This tool separates the two.  For every evidence JSON record that declares a
base/source commit it re-reads each recorded ``{path, sha256}`` pair from git at
that declared base (``git show <base>:<path>``) and classifies the record:

``current-at-base``
    Every recorded digest matches at the declared base *and* the working tree.
``drifted-at-head``
    Every recorded digest matches at the declared base, but at least one differs
    from the working tree.  Expected whenever ``HEAD`` is not the declared base.
``base-predates-record``
    The record did not exist at its declared base: ``git log --diff-filter=A``
    shows the record was added later, so the declared field is a **pre-work HEAD
    marker** for that record, not the commit it describes.  Comparing digests at
    that base is meaningless.  Reported separately and **excluded** from
    ``inconsistent-at-base`` (and therefore from ``--check``).
``inconsistent-at-base``
    The record existed at the declared base, but at least one recorded digest
    does not match there.  **This is the defect class**, not drift.
``no-recorded-digests``
    The record declares an identity but carries no ``{path, sha256}`` pair that
    git can check.  Reported, never counted as a pass.
``unverifiable``
    Every recorded path is outside git (build artefacts under ``artifacts/``,
    absolute paths) or the declared base does not resolve.  Reported, never
    counted as a pass.

Identity mode
-------------
``--identity=base`` (default) takes each record's identity from the commit it
declares.  ``--identity=introducing`` instead takes it from the commit that
first added the record (``git log --diff-filter=A``), so each recorded digest is
checked against the tree at the moment the record entered the repository,
regardless of what its ``baseCommit`` field names.  The two modes differ exactly
for records whose declared base predates them (the ``base-predates-record``
case).  The default is unchanged, so the ``--check`` gate keeps its meaning; the
``introducing`` result is reported separately and is informational.

Freshness query (read-only)
---------------------------
``--freshness`` answers a different question: *is this observation current at
the candidate?*  It consumes ``forensics/tools/record_identity.py`` and
classifies each record as ``CURRENT`` (the observation commit is an ancestor of
HEAD and the newest build-relevant commit at or before it -- the frozen source
candidate ``S`` of AGENTS.md section 22 -- is the same candidate as at HEAD,
with recorded inputs matching; an evidence-only commit after the candidate does
not make the observation stale), ``DRIFTED`` (an ancestor observation whose
candidate differs from HEAD's; the changed inputs are reported),
``OBSERVED_ON_OTHER_LINEAGE`` (observed at a real commit that is not an ancestor
of HEAD, with every resolvable input matching there: a valid observation of
another candidate, not an inconsistency), ``NO_OBSERVATION`` (no
``observed_at``; never rendered as current) or ``INCONSISTENT`` (the declared
identity does not describe the hashed bytes).  A record whose generator is
declared freeze-time in ``pin_manifest.json`` is classified ``FREEZE_TIME``
instead of ``DRIFTED`` when the observation is verified but its build-relevant
candidate has moved: it is generated per release candidate and may be
non-current between releases, but release admission requires it ``CURRENT``.
A digest mismatch stays ``INCONSISTENT`` and is never allowed as freeze-time.
It writes nothing, re-pins no
record and regenerates nothing; ``--freshness`` refuses ``--receipt``.  The
optional ``--incremental-index PATH`` fact cache is the sole write: it writes
only that file and never changes a classification (see ``evidence_index.py``).

What it does not do
-------------------
It classifies; it does not repair a record, edit a test, or re-pin anything.  It
does not decide whether the suite should verify records at their declared base
commit, at their introducing commit, or whether they should be rebased onto one
identity; that is a decision about which identity the evidence is supposed to
describe.

Scope and limits
----------------
* A record's identity is taken from the highest-precedence field it declares:
  ``sourceIdentity.baseCommit``, ``base_commit``, ``baseCommit``,
  ``source_commit``, ``candidate_commit``, ``candidate.commit``,
  ``recorded_at_commit``.  Short (9-hex) and full (40-hex) commits both
  resolve through ``git rev-parse``.
* Only ``{path, sha256}`` descriptors are treated as recorded file digests.
  Other digest-shaped fields are content hashes, not file identities.
* ``absent-at-base`` is an inconsistency: the record claims a digest for a path
  that did not exist at the declared base.  This is how a record that embeds
  its own producer or a sibling record generated in the same commit is surfaced.
* Paths that are not in git at the base and not in git at ``HEAD`` are not
  attestable by this tool; they are counted ``unverifiable`` rather than called
  defects.

Exit status
-----------
``0`` the classification completed; ``--check`` found no ``inconsistent-at-base``.
``1`` ``--check`` found at least one ``inconsistent-at-base`` record, or the
``--negative-control`` could not detect its perturbation.

``base-predates-record`` never fails ``--check``: a base that predates the
record cannot be used to verify it, so that outcome is "not applicable", not
"reproduced" and not "defective".
``2`` the tool cannot run (not a git repository, no evidence directory, a
declared base does not resolve, or git failed).  Fail closed: an unclassifiable
record is never reported as a pass.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

# The canonical observation identity (``forensics/EVIDENCE-MODEL.md`` Option
# D/B).  Imported both as a sibling module (when run as a script) and as a
# package member (when imported as ``forensics.tools.evidence_currency``).
try:  # pragma: no cover - the two arms are exercised by different runners
    from . import record_identity as _record_identity
except (ImportError, ValueError):  # pragma: no cover
    import record_identity as _record_identity  # type: ignore[no-redef]

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import pre_work_markers as _pre_work_markers
except (ImportError, ValueError):  # pragma: no cover
    import pre_work_markers as _pre_work_markers  # type: ignore[no-redef]

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import git_blob_stream as _git_blob_stream
except (ImportError, ValueError):  # pragma: no cover
    import git_blob_stream as _git_blob_stream  # type: ignore[no-redef]

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import evidence_index as _evidence_index
except (ImportError, ValueError):  # pragma: no cover
    import evidence_index as _evidence_index  # type: ignore[no-redef]

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import incremental as _incremental
except (ImportError, ValueError):  # pragma: no cover
    import incremental as _incremental  # type: ignore[no-redef]

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import git_status as _git_status
except (ImportError, ValueError):  # pragma: no cover
    import git_status as _git_status  # type: ignore[no-redef]

SCHEMA = "evidence-currency/1"
ITEM = "EVIDENCE-CURRENCY-CLASSIFICATION"
SCOPE = "evidence/**/*.json"

# Read-only freshness classes (``--freshness``).  These are deliberately a
# different vocabulary from the ``base``/``introducing`` classification above:
# freshness answers ``is this observation current at HEAD?``, not ``does this
# record reproduce at the commit it declares?``.
FRESHNESS_CLASSES: tuple[str, ...] = (
    "CURRENT",
    "DRIFTED",
    "FREEZE_TIME",
    "OBSERVED_ON_OTHER_LINEAGE",
    "NO_OBSERVATION",
    "INCONSISTENT",
)

#: Policy tag for the freeze-time declaration carried by ``pin_manifest.json``.
#: A freeze-time record is emitted per release candidate; between releases it
#: may be verified-but-not-current (``FREEZE_TIME``), and release admission
#: requires it to be ``CURRENT``.  The declaration lives in the manifest, beside
#: each generator's declared identity, so there is one authority for both.
FREEZE_TIME_POLICY = "freeze-time/1"
FREEZE_TIME_MANIFEST = os.path.join("forensics", "tools", "pin_manifest.json")

#: Version tag inside every record-state key.  It binds a cached classification
#: to the rule that produced it: any change to the freshness classification
#: logic must bump this, which makes every stored key mismatch and forces a
#: recomputation (the record-state schema version is a second, coarser guard).
STATE_KEY_VERSION = "freshness-record-state/2"

# Build-relevant inputs defining the frozen source candidate ``S``.
#
# AGENTS.md section 22 (candidate freeze) defines ``S`` as "the commit
# containing every build-relevant input: src/, Cargo.toml, Cargo.lock, build.rs,
# the build scripts, the verification tools, the recipes and the test
# definitions".  A commit after ``S`` that touches only evidence is the evidence
# commit ``E`` and must not change the candidate.  This set is deliberately
# explicit and minimal: the newest commit at or before HEAD touching any of
# these pathspecs is ``candidate(HEAD)``.  ``build.rs`` is matched at any depth;
# an evidence producer is build-relevant because it derives the evidence.
BUILD_RELEVANT_PATHS: tuple[str, ...] = (
    "src",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    ":(glob)**/build.rs",
    ":(glob)evidence/*/build_evidence.py",
)

# Identity fields that can name the commit a record describes.  The order is the
# precedence used when a record declares more than one.
BASE_IDENTITY_FIELDS: tuple[str, ...] = (
    "sourceIdentity.baseCommit",
    "base_commit",
    "baseCommit",
    "source_commit",
    "candidate_commit",
    "candidate.commit",
    "recorded_at_commit",
)

# Identity-shaped fields reported but not used to choose the base (they are
# either short forms of a field above or describe a different quantity).
REPORT_ONLY_FIELDS: tuple[str, ...] = (
    "base_commit_short",
    "baseCommitShort",
    "baseCommitLong",
    "source_commit_full",
)

COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_KEY = "sha256"


class ToolError(RuntimeError):
    """The tool cannot run; maps to exit status 2 (fail closed)."""


@dataclasses.dataclass(frozen=True)
class DigestRef:
    path: str
    recorded: str


@dataclasses.dataclass
class _RecordFacts:
    """The minimal per-record state retained while the corpus is streamed.

    The parsed JSON object is dropped once these fields are extracted; nothing
    else is needed to classify a record or report on it.
    """

    path: str
    identity_field: str
    declared_base: str
    declarations: dict[str, str]
    refs: list[DigestRef]


@dataclasses.dataclass
class Disagreement:
    path: str
    reason: str
    recorded: str | None = None
    observed: str | None = None


@dataclasses.dataclass
class RecordResult:
    path: str
    identity_field: str
    declared_base: str
    resolved_base: str | None
    first_added: str | None
    classification: str
    digests_recorded: int
    digests_verified_at_base: int
    digests_unverifiable: int
    disagreements: list[Disagreement]
    head_drift: list[str]
    conflicting_fields: list[str]

    def to_json(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "identity_field": self.identity_field,
            "declared_base": self.declared_base,
            "resolved_base": self.resolved_base,
            "first_added": self.first_added,
            "classification": self.classification,
            "digests_recorded": self.digests_recorded,
            "digests_verified_at_base": self.digests_verified_at_base,
            "digests_unverifiable": self.digests_unverifiable,
            "first_disagreement": dataclasses.asdict(self.disagreements[0])
            if self.disagreements
            else None,
            "disagreements": [dataclasses.asdict(d) for d in self.disagreements],
            "head_drift": self.head_drift,
            "conflicting_fields": self.conflicting_fields,
        }


@dataclasses.dataclass
class FreshnessResult:
    """Per-record outcome of the read-only freshness query."""

    path: str
    classification: str
    observed_at: str | None
    observed_source_field: str | None
    observed_commit: str | None
    generated_at: str | None
    legacy: bool
    inputs_recorded: int
    inputs_checked: int
    inputs_unverifiable: int
    changed_inputs: list[str]
    differing_inputs: list[Disagreement]
    reasons: list[str]
    candidate_commit: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "classification": self.classification,
            "observed_at": self.observed_at,
            "observed_source_field": self.observed_source_field,
            "observed_commit": self.observed_commit,
            "candidate_commit": self.candidate_commit,
            "generated_at": self.generated_at,
            "legacy": self.legacy,
            "inputs_recorded": self.inputs_recorded,
            "inputs_checked": self.inputs_checked,
            "inputs_unverifiable": self.inputs_unverifiable,
            "changed_inputs": self.changed_inputs,
            "differing_inputs": [dataclasses.asdict(d) for d in self.differing_inputs],
            "reasons": self.reasons,
        }


class Repo:
    """Read-only git access.  Never writes to the repository.

    When ``index`` is an :class:`evidence_index.EvidenceIndex`, blob digests are
    served from it after a content-free ``git cat-file --batch-check`` confirms
    the object id and size; a miss is hashed and recorded.  ``index=None``
    reproduces the historical behaviour exactly.
    """

    def __init__(self, root: str, *, index: "_evidence_index.EvidenceIndex | None" = None) -> None:
        self.root = root
        self.index = index
        self._tree_paths: dict[str, set[str]] = {}
        self._candidate_cache: dict[str, str | None] = {}
        self._hash_stats = {
            "specs": 0,
            "blobs_hashed": 0,
            "index_hits": 0,
            "index_misses": 0,
            "index_ineligible": 0,
            "index_errors": 0,
        }
        self._index_warned = False
        # Incremental bookkeeping: which spec resolved to which object, and
        # which object ids were newly recorded during this run (the leaves
        # whose change can make a record unreusable).
        self._spec_oids: dict[str, str] = {}
        self._new_object_ids: set[str] = set()
        # Specs whose digest was established from content this run (an index hit
        # checked against the object id and size, or a blob hashed here).  A
        # record state is only reused when every input fact is in this map: an
        # absent or uncheckable input is never "verified".
        self._verified_specs: dict[str, str] = {}
        self._head = self.rev_parse("HEAD")
        if self._head is None:
            raise ToolError("HEAD does not resolve; this is not a usable git checkout")

    def _run(self, *args: str) -> bytes:
        proc = subprocess.run(
            ["git", *args],
            cwd=self.root,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise ToolError(
                "git " + " ".join(args) + " failed: "
                + proc.stderr.decode("utf-8", "replace").strip()
            )
        return proc.stdout

    @property
    def head(self) -> str:
        return self._head  # type: ignore[return-value]

    def rev_parse(self, rev: str) -> str | None:
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", f"{rev}^{{commit}}"],
            cwd=self.root,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.decode().strip()

    def first_added(self, relpath: str) -> str | None:
        """Return the oldest commit that added ``relpath``, or None."""
        proc = subprocess.run(
            ["git", "log", "--diff-filter=A", "--format=%H", "--", relpath],
            cwd=self.root,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise ToolError(f"git log for {relpath!r} failed")
        commits = proc.stdout.decode().split()
        return commits[-1] if commits else None

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        """True when ``ancestor`` is reachable from ``descendant``."""
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", ancestor, descendant],
            cwd=self.root,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            return True
        if proc.returncode == 1:
            return False
        raise ToolError(
            "git merge-base --is-ancestor failed: "
            + proc.stderr.decode("utf-8", "replace").strip()
        )

    def candidate(self, rev: str) -> str | None:
        """Newest commit at or before ``rev`` that changed a build-relevant input.

        This is the frozen source candidate ``S`` (AGENTS.md section 22).  An
        evidence-only commit after ``S`` is the evidence commit ``E`` and does
        not move it.  Returns ``None`` when no commit at or before ``rev``
        touched a path in ``BUILD_RELEVANT_PATHS``; the caller must not treat
        that absence as a current candidate.  Cached per run.
        """
        if rev not in self._candidate_cache:
            proc = subprocess.run(
                ["git", "log", "-1", "--format=%H", rev, "--", *BUILD_RELEVANT_PATHS],
                cwd=self.root,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise ToolError(
                    "git log for the candidate failed: "
                    + proc.stderr.decode("utf-8", "replace").strip()
                )
            self._candidate_cache[rev] = proc.stdout.decode().strip() or None
        return self._candidate_cache[rev]

    def is_clean(self) -> bool:
        # Untracked files (e.g. the tool itself) are not a working-tree change to
        # any recorded path; only tracked modifications affect currency.
        try:
            return not _git_status.status_paths(
                self.root, "--untracked-files=no"
            )
        except _git_status.GitStatusError as error:
            raise ToolError(f"git status failed: {error}") from error

    def dirty_paths(self) -> set[str]:
        try:
            return set(
                _git_status.status_paths(self.root, "--untracked-files=no")
            )
        except _git_status.GitStatusError as error:
            raise ToolError(f"git status --porcelain failed: {error}") from error

    def tree_paths(self, rev: str) -> set[str]:
        if rev not in self._tree_paths:
            out = self._run("ls-tree", "-r", "-z", "--name-only", rev)
            self._tree_paths[rev] = {
                p.decode("utf-8", "surrogateescape")
                for p in out.split(b"\0")
                if p
            }
        return self._tree_paths[rev]

    def batch_sha256(self, specs: Iterable[str]) -> dict[str, str | None]:
        """Return content sha256 for each ``<rev>:<path>`` spec via one git process.

        The single ``git cat-file --batch`` child is consumed through
        :class:`git_blob_stream.GitBlobStream`, one object at a time, so peak
        memory tracks the largest object rather than the whole population.  The
        return shape (``{spec: hexdigest | None}``), duplicate handling and
        missing-object semantics are unchanged.

        With an index, a full-commit spec is resolved through one
        ``git cat-file --batch-check`` (no content) and served from the fact
        index when the object id and size agree; otherwise it is hashed and the
        fact recorded.  The index only saves hashing: the returned digest is
        always the digest of the object that the spec resolves to now.
        """
        unique = list(dict.fromkeys(specs))
        if not unique:
            return {}
        self._hash_stats["specs"] += len(unique)
        if self.index is None:
            digests = self._hash_specs(unique)
        else:
            digests = self._hash_specs_indexed(unique)
        result: dict[str, str | None] = {}
        for spec in unique:
            blob = digests[spec]
            result[spec] = None if blob is None else blob.digest
        return result

    def _hash_specs(
        self, unique: list[str]
    ) -> dict[str, "_git_blob_stream.BlobDigest | None"]:
        """The historical path: hash every spec, no index."""
        digests: dict[str, Any] = {}
        try:
            with _git_blob_stream.GitBlobStream(self.root) as stream:
                for spec in unique:
                    try:
                        digests[spec] = stream.sha256_object(spec)
                        self._hash_stats["blobs_hashed"] += 1
                    except _git_blob_stream.MissingBlob:
                        digests[spec] = None
        except _git_blob_stream.GitError as exc:
            raise ToolError(f"git cat-file --batch failed: {exc}".strip()) from exc
        return digests

    def _hash_specs_indexed(
        self, unique: list[str]
    ) -> dict[str, "_git_blob_stream.BlobDigest | None"]:
        """Index-assisted path; falls back to hashing on any index failure."""
        assert self.index is not None
        indexable = [spec for spec in unique if _evidence_index.is_indexable(spec)]
        self._hash_stats["index_ineligible"] += len(unique) - len(indexable)
        try:
            checks = _evidence_index.batch_object_checks(self.root, indexable)
        except _evidence_index.GitCheckError as exc:
            raise ToolError(f"git cat-file --batch-check failed: {exc}".strip()) from exc

        digests: dict[str, Any] = {}
        pending: list[tuple[str, str, str, int]] = []
        for spec in indexable:
            check = checks[spec]
            if check is None:
                digests[spec] = None
                continue
            self._spec_oids[spec] = check.oid
            try:
                fact = self.index.facts_for(
                    spec, expected_oid=check.oid, expected_size=check.size
                )
            except _evidence_index.EvidenceIndexError as exc:
                self._hash_stats["index_errors"] += 1
                self._warn_index(exc)
                fact = None
            if fact is not None:
                self._hash_stats["index_hits"] += 1
                self._verified_specs[spec] = fact.sha256
                digests[spec] = _git_blob_stream.BlobDigest(fact.sha256, check.size)
                continue
            self._hash_stats["index_misses"] += 1
            commit, path = _evidence_index.parse_spec(spec)
            pending.append((spec, commit, path, check.size))

        try:
            with _git_blob_stream.GitBlobStream(self.root) as stream:
                hashed_by_oid: dict[str, Any] = {}
                for spec, commit, path, size in pending:
                    oid = checks[spec].oid
                    blob = hashed_by_oid.get(oid)
                    if blob is None:
                        try:
                            blob = stream.sha256_object(spec)
                        except _git_blob_stream.MissingBlob:
                            digests[spec] = None
                            continue
                        self._hash_stats["blobs_hashed"] += 1
                        hashed_by_oid[oid] = blob
                    digests[spec] = blob
                    self._verified_specs[spec] = blob.digest
                    if blob.size != size:
                        # git disagreed with itself; keep the correct digest but
                        # do not record a fact whose size is contradicted.
                        self._hash_stats["index_errors"] += 1
                        continue
                    try:
                        self.index.put(commit, path, oid, blob.digest, size)
                        self._new_object_ids.add(oid)
                    except (_evidence_index.EvidenceIndexError, OSError) as exc:
                        self._hash_stats["index_errors"] += 1
                        self._warn_index(exc)
                ineligible = [spec for spec in unique if spec not in checks]
                for spec in ineligible:
                    try:
                        digests[spec] = stream.sha256_object(spec)
                        self._hash_stats["blobs_hashed"] += 1
                        self._verified_specs[spec] = digests[spec].digest
                    except _git_blob_stream.MissingBlob:
                        digests[spec] = None
        except _git_blob_stream.GitError as exc:
            raise ToolError(f"git cat-file --batch failed: {exc}".strip()) from exc
        return digests

    def _warn_index(self, exc: BaseException) -> None:
        if not self._index_warned:
            self._index_warned = True
            print(
                f"evidence_currency: incremental index unavailable: {exc}",
                file=sys.stderr,
            )

    def hash_stats(self) -> dict[str, int]:
        """Counters for the last/accumulated ``batch_sha256`` calls."""
        return dict(self._hash_stats)

    def spec_oids(self) -> dict[str, str]:
        """Spec -> object id observed through ``--batch-check`` this run."""
        return dict(self._spec_oids)

    def new_object_ids(self) -> frozenset[str]:
        """Object ids recorded into the index for the first time this run."""
        return frozenset(self._new_object_ids)

    def verified_digest(self, spec: str) -> str | None:
        """The content sha256 of ``spec`` when it was established this run.

        ``None`` means the input is absent, unresolved or uncheckable -- it is
        never a value a record state may be keyed on.
        """
        return self._verified_specs.get(spec)

    def verified_oid(self, spec: str) -> str | None:
        """The git object id ``spec`` resolved to (content-free check), if any."""
        if spec not in self._verified_specs:
            return None
        return self._spec_oids.get(spec)


def _sha256_file(path: str) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _walk_json(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk_json(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk_json(value)


def _commit_like(value: Any) -> bool:
    return isinstance(value, str) and bool(COMMIT_RE.match(value))


def _identity_declarations(record: dict[str, Any]) -> dict[str, str]:
    """Return every identity field the record declares, by canonical name."""
    found: dict[str, str] = {}
    source_identity = record.get("sourceIdentity")
    if isinstance(source_identity, dict):
        base = source_identity.get("baseCommit")
        if _commit_like(base):
            found["sourceIdentity.baseCommit"] = base
    candidate = record.get("candidate")
    if isinstance(candidate, dict):
        commit = candidate.get("commit")
        if _commit_like(commit):
            found["candidate.commit"] = commit
    for field in ("base_commit", "baseCommit", "source_commit", "candidate_commit",
                  "recorded_at_commit", *REPORT_ONLY_FIELDS):
        value = record.get(field)
        if _commit_like(value):
            found[field] = value
    return found


def _base_of(declarations: dict[str, str]) -> tuple[str, str] | None:
    for field in BASE_IDENTITY_FIELDS:
        if field in declarations:
            return field, declarations[field]
    return None


def _digest_refs(record: Any) -> list[DigestRef]:
    refs: list[DigestRef] = []
    seen: set[tuple[str, str]] = set()
    for node in _walk_json(record):
        path = node.get("path")
        recorded = node.get(DIGEST_KEY)
        if isinstance(path, str) and isinstance(recorded, str) and SHA256_RE.match(recorded):
            key = (path, recorded)
            if key not in seen:
                seen.add(key)
                refs.append(DigestRef(path=path, recorded=recorded))
    return refs


def _normalise_path(path: str) -> str | None:
    """Return a repo-relative path, or None when the path is outside the repo."""
    if os.path.isabs(path):
        return None
    candidate = path[2:] if path.startswith("./") else path
    if not candidate or candidate.startswith("../") or "/../" in candidate:
        return None
    return candidate


def _discover_records(root: str) -> list[str]:
    evidence = os.path.join(root, "evidence")
    if not os.path.isdir(evidence):
        raise ToolError("no evidence/ directory; cannot discover records")
    records: list[str] = []
    for dirpath, dirnames, filenames in os.walk(evidence):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            if not name.endswith(".json"):
                continue
            full = os.path.join(dirpath, name)
            records.append(os.path.relpath(full, root))
    return records


def _load_json(root: str, relpath: str) -> Any:
    try:
        with open(os.path.join(root, relpath), "rb") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _read_record(root: str, relpath: str) -> tuple[str | None, Any]:
    """Read one record once: return ``(sha256 of its bytes, parsed JSON | None)``.

    The byte digest is the record-content input of the reuse state key; parsing
    the same bytes avoids reading the file twice.
    """
    try:
        with open(os.path.join(root, relpath), "rb") as handle:
            data = handle.read()
    except OSError:
        return None, None
    digest = hashlib.sha256(data).hexdigest()
    try:
        return digest, json.loads(data)
    except ValueError:
        return digest, None


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _inputs_fact_digest(inputs: list[list[Any]]) -> str:
    """Digest of the declared input fact set (path/oid/sha256 at both commits)."""
    return hashlib.sha256(_canonical_json_bytes(inputs)).hexdigest()


def _record_state_key(
    *,
    path: str,
    record_digest: str,
    observed_commit: str | None,
    pre_work_marker: bool,
    candidate: str | None,
    ancestor_of_head: bool,
    inputs: list[list[Any]],
) -> str:
    """The identity a cached freshness classification is valid for.

    Every input the classification reads is in this document: the record bytes
    (its declared identity, input digests and time fields), the resolved
    observation commit, the pre-work-marker override, ``candidate(HEAD)``, the
    ancestry of the observation relative to HEAD, every declared input's
    verified ``(oid, sha256)`` at the observation and at HEAD, plus the rule
    version.  ``candidate(observed)`` is not included: it is a pure function of
    the immutable resolved commit and cannot change while that commit is fixed.
    """
    payload = {
        "schema": STATE_KEY_VERSION,
        "path": path,
        "record_sha256": record_digest,
        "observed_commit": observed_commit,
        "pre_work_marker": pre_work_marker,
        "candidate": candidate,
        "ancestor_of_head": ancestor_of_head,
        "inputs": inputs,
    }
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _freshness_from_state(
    state: "_evidence_index.RecordState", *, path: str
) -> FreshnessResult | None:
    """Rebuild a cached result, or ``None`` when the payload is not usable.

    Any malformed field is a reason to recompute, never a reason to guess.
    """
    try:
        payload = json.loads(state.result_json)
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("path") != path:
        return None
    if payload.get("classification") != state.classification:
        return None
    if state.classification not in FRESHNESS_CLASSES:
        return None
    observed_at = payload.get("observed_at")
    observed_source_field = payload.get("observed_source_field")
    observed_commit = payload.get("observed_commit")
    candidate_commit = payload.get("candidate_commit")
    generated_at = payload.get("generated_at")
    legacy = payload.get("legacy")
    inputs_recorded = payload.get("inputs_recorded")
    inputs_checked = payload.get("inputs_checked")
    inputs_unverifiable = payload.get("inputs_unverifiable")
    changed_inputs = payload.get("changed_inputs")
    differing_raw = payload.get("differing_inputs")
    reasons = payload.get("reasons")
    if not isinstance(legacy, bool):
        return None
    for value in (inputs_recorded, inputs_checked, inputs_unverifiable):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return None
    for value in (observed_at, observed_source_field, observed_commit, generated_at,
                  candidate_commit):
        if value is not None and not isinstance(value, str):
            return None
    if not _is_str_list(changed_inputs) or not _is_str_list(reasons):
        return None
    if not isinstance(differing_raw, list):
        return None
    differing: list[Disagreement] = []
    for item in differing_raw:
        if not isinstance(item, dict):
            return None
        reason = item.get("reason")
        recorded = item.get("recorded")
        observed = item.get("observed")
        if not isinstance(item.get("path"), str) or not isinstance(reason, str):
            return None
        if recorded is not None and not isinstance(recorded, str):
            return None
        if observed is not None and not isinstance(observed, str):
            return None
        differing.append(
            Disagreement(
                path=item["path"], reason=reason, recorded=recorded, observed=observed
            )
        )
    return FreshnessResult(
        path=path,
        classification=state.classification,
        observed_at=observed_at,
        observed_source_field=observed_source_field,
        observed_commit=observed_commit,
        generated_at=generated_at,
        legacy=legacy,
        inputs_recorded=inputs_recorded,
        inputs_checked=inputs_checked,
        inputs_unverifiable=inputs_unverifiable,
        changed_inputs=changed_inputs,
        differing_inputs=differing,
        reasons=reasons,
        candidate_commit=candidate_commit,
    )


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def freeze_time_record_prefixes(root: str) -> tuple[str, ...]:
    """Return the record prefixes of generators declared freeze-time.

    The declaration is a ``"freezeTime": true`` flag on a generator entry in
    ``forensics/tools/pin_manifest.json``.  The manifest is absent in a
    throwaway fixture repository and its absence means "nothing declared",
    which preserves the historical classification exactly; a present but
    unreadable/malformed manifest also yields no declarations rather than a
    guess, because the currency query is read-only and must never invent a
    policy.  A malformed *declaration* (a non-string record) is ignored for the
    same reason.
    """
    path = os.path.join(root, FREEZE_TIME_MANIFEST)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return ()
    identities = document.get("identities") if isinstance(document, dict) else None
    if not isinstance(identities, list):
        return ()
    prefixes: set[str] = set()
    for entry in identities:
        if not isinstance(entry, dict) or entry.get("freezeTime") is not True:
            continue
        record = entry.get("record")
        if isinstance(record, str) and record:
            prefixes.add(record.rstrip("/"))
    return tuple(sorted(prefixes))


def is_freeze_time_path(relpath: str, prefixes: tuple[str, ...]) -> bool:
    """True when ``relpath`` is a record of a declared freeze-time generator."""
    return any(
        relpath == prefix or relpath.startswith(prefix + "/") for prefix in prefixes
    )


def _producer_constants(root: str) -> dict[str, int]:
    """Count evidence producer files that pin a BASE_COMMIT constant."""
    counts: dict[str, int] = {"BASE_COMMIT": 0}
    evidence = os.path.join(root, "evidence")
    for dirpath, dirnames, filenames in os.walk(evidence):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for name in filenames:
            if not name.endswith(".py"):
                continue
            try:
                with open(os.path.join(dirpath, name), "r", encoding="utf-8") as handle:
                    text = handle.read()
            except (OSError, UnicodeDecodeError):
                continue
            if re.search(r"^\s*BASE_COMMIT\s*=", text, re.MULTILINE):
                counts["BASE_COMMIT"] += 1
    return counts


def classify(
    root: str, identity: str = "base"
) -> tuple[Repo, list[RecordResult], dict[str, Any]]:
    if identity not in ("base", "introducing"):
        raise ToolError(f"unknown identity {identity!r}; expected base or introducing")
    repo = Repo(root)
    record_paths = _discover_records(root)

    # Stream the corpus: parse one record, extract only the facts that
    # classification and reporting need, then drop the parsed object.  Nothing
    # downstream needs the full record once its identity declarations and
    # digest references have been taken, so retaining 1k+ parsed JSON trees is
    # pure waste.
    records_scanned = 0
    identity_field_counts: dict[str, int] = {}
    other_commit_field_counts: dict[str, int] = {}
    facts: list[_RecordFacts] = []
    for relpath in record_paths:
        record = _load_json(root, relpath)
        if not isinstance(record, dict):
            continue
        records_scanned += 1
        declarations = _identity_declarations(record)
        for field in declarations:
            identity_field_counts[field] = identity_field_counts.get(field, 0) + 1
        for node in _walk_json(record):
            for key, value in node.items():
                if _commit_like(value) and "commit" in key.lower():
                    other_commit_field_counts[key] = (
                        other_commit_field_counts.get(key, 0) + 1
                    )
        chosen = _base_of(declarations)
        if chosen is not None:
            facts.append(
                _RecordFacts(
                    path=relpath,
                    identity_field=chosen[0],
                    declared_base=chosen[1],
                    declarations=declarations,
                    refs=_digest_refs(record),
                )
            )
        record = None

    # The identity revision each record is compared against.  Under ``base`` it
    # is the commit the record declares; under ``introducing`` it is the commit
    # that first added the record, which exists for every committed record
    # whatever ``baseCommit`` happens to name.
    first_added_by_record: dict[str, str | None] = {}
    if identity == "introducing":
        for fact in facts:
            if fact.path not in first_added_by_record:
                first_added_by_record[fact.path] = repo.first_added(fact.path)

    # Resolve declared bases once (only needed in ``base`` mode).
    base_cache: dict[str, str | None] = {}
    if identity == "base":
        for fact in facts:
            if fact.declared_base not in base_cache:
                base_cache[fact.declared_base] = repo.rev_parse(fact.declared_base)

    unverifiable_paths: dict[tuple[str, str], bool] = {}
    base_specs: list[str] = []
    per_record_refs: list[tuple[_RecordFacts, str | None, list[DigestRef], int]] = []
    for fact in facts:
        if identity == "introducing":
            resolved = first_added_by_record.get(fact.path)
        else:
            resolved = base_cache.get(fact.declared_base)
        refs = fact.refs
        checkable: list[DigestRef] = []
        skipped = 0
        if resolved is not None and refs:
            base_paths = repo.tree_paths(resolved)
            for ref in refs:
                norm = _normalise_path(ref.path)
                if norm is None:
                    skipped += 1
                    continue
                key = (resolved, norm)
                if key not in unverifiable_paths:
                    if norm in base_paths or norm in repo.tree_paths(repo.head):
                        unverifiable_paths[key] = False
                        base_specs.append(f"{resolved}:{norm}" if norm in base_paths else "")
                    else:
                        unverifiable_paths[key] = True
                if not unverifiable_paths[key]:
                    checkable.append(DigestRef(path=norm, recorded=ref.recorded))
                else:
                    skipped += 1
        else:
            skipped = len(refs)
        per_record_refs.append((fact, resolved, checkable, skipped))

    base_digests = repo.batch_sha256(s for s in base_specs if s)

    # Determine head-side digests only for pairs that matched at base.
    head_commit = repo.head
    dirty = repo.dirty_paths()
    head_specs: list[str] = []
    matched_pairs: list[tuple[str, str, str]] = []  # (record, path, recorded)
    for fact, resolved, checkable, _skipped in per_record_refs:
        if resolved is None:
            continue
        for ref in checkable:
            observed = base_digests.get(f"{resolved}:{ref.path}")
            if observed is not None and observed == ref.recorded:
                matched_pairs.append((fact.path, ref.path, ref.recorded))
                if resolved != head_commit:
                    head_specs.append(f"{head_commit}:{ref.path}")

    head_digests = repo.batch_sha256(head_specs)

    resolved_by_record = {
        fact.path: resolved for fact, resolved, _checkable, _skipped in per_record_refs
    }
    head_mismatch: dict[tuple[str, str], str] = {}
    for relpath, path, recorded in matched_pairs:
        resolved = resolved_by_record[relpath]
        if path in dirty:
            # The working tree is authoritative for a path git reports modified.
            observed = _sha256_file(os.path.join(root, path))
        elif resolved == head_commit:
            # Base is HEAD and no working-tree change is reported for this path,
            # so the working-tree content is exactly the base content.
            observed = recorded
        else:
            observed = head_digests.get(f"{head_commit}:{path}")
        if observed != recorded:
            head_mismatch[(relpath, path)] = observed or "missing"

    # The declared base is only a usable identity if the record existed there.
    # A record added after its base was written under a pre-work HEAD marker;
    # comparing digests at that base would measure the wrong identity.
    predates_by_record: dict[str, bool] = {}
    for fact, resolved, _checkable, _skipped in per_record_refs:
        relpath = fact.path
        if resolved is None:
            first_added_by_record.setdefault(relpath, None)
            predates_by_record[relpath] = False
            continue
        if relpath not in first_added_by_record:
            first_added_by_record[relpath] = repo.first_added(relpath)
        first = first_added_by_record[relpath]
        # No add commit means we cannot prove the record postdates the base;
        # fall through to the digest comparison rather than hiding a defect.
        # Under ``introducing`` first == resolved, so a record never predates
        # its own introducing commit.
        predates_by_record[relpath] = (
            first is not None and not repo.is_ancestor(first, resolved)
        )

    results: list[RecordResult] = []
    for fact, resolved, checkable, skipped in per_record_refs:
        relpath = fact.path
        field = fact.identity_field
        refs = fact.refs
        declarations = fact.declarations
        chosen_base = fact.declared_base
        conflicts = sorted(
            f for f, value in declarations.items()
            if value != chosen_base and f in BASE_IDENTITY_FIELDS
        )

        disagreements: list[Disagreement] = []
        verified = 0
        if resolved is None:
            classification = "unresolvable-base"
        elif predates_by_record[relpath]:
            classification = "base-predates-record"
        elif not refs:
            classification = "no-recorded-digests"
        else:
            for ref in checkable:
                observed = base_digests.get(f"{resolved}:{ref.path}")
                if observed is None:
                    disagreements.append(
                        Disagreement(
                            path=ref.path,
                            reason="absent-at-base",
                            recorded=ref.recorded,
                            observed=None,
                        )
                    )
                elif observed != ref.recorded:
                    disagreements.append(
                        Disagreement(
                            path=ref.path,
                            reason="digest-mismatch-at-base",
                            recorded=ref.recorded,
                            observed=observed,
                        )
                    )
                else:
                    verified += 1
            drift = sorted(
                path for (rec, path) in head_mismatch if rec == relpath
            )
            if disagreements:
                classification = "inconsistent-at-base"
            elif verified == 0:
                classification = "unverifiable"
            elif drift:
                classification = "drifted-at-head"
            else:
                classification = "current-at-base"

        results.append(
            RecordResult(
                path=relpath,
                identity_field=field,
                declared_base=chosen_base,
                resolved_base=resolved,
                first_added=first_added_by_record.get(relpath),
                classification=classification,
                digests_recorded=len(refs),
                digests_verified_at_base=verified,
                digests_unverifiable=skipped,
                disagreements=disagreements,
                head_drift=[] if resolved is None else sorted(
                    path for (rec, path) in head_mismatch if rec == relpath
                ),
                conflicting_fields=conflicts,
            )
        )

    already = set(identity_field_counts) | set(REPORT_ONLY_FIELDS)
    other_commit_fields = dict(
        sorted(
            (
                (key, count)
                for key, count in other_commit_field_counts.items()
                if key not in already
            ),
            key=lambda kv: (-kv[1], kv[0]),
        )
    )
    metadata: dict[str, Any] = {
        "records_scanned": records_scanned,
        "identity_fields": dict(
            sorted(identity_field_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "producer_constants": _producer_constants(root),
        "other_commit_fields_observed": other_commit_fields,
        "tree_clean": repo.is_clean(),
        "head": repo.head,
        "identity": identity,
    }
    return repo, results, metadata


def summarise(results: list[RecordResult]) -> dict[str, int]:
    order = (
        "current-at-base",
        "drifted-at-head",
        "base-predates-record",
        "inconsistent-at-base",
        "no-recorded-digests",
        "unverifiable",
        "unresolvable-base",
    )
    counts = {name: 0 for name in order}
    for result in results:
        counts[result.classification] = counts.get(result.classification, 0) + 1
    return counts


def _freshness_counts(results: list[FreshnessResult]) -> dict[str, int]:
    counts = {name: 0 for name in FRESHNESS_CLASSES}
    for result in results:
        counts[result.classification] = counts.get(result.classification, 0) + 1
    return counts


def freshness_report(
    root: str, *, index_path: str | None = None
) -> tuple[list[FreshnessResult], dict[str, Any]]:
    """Classify every record; optionally use a fact index for blob digests.

    ``index_path`` is an opt-in cache (``evidence_index.EvidenceIndex``).  It
    changes no classification and no existing caller: with ``None`` the
    historical path runs unchanged.  The cache file is the only thing written.
    See :func:`_freshness_report` for the class definitions.
    """
    index = None
    if index_path is not None:
        try:
            index = _evidence_index.EvidenceIndex(index_path)
        except (OSError, ValueError, _evidence_index.EvidenceIndexError) as exc:
            raise ToolError(f"incremental index {index_path!r}: {exc}") from exc
    try:
        repo = Repo(root, index=index)
        results, metadata = _freshness_report(root, repo)
        if index is not None:
            reuse = metadata.pop("incremental_reuse", {})
            metadata["incremental_index"] = {
                "path": os.fspath(index_path),
                **repo.hash_stats(),
                **index.stats(),
                **reuse,
            }
            # Persist the root deterministically for this run's fact set.  A
            # write failure leaves it absent (reported as null), never stale.
            try:
                merkle_root = index.persist_root()
            except (_evidence_index.EvidenceIndexError, OSError) as exc:
                repo._warn_index(exc)
                merkle_root = None
            metadata["incremental_index"]["merkle_root"] = (
                None if merkle_root is None else merkle_root.hex()
            )
            metadata["incremental_index"]["merkle_domain"] = (
                _evidence_index.MERKLE_DOMAIN
            )
        return results, metadata
    finally:
        if index is not None:
            index.close()


def _freshness_report(
    root: str, repo: Repo
) -> tuple[list[FreshnessResult], dict[str, Any]]:
    """Classify every evidence record by observation currency.  Read-only.

    The query compares each record's immutable observation identity (see
    ``record_identity.py``) against ``HEAD``.  It never writes, re-pins or
    regenerates a record; it only reads git blobs and the working tree.

    Classes (exactly one per record):

    ``CURRENT``
        ``observed_at`` is an ancestor of ``HEAD`` and the newest
        build-relevant commit at or before it (the frozen candidate ``S`` of
        AGENTS.md section 22) is the same commit as the candidate at HEAD,
        with every recorded input digest matching the content there.  An
        evidence-only commit after the candidate does not move it, so an
        observation declared at such a commit is still current; a
        build-relevant change after the observation is not.  A record that
        records no checkable input is current only vacuously;
        ``vacuous_current`` is reported separately so that is not hidden.
    ``DRIFTED``
        ``observed_at`` is an ancestor of ``HEAD`` whose candidate differs
        from HEAD's (a build-relevant change since the observation, or an
        observation before the newest candidate); the recorded inputs still
        match at ``observed_at``, and ``changed_inputs`` names the inputs whose
        content has since changed.
    ``FREEZE_TIME``
        A record of a generator declared ``"freezeTime": true`` in
        ``pin_manifest.json`` whose observation is verified but whose
        build-relevant candidate has moved.  Such a record is emitted per
        release candidate, so it is allowed to be non-current between releases;
        release admission requires it to be ``CURRENT``.  A verification
        failure is still ``INCONSISTENT`` and is never classified here.
    ``OBSERVED_ON_OTHER_LINEAGE``
        ``observed_at`` resolves to a real commit that is neither ``HEAD`` nor an
        ancestor of it (a sibling or abandoned lineage, typically after a
        history rewrite).  Every recorded input that resolves at ``observed_at``
        matches there -- no ``digest-mismatch-at-observed`` and no
        ``absent-at-observed`` -- and the observation is not wholly unattested:
        either it records no input, or at least one recorded input resolves and
        matches.  Ancestry of ``HEAD`` is not part of an observation's validity,
        so this is a valid observation of another candidate, not an
        inconsistency.
    ``NO_OBSERVATION``
        No ``observed_at`` (no commit declaration), or a record that declares
        only ``generated_at``.  Never rendered as current.
    ``INCONSISTENT``
        The declared identity does not describe the hashed bytes, or nothing
        can establish it: the observation commit is unresolvable, a recorded
        digest does not match at ``observed_at``, a recorded input was absent
        there, every declared input is unverifiable at ``observed_at``, or the
        record fails ``record_identity`` validation (a ``generated_at``
        substitution, a self/forward ``supersedes``, or a conflicting input
        digest).  Non-ancestry alone is never an inconsistency; that is
        ``OBSERVED_ON_OTHER_LINEAGE``.
    """
    record_paths = _discover_records(root)
    head = repo.head
    candidate = repo.candidate(head)
    freeze_prefixes = freeze_time_record_prefixes(root)

    # The explicit pre-work-marker decision record.  A listed record is not an
    # observation: its declared base predates it and its producer/record are
    # absent there (forensics/EVIDENCE-MIGRATION-PREFLIGHT.md §2).  Absence of
    # the registry is "no markers"; a malformed registry fails closed.
    try:
        markers = _pre_work_markers.load_if_present(
            os.path.join(root, "forensics", "PRE-WORK-MARKERS.json")
        )
    except _pre_work_markers.RegistryError as error:
        raise ToolError(f"pre-work-marker registry: {error}") from error
    pre_work_paths = set(markers["byRecord"])

    facts: list[tuple[str, Any, list[str], str, bool]] = []
    scanned = 0
    with_observation = 0
    pre_work_marked = 0
    for relpath in record_paths:
        record_digest, record = _read_record(root, relpath)
        if not isinstance(record, dict):
            continue
        scanned += 1
        identity = _record_identity.read_identity(record)
        marked = relpath in pre_work_paths
        if marked:
            # Never stamp a pre-work base as observed_at; keep the declared
            # field visible and do not invent generated_at.
            identity = dataclasses.replace(
                identity, observed_at=None, subject_source=None
            )
            pre_work_marked += 1
        if identity.has_observation:
            with_observation += 1
        validation = _record_identity.validate(
            record,
            own_digest=_record_identity.canonical_record_digest(record),
            root=root,
        )
        facts.append((relpath, identity, validation, record_digest or "", marked))
        record = None

    # Resolve every distinct observed_at once.
    commit_cache: dict[str, str | None] = {}
    for _relpath, identity, _validation, _digest, _marked in facts:
        if identity.observed_at is not None and identity.observed_at not in commit_cache:
            commit_cache[identity.observed_at] = repo.rev_parse(identity.observed_at)

    # Build the blob-digest specs for the observation commit and HEAD.
    specs: list[str] = []
    spec_seen: set[str] = set()
    normalised: list[list[tuple[str | None, str]]] = []
    for _relpath, identity, _validation, _digest, _marked in facts:
        entries: list[tuple[str | None, str]] = []
        resolved = commit_cache.get(identity.observed_at) if identity.observed_at else None
        for path, recorded in identity.input_digests.items():
            norm = _normalise_path(path) if resolved is not None else None
            if norm is None:
                entries.append((None, recorded))
                continue
            for spec in (f"{resolved}:{norm}", f"{head}:{norm}"):
                if spec not in spec_seen:
                    spec_seen.add(spec)
                    specs.append(spec)
            entries.append((norm, recorded))
        normalised.append(entries)

    digests = repo.batch_sha256(specs)

    # Incremental plan (report-only): the records that depend on the object ids
    # recorded for the first time this run.  Every record is still classified
    # below.  Currency also depends on ``observed_at``/candidate and on the
    # record's own bytes, not only on its input object facts, so a fact-closure
    # skip would not be sound; the plan is reported as reuse evidence and
    # ``skipped_records`` stays 0.
    incremental_plan: dict[str, Any] | None = None
    if repo.index is not None:
        spec_oids = repo.spec_oids()
        edges: dict[str, list[str]] = {}
        for (relpath, identity, _validation, _digest, _marked), entries in zip(
            facts, normalised
        ):
            resolved = (
                commit_cache.get(identity.observed_at)
                if identity.observed_at is not None
                else None
            )
            if resolved is None:
                continue
            deps: set[str] = set()
            for norm, _recorded in entries:
                if norm is None:
                    continue
                for spec in (f"{resolved}:{norm}", f"{head}:{norm}"):
                    oid = spec_oids.get(spec)
                    if oid is not None:
                        deps.add(oid)
            edges[relpath] = sorted(deps)
        changed = repo.new_object_ids()
        plan = _incremental.affected_plan(edges, changed)
        affected_records = [node for node in plan.affected if node in edges]
        incremental_plan = {
            "changed_objects": len(changed),
            "records_with_inputs": len(edges),
            "records_without_inputs": len(facts) - len(edges),
            "affected_records": len(affected_records),
            "unaffected_records": len(edges) - len(affected_records),
            "must_reverify_records": len(plan.must_reverify),
            "cycles": len(plan.cycles),
            "skipped_records": 0,
            "mode": "report-only",
        }

    ancestor_cache: dict[tuple[str, str], bool] = {}

    def is_ancestor(ancestor: str, descendant: str) -> bool:
        key = (ancestor, descendant)
        if key not in ancestor_cache:
            ancestor_cache[key] = repo.is_ancestor(ancestor, descendant)
        return ancestor_cache[key]

    # Record-state reuse (opt-in with the fact index).  The state key covers
    # every input the classification reads: the record bytes, the resolved
    # observation commit, the pre-work-marker override, candidate(HEAD), the
    # observation's ancestry relative to HEAD and every declared input's
    # verified (oid, sha256) at the observation and at HEAD.  A record whose key
    # matches its stored row is reused; anything doubtful is refused and
    # recomputed (fail closed).
    reuse_enabled = repo.index is not None
    state_plans: dict[str, tuple[str, bool, str]] = {}
    reused_records = 0
    recomputed_records = 0
    unreusable_records = 0
    if reuse_enabled:
        for (relpath, identity, _validation, record_digest, marked), entries in zip(
            facts, normalised
        ):
            resolved = (
                commit_cache.get(identity.observed_at)
                if identity.observed_at is not None
                else None
            )
            ancestor = False
            # A record whose validation consults a commit or content beyond the
            # observation (``supersedes`` ancestry, or inputs hashed at a
            # ``subject_source`` that is also its ``generated_at``) is never
            # reused: those reads are not in the key.
            eligible = not marked and getattr(identity, "raw_supersedes", None) is None
            if (
                identity.subject_source is not None
                and identity.generated_at is not None
                and identity.subject_source == identity.generated_at
            ):
                eligible = False
            inputs: list[list[Any]] = []
            if resolved is not None:
                ancestor = is_ancestor(resolved, head)
                for norm, recorded_digest in entries:
                    if norm is None:
                        eligible = False
                        continue
                    obs_spec = f"{resolved}:{norm}"
                    head_spec = f"{head}:{norm}"
                    obs_sha = repo.verified_digest(obs_spec)
                    head_sha = repo.verified_digest(head_spec)
                    if obs_sha is None or head_sha is None:
                        # Absent, unresolved or uncheckable: never a fact a
                        # cached state may be keyed on.
                        eligible = False
                        continue
                    inputs.append(
                        [
                            norm,
                            recorded_digest,
                            repo.verified_oid(obs_spec),
                            obs_sha,
                            repo.verified_oid(head_spec),
                            head_sha,
                        ]
                    )
            inputs.sort()
            key = _record_state_key(
                path=relpath,
                record_digest=record_digest,
                observed_commit=resolved,
                pre_work_marker=marked,
                candidate=candidate,
                ancestor_of_head=ancestor,
                inputs=inputs,
            )
            state_plans[relpath] = (key, eligible, _inputs_fact_digest(inputs))

    def store_state(relpath: str, record_digest: str, result: FreshnessResult) -> None:
        nonlocal recomputed_records, unreusable_records
        recomputed_records += 1
        if not reuse_enabled:
            return
        key, eligible, inputs_digest = state_plans[relpath]
        if not eligible:
            unreusable_records += 1
            return
        assert repo.index is not None
        observed = (
            commit_cache.get(result.observed_at)
            if result.observed_at is not None
            else None
        )
        try:
            repo.index.put_record_state(
                record_id=relpath,
                state_key=key,
                record_digest=record_digest,
                observed_commit=observed,
                candidate=candidate,
                inputs_digest=inputs_digest,
                classification=result.classification,
                result_json=json.dumps(
                    result.to_json(), sort_keys=True, separators=(",", ":")
                ),
            )
        except (_evidence_index.EvidenceIndexError, OSError) as exc:
            repo._warn_index(exc)

    results: list[FreshnessResult] = []
    for (relpath, identity, validation, record_digest, _marked), entries in zip(
        facts, normalised
    ):
        if reuse_enabled:
            key, eligible, _inputs_digest = state_plans[relpath]
            if eligible and repo.index is not None:
                stored = None
                try:
                    stored = repo.index.record_state(relpath)
                except _evidence_index.EvidenceIndexError as exc:
                    repo._warn_index(exc)
                if (
                    stored is not None
                    and stored.state_key == key
                    and stored.record_digest == record_digest
                ):
                    cached = _freshness_from_state(stored, path=relpath)
                    if cached is not None:
                        results.append(cached)
                        reused_records += 1
                        continue
        reasons: list[str] = list(validation)
        if relpath in pre_work_paths:
            reasons.append("pre-work-marker")
        changed: list[str] = []
        differing: list[Disagreement] = []
        checked = 0
        unverifiable = 0
        recorded = len(identity.input_digests)

        if identity.observed_at is None:
            result = FreshnessResult(
                path=relpath,
                classification="NO_OBSERVATION",
                observed_at=None,
                observed_source_field=identity.observed_source_field,
                observed_commit=None,
                generated_at=identity.generated_at,
                legacy=identity.legacy,
                inputs_recorded=recorded,
                inputs_checked=0,
                inputs_unverifiable=recorded,
                changed_inputs=[],
                differing_inputs=[],
                reasons=reasons,
            )
            results.append(result)
            store_state(relpath, record_digest, result)
            continue

        resolved = commit_cache.get(identity.observed_at)
        if resolved is None:
            if "observed-at-unresolvable" not in reasons:
                reasons.append("observed-at-unresolvable")
            result = FreshnessResult(
                path=relpath,
                classification="INCONSISTENT",
                observed_at=identity.observed_at,
                observed_source_field=identity.observed_source_field,
                observed_commit=None,
                generated_at=identity.generated_at,
                legacy=identity.legacy,
                inputs_recorded=recorded,
                inputs_checked=0,
                inputs_unverifiable=recorded,
                changed_inputs=[],
                differing_inputs=[],
                reasons=reasons,
            )
            results.append(result)
            store_state(relpath, record_digest, result)
            continue

        # Ancestry and the observation's own candidate.  CURRENT requires the
        # candidate at the observation to equal the candidate at HEAD: no
        # build-relevant input changed between them, so an evidence-only ``S``
        # after the candidate stays current.
        ancestor_of_head = is_ancestor(resolved, head)
        observed_candidate = repo.candidate(resolved)

        for norm, digest in entries:
            if norm is None:
                unverifiable += 1
                continue
            at_observation = digests.get(f"{resolved}:{norm}")
            at_head = digests.get(f"{head}:{norm}")
            if at_observation is None:
                if at_head is None:
                    # Not in git at either identity: the tool cannot attest it.
                    unverifiable += 1
                    continue
                differing.append(
                    Disagreement(
                        path=norm,
                        reason="absent-at-observed",
                        recorded=digest,
                        observed=None,
                    )
                )
                continue
            checked += 1
            if at_observation != digest:
                differing.append(
                    Disagreement(
                        path=norm,
                        reason="digest-mismatch-at-observed",
                        recorded=digest,
                        observed=at_observation,
                    )
                )
            elif at_head != digest:
                changed.append(norm)

        if differing:
            classification = "INCONSISTENT"
        elif reasons:
            classification = "INCONSISTENT"
        elif (
            ancestor_of_head
            and candidate is not None
            and observed_candidate == candidate
        ):
            # candidate(observed_at) == candidate(HEAD): no build-relevant
            # input changed between the observation and HEAD.  An evidence-only
            # commit after the candidate therefore does not make it stale.
            classification = "CURRENT"
        elif ancestor_of_head:
            # An ancestor whose build-relevant inputs have moved since the
            # observation (a later candidate, or a build-relevant change).
            classification = "DRIFTED"
        elif recorded == 0 or checked > 0:
            # The observation commit is real but sits on a lineage that is not
            # an ancestor of HEAD.  No recorded input contradicts it
            # (``differing`` is empty) and at least one was verified there (or
            # none is recorded), so lineage is the only divergence: this is a
            # valid observation of another candidate, not an inconsistency.
            classification = "OBSERVED_ON_OTHER_LINEAGE"
        else:
            # Every declared input is absent/unverifiable at ``observed_at``:
            # nothing establishes that the recorded measurement matches the
            # observation, so it is not established as lineage-only.
            classification = "INCONSISTENT"
            reasons.append("inputs-unverifiable-at-observed")

        # A freeze-time generator is emitted per release candidate.  When the
        # observation is otherwise verified but its build-relevant candidate
        # has moved, the state is FREEZE_TIME, not DRIFTED: the record is
        # allowed to be non-current between releases and release admission
        # requires CURRENT.  This conversion never overrides a verification
        # failure: ``differing``/``reasons`` already produced INCONSISTENT, so
        # a digest mismatch or unresolved observation cannot be excused as a
        # freeze-time record.
        if (
            classification == "DRIFTED"
            and is_freeze_time_path(relpath, freeze_prefixes)
        ):
            classification = "FREEZE_TIME"

        result = FreshnessResult(
            path=relpath,
            classification=classification,
            observed_at=identity.observed_at,
            observed_source_field=identity.observed_source_field,
            observed_commit=resolved,
            generated_at=identity.generated_at,
            legacy=identity.legacy,
            inputs_recorded=recorded,
            inputs_checked=checked,
            inputs_unverifiable=unverifiable,
            changed_inputs=sorted(changed),
            differing_inputs=differing,
            reasons=reasons,
            candidate_commit=observed_candidate,
        )
        results.append(result)
        store_state(relpath, record_digest, result)

    counts = _freshness_counts(results)
    vacuous_current = sum(
        1 for r in results
        if r.classification == "CURRENT" and r.inputs_checked == 0
    )
    generated_at_only = sum(
        1 for _relpath, identity, _validation, _digest, _marked in facts
        if identity.observed_at is None and identity.generated_at is not None
    )
    without_commit = sum(
        1
        for _relpath, identity, _validation, _digest, _marked in facts
        if identity.observed_at is None
    )
    freeze_time_results = [
        r for r in results if is_freeze_time_path(r.path, freeze_prefixes)
    ]
    metadata: dict[str, Any] = {
        "head": head,
        "candidate": candidate,
        "tree_clean": repo.is_clean(),
        "records_scanned": scanned,
        "records_with_observation": with_observation,
        "records_without_observation": without_commit,
        "generated_at_without_observed_at": generated_at_only,
        "records_with_checkable_inputs": sum(1 for r in results if r.inputs_checked > 0),
        "vacuous_current": vacuous_current,
        "pre_work_markers": pre_work_marked,
        "classifications": counts,
        "changed_inputs_total": sum(len(r.changed_inputs) for r in results),
        "freeze_time": {
            "policy": FREEZE_TIME_POLICY,
            "prefixes": list(freeze_prefixes),
            "records": len(freeze_time_results),
            "paths": sorted(r.path for r in freeze_time_results),
            "not_current": sorted(
                r.path for r in freeze_time_results
                if r.classification != "CURRENT"
            ),
        },
        "query": "freshness",
    }
    if incremental_plan is not None:
        metadata["incremental_plan"] = incremental_plan
    if reuse_enabled and repo.index is not None:
        metadata["incremental_reuse"] = {
            "records_reused": reused_records,
            "records_recomputed": recomputed_records,
            "records_unreusable": unreusable_records,
        }
    return results, metadata


def _print_freshness(
    results: list[FreshnessResult], metadata: dict[str, Any], *, listing: bool = False
) -> dict[str, int]:
    counts = metadata["classifications"]
    print(
        f"FRESHNESS HEAD {metadata['head']}  "
        f"tree={'clean' if metadata['tree_clean'] else 'dirty'}"
    )
    print(
        "candidate (newest build-relevant commit at or before HEAD): "
        f"{metadata['candidate'] or 'none'}"
    )
    print(f"records scanned: {metadata['records_scanned']}")
    print(f"records with an observation: {metadata['records_with_observation']}")
    if metadata.get("pre_work_markers"):
        print(
            f"pre-work markers (NO_OBSERVATION, not observations): "
            f"{metadata['pre_work_markers']}"
        )
    print(
        f"  of which declare no commit: {metadata['records_without_observation']} "
        f"(generated_at only: {metadata['generated_at_without_observed_at']})"
    )
    print(
        "classifications: "
        + ", ".join(f"{name}={counts.get(name, 0)}" for name in FRESHNESS_CLASSES)
    )
    freeze = metadata.get("freeze_time") or {}
    if freeze.get("records"):
        by_path = {r.path: r.classification for r in results}
        print(
            f"freeze-time records ({freeze.get('policy')}): "
            f"{freeze['records']} declared, not CURRENT: "
            f"{len(freeze.get('not_current', []))}"
        )
        for path in freeze.get("paths", []):
            print(f"  {by_path.get(path, 'UNKNOWN'):14s} {path}")
    index_stats = metadata.get("incremental_index")
    if index_stats:
        print(
            "incremental index: "
            f"blobs hashed={index_stats['blobs_hashed']} "
            f"hits={index_stats['index_hits']} "
            f"misses={index_stats['index_misses']} "
            f"facts={index_stats['object_facts']} "
            f"errors={index_stats['index_errors']}"
        )
        if "records_reused" in index_stats:
            print(
                "incremental reuse: "
                f"records_reused={index_stats['records_reused']} "
                f"records_recomputed={index_stats['records_recomputed']} "
                f"records_unreusable={index_stats['records_unreusable']} "
                f"states={index_stats['record_states']}"
            )
        print(
            "incremental merkle: "
            f"root={index_stats.get('merkle_root')} "
            f"leaves={index_stats['object_facts']} "
            f"domain={index_stats.get('merkle_domain')}"
        )
    plan = metadata.get("incremental_plan")
    if plan:
        print(
            "incremental plan: "
            f"changed_objects={plan['changed_objects']} "
            f"affected_records={plan['affected_records']} "
            f"unaffected_records={plan['unaffected_records']} "
            f"skipped={plan['skipped_records']} ({plan['mode']})"
        )
    if metadata["vacuous_current"]:
        print(
            f"  CURRENT without checkable inputs: {metadata['vacuous_current']} "
            "(observed at HEAD but nothing measured to verify)"
        )
    drifted = [r for r in results if r.classification == "DRIFTED"]
    if drifted:
        changed = sum(1 for r in drifted if r.changed_inputs)
        print(f"DRIFTED records with changed inputs: {changed}/{len(drifted)}")
    inconsistent = [r for r in results if r.classification == "INCONSISTENT"]
    if inconsistent:
        print("first INCONSISTENT:")
        for result in inconsistent[:10]:
            detail = result.reasons[0] if result.reasons else (
                f"{result.differing_inputs[0].path} ({result.differing_inputs[0].reason})"
                if result.differing_inputs else "unspecified"
            )
            print(
                f"  {result.path} | observed_at={str(result.observed_at)[:9]} "
                f"| {detail}"
            )
        if len(inconsistent) > 10:
            print(f"  ... and {len(inconsistent) - 10} more")
    if listing:
        print("records:")
        for result in sorted(results, key=lambda r: r.path):
            changed = (
                " changed=" + ",".join(result.changed_inputs[:3])
                if result.changed_inputs else ""
            )
            marker = (
                " pre-work-marker"
                if "pre-work-marker" in result.reasons else ""
            )
            candidate_short = (
                str(result.candidate_commit)[:9]
                if result.candidate_commit else "none"
            )
            print(
                f"  {result.classification:14s} {result.path} "
                f"[observed_at={str(result.observed_at)[:9]}"
                f" via {result.observed_source_field}"
                f" candidate={candidate_short}]{changed}{marker}"
            )
    return counts


def _print_summary(results: list[RecordResult], metadata: dict[str, Any]) -> dict[str, int]:
    counts = summarise(results)
    print(
        f"HEAD {metadata['head']}  tree={'clean' if metadata['tree_clean'] else 'dirty'}"
        f"  identity={metadata.get('identity', 'base')}"
    )
    print(f"records scanned: {metadata['records_scanned']}")
    print(f"records with a declared identity: {len(results)}")
    fields = metadata["identity_fields"]
    if fields:
        print("identity fields in use: " + ", ".join(f"{k}={v}" for k, v in fields.items()))
    else:
        print("identity fields in use: none")
    producer = metadata["producer_constants"]
    print("producer constants: " + ", ".join(f"{k}={v}" for k, v in producer.items()))
    print("classifications: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    predates = [r for r in results if r.classification == "base-predates-record"]
    if predates:
        print(
            f"base-predates-record ({len(predates)}): declared base is a pre-work "
            "HEAD marker for these records (they did not exist there), so they "
            "are excluded from inconsistent-at-base"
        )
        for result in predates[:20]:
            first = result.first_added[:9] if result.first_added else "unknown"
            print(
                f"  {result.path} | base={result.declared_base[:9]} "
                f"first_added={first}"
            )
        if len(predates) > 20:
            print(f"  ... and {len(predates) - 20} more")
    inconsistent = [r for r in results if r.classification == "inconsistent-at-base"]
    if inconsistent:
        print("first inconsistent-at-base:")
        for result in inconsistent[:10]:
            first = result.disagreements[0]
            print(
                f"  {result.path} | field={result.identity_field} "
                f"base={result.declared_base[:9]} | {first.path} ({first.reason})"
            )
    conflict = [r for r in results if r.conflicting_fields]
    if conflict:
        print(f"identity fields disagree within {len(conflict)} record(s)")
    return counts


def _write_receipt(
    path: str,
    results: list[RecordResult],
    metadata: dict[str, Any],
    counts: dict[str, int],
) -> None:
    payload = {
        "schema": SCHEMA,
        "item": ITEM,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "head": metadata["head"],
        "identity": metadata.get("identity", "base"),
        "tree_clean": metadata["tree_clean"],
        "scope": SCOPE,
        "identity_fields": metadata["identity_fields"],
        "producer_constants": metadata["producer_constants"],
        "other_commit_fields_observed": metadata["other_commit_fields_observed"],
        "records_scanned": metadata["records_scanned"],
        "records_with_identity": len(results),
        "classifications": counts,
        "inconsistent_at_base": [
            r.path for r in results if r.classification == "inconsistent-at-base"
        ],
        "base_predates_record": [
            r.path for r in results if r.classification == "base-predates-record"
        ],
        "records": [r.to_json() for r in results],
        "does_not_establish": [
            "that a drifted-at-head record should be re-pinned; drift is expected "
            "when HEAD is not the declared base",
            "that a base-predates-record record reproduces anywhere; for it the "
            "declared base is a pre-work marker, so its identity is unverified",
            "which identity the evidence is supposed to describe; the base-vs-"
            "single-identity question is undecided",
        ],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _negative_control_identity() -> tuple[bool, str]:
    """Prove the pre-dates gate does not hide a genuine defect.

    Builds a throwaway git repository whose records declare the same base:
    one record existed at that base and records a wrong digest (must stay
    ``inconsistent-at-base`` and fail ``--check``), and one was added after the
    base (must classify ``base-predates-record`` and pass ``--check``).
    """
    wrong = hashlib.sha256(b"not the base content").hexdigest()

    def git(cwd: str, *args: str) -> str:
        proc = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, check=False
        )
        if proc.returncode != 0:
            raise ToolError(
                f"negative control git {args[0]} failed: "
                + proc.stderr.decode("utf-8", "replace").strip()
            )
        return proc.stdout.decode().strip()

    with tempfile.TemporaryDirectory(prefix="evidence-currency-nc-") as tmp:
        os.makedirs(os.path.join(tmp, "evidence", "demo"), exist_ok=True)
        with open(os.path.join(tmp, "data.txt"), "wb") as handle:
            handle.write(b"original\n")
        # Commit A: data.txt plus a record that already exists at this base.  A
        # placeholder base is filled in by commit B, after A's hash is known.
        placeholder = {
            "sourceIdentity": {"baseCommit": "0" * 40},
            "files": [{"path": "data.txt", "sha256": wrong}],
        }
        with open(os.path.join(tmp, "evidence", "demo", "record.json"), "w") as handle:
            json.dump(placeholder, handle)
        git(tmp, "init", "-q")
        git(tmp, "config", "user.email", "negative-control@example.invalid")
        git(tmp, "config", "user.name", "negative control")
        git(tmp, "add", "-A")
        git(tmp, "commit", "-q", "-m", "base")
        base = git(tmp, "rev-parse", "HEAD")

        def write_record(name: str, declared: str) -> None:
            with open(os.path.join(tmp, "evidence", "demo", name), "w") as handle:
                json.dump(
                    {
                        "sourceIdentity": {"baseCommit": declared},
                        "files": [{"path": "data.txt", "sha256": wrong}],
                    },
                    handle,
                )

        # Commit B: bind record.json to A, and add late.json after A.
        write_record("record.json", base)
        write_record("late.json", base)
        git(tmp, "add", "-A")
        git(tmp, "commit", "-q", "-m", "records")
        with contextlib.redirect_stdout(io.StringIO()):
            _repo, results, _meta = classify(tmp)
            counts_b = summarise(results)
            check_b = main(["--root", tmp, "--check"])
        ok_b = (
            counts_b.get("inconsistent-at-base") == 1
            and counts_b.get("base-predates-record") == 1
            and check_b == 1
        )

        # Commit C: drop the genuine defect; only the predates record remains.
        git(tmp, "rm", "-q", "evidence/demo/record.json")
        git(tmp, "commit", "-q", "-m", "drop the defective record")
        with contextlib.redirect_stdout(io.StringIO()):
            _repo, results, _meta = classify(tmp)
            counts_c = summarise(results)
            check_c = main(["--root", tmp, "--check"])
        ok_c = (
            counts_c.get("inconsistent-at-base") == 0
            and counts_c.get("base-predates-record") == 1
            and check_c == 0
        )

    detail = (
        "identity control: existed-at-base defect -> inconsistent-at-base, "
        f"--check {check_b}; post-base record -> base-predates-record, "
        f"--check {check_c}"
    )
    return ok_b and ok_c, detail


def _negative_control_introducing() -> tuple[bool, str]:
    """Prove ``--identity=introducing`` checks the introducing commit.

    Builds a throwaway git repository where two records declare the same
    pre-work base at which neither exists.  The first records the digest of the
    file as introduced and must not classify ``inconsistent-at-base``; the
    second records a wrong digest and must.  Under the default ``base`` mode
    both are ``base-predates-record``, so the control also proves the two modes
    actually differ rather than passing for the same reason.
    """
    good = hashlib.sha256(b"original\n").hexdigest()
    wrong = hashlib.sha256(b"not the file content").hexdigest()

    def git(cwd: str, *args: str) -> str:
        proc = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, check=False
        )
        if proc.returncode != 0:
            raise ToolError(
                f"introducing control git {args[0]} failed: "
                + proc.stderr.decode("utf-8", "replace").strip()
            )
        return proc.stdout.decode().strip()

    with tempfile.TemporaryDirectory(prefix="evidence-currency-intro-nc-") as tmp:
        os.makedirs(os.path.join(tmp, "evidence", "demo"), exist_ok=True)
        with open(os.path.join(tmp, "data.txt"), "wb") as handle:
            handle.write(b"original\n")
        git(tmp, "init", "-q")
        git(tmp, "config", "user.email", "negative-control@example.invalid")
        git(tmp, "config", "user.name", "negative control")
        git(tmp, "add", "-A")
        git(tmp, "commit", "-q", "-m", "base")
        base = git(tmp, "rev-parse", "HEAD")

        def write_record(name: str, digest: str) -> None:
            with open(os.path.join(tmp, "evidence", "demo", name), "w") as handle:
                json.dump(
                    {
                        "sourceIdentity": {"baseCommit": base},
                        "files": [{"path": "data.txt", "sha256": digest}],
                    },
                    handle,
                )

        # Both records are added after the base, so the default mode calls both
        # base-predates-record.  good.json agrees with data.txt at its own
        # introducing commit; bad.json does not.
        write_record("good.json", good)
        write_record("bad.json", wrong)
        git(tmp, "add", "-A")
        git(tmp, "commit", "-q", "-m", "records")

        with contextlib.redirect_stdout(io.StringIO()):
            _repo, intro_results, _meta = classify(tmp, identity="introducing")
            intro_counts = summarise(intro_results)
            _repo, base_results, _meta = classify(tmp)
            base_counts = summarise(base_results)

        intro_by_path = {r.path: r.classification for r in intro_results}
        good_class = intro_by_path.get("evidence/demo/good.json")
        good_ok = good_class is not None and good_class != "inconsistent-at-base"
        bad_ok = intro_by_path.get("evidence/demo/bad.json") == "inconsistent-at-base"
        base_ok = (
            base_counts.get("base-predates-record") == 2
            and base_counts.get("inconsistent-at-base") == 0
        )
        ok = (
            intro_counts.get("inconsistent-at-base") == 1
            and good_ok
            and bad_ok
            and base_ok
        )

    detail = (
        "introducing control: agreeing record -> "
        f"{good_class}, wrong-digest record -> "
        f"inconsistent-at-base (count {intro_counts.get('inconsistent-at-base')}); "
        f"default base mode base-predates-record={base_counts.get('base-predates-record')}"
    )
    return ok, detail


def negative_control(root: str, identity: str = "base") -> int:
    """Perturb one recorded digest in memory and confirm it is detected."""
    repo, results, _metadata = classify(root, identity)
    candidate = next(
        (
            r for r in results
            if r.classification in ("current-at-base", "drifted-at-head")
            and r.digests_verified_at_base > 0
        ),
        None,
    )
    if candidate is None:
        print("negative control: no verifiable record found; cannot run", file=sys.stderr)
        return 2

    record = _load_json(root, candidate.path)
    if not isinstance(record, dict):
        print("negative control: selected record is not a JSON object", file=sys.stderr)
        return 2

    perturbed = json.loads(json.dumps(record))
    declarations = _identity_declarations(perturbed)
    chosen = _base_of(declarations)
    assert chosen is not None
    field, declared = chosen
    if identity == "introducing":
        resolved = repo.first_added(candidate.path)
    else:
        resolved = repo.rev_parse(declared)
    if resolved is None:
        print("negative control: identity commit does not resolve", file=sys.stderr)
        return 2

    base_paths = repo.tree_paths(resolved)
    target: str | None = None
    before: str | None = None
    for node in _walk_json(perturbed):
        path = node.get("path")
        recorded = node.get(DIGEST_KEY)
        norm = _normalise_path(path) if isinstance(path, str) else None
        if norm is None or norm not in base_paths:
            continue
        if not (isinstance(recorded, str) and SHA256_RE.match(recorded)):
            continue
        observed = repo.batch_sha256([f"{resolved}:{norm}"]).get(f"{resolved}:{norm}")
        if observed == recorded:
            node[DIGEST_KEY] = ("0" if recorded[0] != "0" else "1") + recorded[1:]
            target = norm
            before = recorded
            break
    if target is None or before is None:
        print("negative control: could not find a matching digest to perturb", file=sys.stderr)
        return 2

    perturbed_value = None
    for node in _walk_json(perturbed):
        path = node.get("path")
        if isinstance(path, str) and _normalise_path(path) == target:
            value = node.get(DIGEST_KEY)
            if isinstance(value, str) and value != before:
                perturbed_value = value
                break
    observed = repo.batch_sha256([f"{resolved}:{target}"]).get(f"{resolved}:{target}")
    detected = (
        perturbed_value is not None
        and observed is not None
        and observed != perturbed_value
    )
    classification = "inconsistent-at-base" if detected else "undetected"
    print(f"negative control: perturbed {candidate.path} digest for {target!r}")
    print(f"negative control: identity field={field} base={declared[:9]}")
    print(f"negative control: classification={classification}")
    print(f"negative control: check_would_fail={detected}")
    if detected:
        identity_ok, detail = _negative_control_identity()
        intro_ok, intro_detail = _negative_control_introducing()
        print(f"negative control: {detail}")
        print(f"negative control: identity_check_ok={identity_ok}")
        print(f"negative control: {intro_detail}")
        print(f"negative control: introducing_check_ok={intro_ok}")
        if identity_ok and intro_ok:
            print("NEGATIVE-CONTROL: PASS")
            return 0
        print("NEGATIVE-CONTROL: FAIL (identity control did not hold)")
        return 1
    print("NEGATIVE-CONTROL: FAIL (perturbation not detected)")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=None, help="repository root (default: cwd)")
    parser.add_argument(
        "--identity", choices=("base", "introducing"), default="base",
        help="identity a record is checked against: the commit it declares "
             "(base, default) or the commit that first added it (introducing)")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 only if a record that existed at its base "
                             "fails to reproduce (inconsistent-at-base)")
    parser.add_argument("--list", action="store_true",
                        help="list every record with identity and classification")
    parser.add_argument("--receipt", metavar="PATH",
                        help="write a JSON receipt of the classification")
    parser.add_argument("--negative-control", action="store_true",
                        help="perturb one recorded digest and confirm detection")
    parser.add_argument("--freshness", action="store_true",
                        help="read-only query: classify each record as CURRENT, "
                             "DRIFTED, NO_OBSERVATION or INCONSISTENT; writes "
                             "nothing and never re-pins a record")
    parser.add_argument("--incremental-index", metavar="PATH", default=None,
                        help="optional SQLite fact cache used by --freshness to "
                             "avoid rehashing unchanged blobs; the cache file is "
                             "the only write and classification is unchanged")
    args = parser.parse_args(argv)

    root = os.path.abspath(args.root or os.getcwd())
    if args.incremental_index is not None and not args.freshness:
        print(
            "evidence_currency: --incremental-index is only used with --freshness",
            file=sys.stderr,
        )
        return 2
    if args.freshness:
        if args.receipt:
            print(
                "evidence_currency: --freshness is a read-only query and will not "
                "write --receipt; choose one",
                file=sys.stderr,
            )
            return 2
        try:
            fresh_results, fresh_metadata = freshness_report(
                root, index_path=args.incremental_index
            )
        except ToolError as exc:
            print(f"evidence_currency: cannot run: {exc}", file=sys.stderr)
            return 2
        _print_freshness(fresh_results, fresh_metadata, listing=args.list)
        return 0

    try:
        if args.negative_control:
            return negative_control(root, args.identity)
        repo, results, metadata = classify(root, args.identity)
    except ToolError as exc:
        print(f"evidence_currency: cannot run: {exc}", file=sys.stderr)
        return 2

    counts = _print_summary(results, metadata)

    if args.list:
        print("records:")
        for result in sorted(results, key=lambda r: r.path):
            first = result.disagreements[0] if result.disagreements else None
            detail = f" | {first.path} ({first.reason})" if first else ""
            print(
                f"  {result.classification:20s} {result.path} "
                f"[{result.identity_field}={result.declared_base[:9]}]{detail}"
            )

    if args.receipt:
        try:
            _write_receipt(args.receipt, results, metadata, counts)
        except OSError as exc:
            print(f"evidence_currency: cannot write receipt: {exc}", file=sys.stderr)
            return 2
        print(f"receipt: {args.receipt}")

    if args.check:
        unresolvable = counts.get("unresolvable-base", 0)
        if unresolvable:
            print(f"CHECK: CANNOT-RUN ({unresolvable} declared base(s) do not resolve)")
            return 2
        if counts.get("inconsistent-at-base", 0):
            print(f"CHECK: FAIL ({counts['inconsistent-at-base']} inconsistent-at-base)")
            return 1
        print("CHECK: PASS (no inconsistent-at-base; drift at HEAD is not a failure)")
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
