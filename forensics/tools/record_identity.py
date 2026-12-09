#!/usr/bin/env python3
"""record_identity.py -- canonical identity for evidence observation records.

This module implements the *tooling* half of Option D/B in
``forensics/EVIDENCE-MODEL.md``.  A record is an immutable observation: it is
identified by the measurement it describes, not by the moment its JSON file was
last rewritten.  Two quantities are therefore kept apart and never substituted:

``observed_at``
    the commit of the *measurement* -- the source identity whose bytes were
    actually read.
``generated_at``
    the commit (or date) at which the record *file* was written or regenerated.

Regenerating a record must never make an old measurement contemporary.  Under
this model a regeneration is a **new observation object**; the old observation
is retained and any reference to it is a backward ``supersedes`` edge.

Identity fields
---------------
``subject_source``
    commit whose measured bytes were observed.
``subject_artifact``
    optional sha256 of the measured binary/archive.
``observed_at``
    commit of the measurement.
``generated_at``
    commit/date at which the record file was written.
``producer_digest``
    sha256 of the tool that produced the record.
``input_digests``
    mapping of measured input path -> sha256.
``supersedes``
    a **backward** reference to the content address of a *prior* record, never to
    this record itself and never to a later one.

The content address :func:`identity_key` is computed over the immutable
observation fields only.  ``generated_at`` is deliberately excluded, so
re-emitting identical metadata under a new generation time does not change the
identity of the observation.

Backward compatibility
----------------------
Existing records do not yet carry these fields.  :func:`read_identity` maps the
legacy ``baseCommit`` / ``identity.baseCommit`` (and the other commit fields
already understood by ``evidence_currency.py``) onto ``observed_at``.  It never
invents an ``observed_at``: a record with no commit declaration is reported as
:data:`NO_OBSERVATION` rather than being treated as current.  ``input_digests``
are derived from the record's ``{path, sha256}`` descriptors when the explicit
field is absent.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

try:  # pragma: no cover - the two arms are exercised by different runners
    from . import git_blob_stream as _git_blob_stream
except (ImportError, ValueError):  # pragma: no cover
    import git_blob_stream as _git_blob_stream  # type: ignore[no-redef]

SCHEMA = "record-identity/1"

# A record with no observation time.  Never rendered as current.
NO_OBSERVATION = "NO_OBSERVATION"

COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

#: Keys whose value is a *historical* snapshot, not a declared input.  A record
#: that preserves a superseded population (``superseded``), the old and new
#: bodies of a correction (``oldValue``/``newValue``), or an event ``history``
#: records the same artifact at several revisions.  Those descriptors describe
#: what changed, not what the observation depended on; walking them as
#: simultaneous inputs turns a faithful history into a false
#: ``input-digest-conflict``.
HISTORICAL_CONTAINER_KEYS: frozenset[str] = frozenset(
    {"history", "superseded", "oldValue", "newValue"}
)

# Backward-compatible aliases for ``observed_at``, highest precedence first.
# The legacy corpus declares the commit a record describes through these fields.
OBSERVED_AT_FIELDS: tuple[str, ...] = (
    "observed_at",
    "sourceIdentity.baseCommit",
    "identity.baseCommit",
    "baseCommit",
    "base_commit",
    "source_commit",
    "candidate_commit",
    "candidate.commit",
    "recorded_at_commit",
)

# Aliases for ``generated_at``: when the record file was written.  Unlike
# ``observed_at`` these may be ISO dates rather than commits in older records.
GENERATED_AT_FIELDS: tuple[str, ...] = (
    "generated_at",
    "generatedAt",
    "generated_utc",
)

# Aliases for ``subject_source``.
SUBJECT_SOURCE_FIELDS: tuple[str, ...] = (
    "subject_source",
    "identity.subject_source",
    "source_head",
    "identity.source_head",
)

# Aliases for ``producer_digest``.
PRODUCER_DIGEST_FIELDS: tuple[str, ...] = (
    "producer_digest",
    "producer.sha256",
    "instrument_sha256",
)

SUPERSEDES_DIGEST_KEYS: tuple[str, ...] = (
    "sha256",
    "digest",
    "previousDigest",
    "previous_digest",
    "prior_sha256",
    "previous_sha256",
)

SUPERSEDES_TIME_KEYS: tuple[str, ...] = (
    "generated_at",
    "observed_at",
    "recordedAt",
    "recorded_at",
)

# Rejection reason codes produced by :func:`validate`.
REJECT_GENERATED_AS_OBSERVED = "generated-at-substitutes-for-observed-at"
REJECT_SUPERSEDES_SELF = "supersedes-self-reference"
REJECT_SUPERSEDES_FORWARD = "supersedes-forward-reference"
REJECT_SUBJECT_SOURCE_GENERATED = "subject-source-equals-generated-at-but-inputs-differ"
REJECT_INPUT_CONFLICT = "input-digest-conflict"

FIELDS: tuple[str, ...] = (
    "subject_source",
    "subject_artifact",
    "observed_at",
    "generated_at",
    "producer_digest",
    "input_digests",
    "supersedes",
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _dig(node: Any, dotted: str) -> Any:
    """Return ``node[a][b]`` for ``dotted == "a.b"``, or ``None``."""
    current = node
    for part in dotted.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _commit_like(value: Any) -> bool:
    return isinstance(value, str) and bool(COMMIT_RE.match(value))


def _first_commit(node: Mapping[str, Any], fields: Sequence[str]) -> tuple[str | None, str | None]:
    for dotted in fields:
        value = _dig(node, dotted)
        if _commit_like(value):
            return dotted, value
    return None, None


def _first_string(node: Mapping[str, Any], fields: Sequence[str]) -> str | None:
    for dotted in fields:
        value = _dig(node, dotted)
        if isinstance(value, str) and value:
            return value
    return None


def _walk_json(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk_json(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk_json(value)


def _derive_input_digests(node: Mapping[str, Any]) -> tuple[dict[str, str], tuple[str, ...]]:
    """Collect *declared* ``{path, sha256}`` descriptors; first-wins.

    Subtrees under :data:`HISTORICAL_CONTAINER_KEYS` are skipped: a descriptor
    inside ``history``/``superseded``/``oldValue``/``newValue`` is a preserved
    revision, not an input the observation depended on.  This keeps a record
    that faithfully preserves its own corrections from being flattened into
    simultaneous, self-contradictory inputs.

    Returns the mapping and the paths that carried more than one distinct
    digest *among the declared inputs* -- a record that genuinely contradicts
    itself about the same input.  A conflict outside a historical container is
    still reported; the exclusion cannot hide a real duplicate.
    """
    chosen: dict[str, str] = {}
    seen: dict[str, set[str]] = {}

    def collect(value: Any) -> None:
        if isinstance(value, dict):
            path = value.get("path")
            digest = value.get("sha256")
            if (
                isinstance(path, str)
                and isinstance(digest, str)
                and SHA256_RE.match(digest)
            ):
                seen.setdefault(path, set()).add(digest)
                chosen.setdefault(path, digest)
            for key, child in value.items():
                if key not in HISTORICAL_CONTAINER_KEYS:
                    collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)

    collect(node)
    conflicts = tuple(sorted(p for p, values in seen.items() if len(values) > 1))
    return chosen, conflicts


def _supersedes_digest(value: Any) -> str | None:
    if isinstance(value, str) and SHA256_RE.match(value):
        return value
    if isinstance(value, dict):
        for key in SUPERSEDES_DIGEST_KEYS:
            candidate = value.get(key)
            if isinstance(candidate, str) and SHA256_RE.match(candidate):
                return candidate
    return None


def _supersedes_time(value: Any) -> str | None:
    if isinstance(value, dict):
        for key in SUPERSEDES_TIME_KEYS:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate:
                return candidate
    return None


# ---------------------------------------------------------------------------
# The identity object
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RecordIdentity:
    """The normalised identity of one record.

    ``observed_source_field`` records which field supplied ``observed_at`` so a
    reader can tell an explicit observation from a mapped legacy field.
    ``legacy`` is true when ``observed_at`` came from a legacy alias.
    """

    subject_source: str | None
    subject_artifact: str | None
    observed_at: str | None
    generated_at: str | None
    producer_digest: str | None
    input_digests: dict[str, str]
    supersedes: str | None
    observed_source_field: str | None = None
    legacy: bool = False
    input_conflicts: tuple[str, ...] = ()
    raw_supersedes: Any = None

    @property
    def has_observation(self) -> bool:
        return self.observed_at is not None

    @property
    def status(self) -> str:
        return NO_OBSERVATION if self.observed_at is None else "OBSERVED"

    def observation_fields(self) -> dict[str, Any]:
        """The immutable fields that define the observation's content address."""
        return {
            "subject_source": self.subject_source,
            "subject_artifact": self.subject_artifact,
            "observed_at": self.observed_at,
            "producer_digest": self.producer_digest,
            "input_digests": dict(sorted(self.input_digests.items())),
            "supersedes": self.supersedes,
        }

    def as_dict(self, *, include_generated: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "subject_source": self.subject_source,
            "subject_artifact": self.subject_artifact,
            "observed_at": self.observed_at,
            "producer_digest": self.producer_digest,
            "input_digests": dict(sorted(self.input_digests.items())),
            "supersedes": self.supersedes,
            "observed_source_field": self.observed_source_field,
            "legacy": self.legacy,
            "input_conflicts": list(self.input_conflicts),
        }
        if include_generated:
            payload["generated_at"] = self.generated_at
        return payload


def read_identity(record: Mapping[str, Any]) -> RecordIdentity:
    """Read a record into :class:`RecordIdentity`, mapping legacy fields.

    ``observed_at`` is taken from ``observed_at`` or the legacy commit aliases
    and is **never** synthesised from ``generated_at``.  A record with no
    observation field yields ``observed_at is None`` (``NO_OBSERVATION``).
    """
    observed_field, observed_at = _first_commit(record, OBSERVED_AT_FIELDS)
    legacy = observed_field is not None and observed_field != "observed_at"

    subject_field, subject_source = _first_commit(record, SUBJECT_SOURCE_FIELDS)
    if subject_source is None and observed_field is not None:
        # A legacy record's declared commit is also its subject source unless it
        # states a separate source head.
        subject_source = observed_at

    explicit_inputs = record.get("input_digests")
    if not isinstance(explicit_inputs, dict):
        explicit_inputs = _dig(record, "identity.input_digests")
    if isinstance(explicit_inputs, dict):
        input_digests = {
            path: digest
            for path, digest in explicit_inputs.items()
            if isinstance(path, str) and isinstance(digest, str) and SHA256_RE.match(digest)
        }
        input_conflicts: tuple[str, ...] = ()
    else:
        input_digests, input_conflicts = _derive_input_digests(record)

    raw = record.get("supersedes")
    return RecordIdentity(
        subject_source=subject_source,
        subject_artifact=_first_string(
            record,
            ("subject_artifact", "identity.subject_artifact", "artifact_sha256"),
        ),
        observed_at=observed_at,
        generated_at=_first_string(record, GENERATED_AT_FIELDS),
        producer_digest=_first_string(record, PRODUCER_DIGEST_FIELDS),
        input_digests=input_digests,
        supersedes=_supersedes_digest(raw),
        observed_source_field=observed_field,
        legacy=legacy,
        input_conflicts=input_conflicts,
        raw_supersedes=raw,
    )


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def identity_key(record: Mapping[str, Any] | RecordIdentity) -> str:
    """Return the content address of the observation, excluding ``generated_at``.

    Regenerating metadata therefore yields the same key; a new measurement (a
    different ``observed_at`` or different input digests) yields a new one.
    """
    identity = record if isinstance(record, RecordIdentity) else read_identity(record)
    payload = {"schema": SCHEMA}
    payload.update(identity.observation_fields())
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def canonical_record_digest(record: Mapping[str, Any]) -> str:
    """sha256 of the record's canonical JSON bytes (its file-content address)."""
    return hashlib.sha256(_canonical_bytes(record)).hexdigest()


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _git_bytes(root: Path | str, *args: str, data: bytes | None = None) -> bytes | None:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(root),
            input=data,
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _rev_parse(root: Path | str, rev: str) -> str | None:
    out = _git_bytes(root, "rev-parse", "--verify", f"{rev}^{{commit}}")
    if out is None:
        return None
    commit = out.decode("utf-8", "replace").strip()
    return commit if COMMIT_RE.match(commit) else None


def _blob_digests(root: Path | str, commit: str, paths: Sequence[str]) -> dict[str, str | None]:
    """sha256 of ``commit:path`` for each path, via one ``git cat-file --batch``.

    The conversation is consumed one object at a time through
    :class:`git_blob_stream.GitBlobStream`, so peak memory tracks the largest
    object rather than the whole output.  The return shape and the failure
    semantics of the buffered helper this replaces are unchanged: duplicates are
    hashed once in first-seen order; a missing object maps to ``None``; any
    object type is hashed (``<rev>:<dir>`` resolves to a tree); and a failed or
    desynchronised git child maps every path to ``None``.  The caller treats
    ``None`` as *unprovable*, never as matching, so every failure arm stays
    fail-closed.  The child is reaped by the context manager.
    """
    unique = list(dict.fromkeys(paths))
    if not unique:
        return {}
    result: dict[str, str | None] = {path: None for path in unique}
    try:
        with _git_blob_stream.GitBlobStream(root) as stream:
            for path in unique:
                try:
                    result[path] = stream.sha256_object(f"{commit}:{path}").digest
                except _git_blob_stream.MissingBlob:
                    result[path] = None
    except _git_blob_stream.GitError:
        return {path: None for path in unique}
    return result


def _inputs_differ_from_commit(
    root: Path | str, commit: str, input_digests: Mapping[str, str]
) -> bool:
    resolved = _rev_parse(root, commit)
    if resolved is None:
        return False  # cannot prove a difference; do not fabricate a rejection
    observed = _blob_digests(root, resolved, list(input_digests))
    return any(observed.get(path) != digest for path, digest in input_digests.items())


def _is_ancestor(root: Path | str, ancestor: str, descendant: str) -> bool:
    try:
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", ancestor, descendant],
            cwd=str(root),
            capture_output=True,
            check=False,
        )
    except OSError:
        return False
    return proc.returncode == 0


def validate(
    record: Mapping[str, Any],
    *,
    own_digest: str | None = None,
    root: Path | str | None = None,
) -> list[str]:
    """Return the reasons ``record`` is not a valid observation; empty is valid.

    Rules (each produces a :data:`REJECT_*` code):

    * ``generated_at`` must not stand in for ``observed_at``: a record with a
      generation time but no observation time is rejected.
    * ``supersedes`` must be a backward reference: naming this record's own
      digest (``own_digest`` or an embedded ``record_digest``) is a self
      reference, and naming a record with a *later* timestamp is a forward
      reference.
    * when ``subject_source == generated_at`` and the record's measured inputs
      do **not** match that commit, the record claims an observation it did not
      make.  This check needs ``root``; without it the rule is unverified.
    """
    identity = read_identity(record)
    reasons: list[str] = []

    if identity.observed_at is None and identity.generated_at is not None:
        reasons.append(REJECT_GENERATED_AS_OBSERVED)

    if identity.input_conflicts:
        reasons.append(REJECT_INPUT_CONFLICT)

    if identity.supersedes is not None:
        own = own_digest or _first_string(record, ("record_digest",))
        if own is not None and identity.supersedes == own:
            reasons.append(REJECT_SUPERSEDES_SELF)
        else:
            superseded_at = _supersedes_time(identity.raw_supersedes)
            ours_at = identity.generated_at or identity.observed_at
            if superseded_at is not None and ours_at is not None and superseded_at > ours_at:
                reasons.append(REJECT_SUPERSEDES_FORWARD)
            elif root is not None:
                superseded_commit = _first_string(
                    identity.raw_supersedes, ("commit", "observed_at", "generated_at")
                ) if isinstance(identity.raw_supersedes, dict) else None
                if (
                    superseded_commit is not None
                    and _commit_like(superseded_commit)
                    and ours_at is not None
                    and _commit_like(ours_at)
                ):
                    ours = _rev_parse(root, ours_at)
                    theirs = _rev_parse(root, superseded_commit)
                    if ours and theirs and _is_ancestor(root, ours, theirs) and ours != theirs:
                        reasons.append(REJECT_SUPERSEDES_FORWARD)

    if (
        root is not None
        and identity.subject_source is not None
        and identity.generated_at is not None
        and identity.subject_source == identity.generated_at
        and _inputs_differ_from_commit(root, identity.subject_source, identity.input_digests)
    ):
        reasons.append(REJECT_SUBJECT_SOURCE_GENERATED)

    return reasons


def is_valid(
    record: Mapping[str, Any], *, own_digest: str | None = None, root: Path | str | None = None
) -> bool:
    return not validate(record, own_digest=own_digest, root=root)
