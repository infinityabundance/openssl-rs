#!/usr/bin/env python3
"""pre_work_markers.py -- the explicit pre-work-marker registry.

A **pre-work marker** is a commit that a record names as its base but that the
record itself did not exist at: the bytes were measured elsewhere.  The verdict
and its remediation are recorded in
``forensics/EVIDENCE-MIGRATION-PREFLIGHT.md`` §2 (the A12/A21 decision) and
applied here to the five pins whose producer and record are absent at the
declared base.

The remediation is **``NO_OBSERVATION``**: the declared base is not stamped as
``observed_at`` and is never rendered as a write identity.  The record is *not*
rewritten.  ``generated_at`` is added only when a unique commit satisfying the
record's declared digests has been found; otherwise its status is ``NOT_RUN``
and no identity is invented.

This module only *reads* the registry.  Absence of the registry means "no
markers"; a registry that is present but malformed raises
:class:`RegistryError` so a broken decision record is never silently ignored.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import json
import re
from pathlib import Path

SCHEMA = "openssl-rs/pre-work-markers/1"
VERDICT = "pre-work-marker"
OBSERVATION = "NO_OBSERVATION"

COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")


class RegistryError(ValueError):
    """The pre-work-marker registry is present but structurally invalid."""


def _empty() -> dict[str, object]:
    return {"document": {}, "byGenerator": {}, "byRecord": {}}


def _repo_relative(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise RegistryError(f"{what} is not a non-empty string")
    if value.startswith("/") or ".." in value.split("/"):
        raise RegistryError(f"{what} {value!r} is not repository-relative")
    return value


def load(path: Path | str) -> dict[str, object]:
    """Load and validate the registry; raise :class:`RegistryError` on any fault."""
    path = Path(path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise RegistryError(f"cannot read {path}: {error}") from error
    except ValueError as error:
        raise RegistryError(f"{path} is not valid JSON: {error}") from error
    if not isinstance(document, dict):
        raise RegistryError(f"{path} is not a JSON object")
    if document.get("schema") != SCHEMA:
        raise RegistryError(f"{path} schema is {document.get('schema')!r}, expected {SCHEMA!r}")
    markers = document.get("markers")
    if not isinstance(markers, list):
        raise RegistryError(f"{path} has no 'markers' list")

    by_generator: dict[str, dict[str, object]] = {}
    by_record: dict[str, dict[str, object]] = {}
    for entry in markers:
        if not isinstance(entry, dict):
            raise RegistryError(f"{path} carries a non-object marker")
        generator = entry.get("generator")
        if not isinstance(generator, str) or not generator:
            raise RegistryError(f"{path} carries a marker without a generator")
        if generator in by_generator:
            raise RegistryError(f"{path} declares {generator} twice")
        if entry.get("verdict") != VERDICT:
            raise RegistryError(f"{generator}: verdict is {entry.get('verdict')!r}, expected {VERDICT!r}")
        if entry.get("observation") != OBSERVATION:
            raise RegistryError(
                f"{generator}: observation is {entry.get('observation')!r}, expected {OBSERVATION!r}"
            )
        declared = entry.get("declared")
        if not isinstance(declared, str) or not COMMIT_RE.match(declared):
            raise RegistryError(f"{generator}: declared {declared!r} is not a commit")
        generated = entry.get("generatedAt")
        if generated is not None and not (
            isinstance(generated, str) and COMMIT_RE.match(generated)
        ):
            # No identity may be invented: a non-null generatedAt is a commit.
            raise RegistryError(
                f"{generator}: generatedAt {generated!r} is neither null nor a commit"
            )
        if not isinstance(entry.get("generatedAtStatus"), str):
            raise RegistryError(f"{generator}: generatedAtStatus must be a string")
        records = entry.get("records")
        if not isinstance(records, list) or not records:
            raise RegistryError(f"{generator}: records must be a non-empty list")
        for record in records:
            relative = _repo_relative(record, f"{generator} record")
            if relative in by_record:
                raise RegistryError(f"{relative} is claimed by two markers")
            by_record[relative] = entry
        by_generator[generator] = entry

    return {"document": document, "byGenerator": by_generator, "byRecord": by_record}


def load_if_present(path: Path | str) -> dict[str, object]:
    """Load the registry, or return an empty one when the file does not exist.

    A missing registry is "no markers"; it is not malformed.  Anything that
    exists must validate, so a corrupt decision record is never treated as empty.
    """
    path = Path(path)
    if not path.is_file():
        return _empty()
    return load(path)
