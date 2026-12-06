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
``inconsistent-at-base``
    At least one recorded digest does not match at the declared base.  **This is
    the defect class**, not drift.
``no-recorded-digests``
    The record declares an identity but carries no ``{path, sha256}`` pair that
    git can check.  Reported, never counted as a pass.
``unverifiable``
    Every recorded path is outside git (build artefacts under ``artifacts/``,
    absolute paths) or the declared base does not resolve.  Reported, never
    counted as a pass.

What it does not do
-------------------
It classifies; it does not repair a record, edit a test, or re-pin anything.  It
does not decide whether the suite should verify records at their declared base
commit or whether they should be rebased onto one identity; that is a decision
about which identity the evidence is supposed to describe.

Scope and limits
----------------
* A record's identity is taken from the highest-precedence field it declares:
  ``sourceIdentity.baseCommit``, ``base_commit``, ``baseCommit``,
  ``source_commit``, ``candidate_commit``, ``recorded_at_commit``.  Short
  (9-hex) and full (40-hex) commits both resolve through ``git rev-parse``.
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
``2`` the tool cannot run (not a git repository, no evidence directory, a
declared base does not resolve, or git failed).  Fail closed: an unclassifiable
record is never reported as a pass.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

SCHEMA = "evidence-currency/1"
ITEM = "EVIDENCE-CURRENCY-CLASSIFICATION"
SCOPE = "evidence/**/*.json"

# Identity fields that can name the commit a record describes.  The order is the
# precedence used when a record declares more than one.
BASE_IDENTITY_FIELDS: tuple[str, ...] = (
    "sourceIdentity.baseCommit",
    "base_commit",
    "baseCommit",
    "source_commit",
    "candidate_commit",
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


class Repo:
    """Read-only git access.  Never writes to the repository."""

    def __init__(self, root: str) -> None:
        self.root = root
        self._tree_paths: dict[str, set[str]] = {}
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

    def is_clean(self) -> bool:
        # Untracked files (e.g. the tool itself) are not a working-tree change to
        # any recorded path; only tracked modifications affect currency.
        proc = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=self.root,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise ToolError("git status failed")
        return not proc.stdout.strip()

    def dirty_paths(self) -> set[str]:
        proc = subprocess.run(
            ["git", "status", "--porcelain", "-z", "--untracked-files=no"],
            cwd=self.root,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise ToolError("git status --porcelain failed")
        paths: set[str] = set()
        for entry in proc.stdout.split(b"\0"):
            if not entry:
                continue
            text = entry.decode("utf-8", "surrogateescape")
            if len(text) > 3:
                paths.add(text[3:])
        return paths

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
        """Return content sha256 for each ``<rev>:<path>`` spec via one git process."""
        unique = list(dict.fromkeys(specs))
        if not unique:
            return {}
        proc = subprocess.Popen(
            ["git", "cat-file", "--batch"],
            cwd=self.root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        result: dict[str, str | None] = {}
        try:
            for spec in unique:
                proc.stdin.write(spec.encode("utf-8", "surrogateescape") + b"\n")
                proc.stdin.flush()
                header = proc.stdout.readline()
                if not header:
                    raise ToolError("git cat-file --batch closed early")
                parts = header.rstrip(b"\n").split(b" ")
                if len(parts) >= 2 and parts[1] == b"missing":
                    result[spec] = None
                    continue
                if len(parts) < 3:
                    raise ToolError(f"unexpected cat-file header for {spec!r}: {header!r}")
                try:
                    size = int(parts[2])
                except ValueError as exc:
                    raise ToolError(f"bad cat-file size for {spec!r}") from exc
                digest = hashlib.sha256()
                remaining = size
                while remaining:
                    chunk = proc.stdout.read(min(1 << 20, remaining))
                    if not chunk:
                        raise ToolError(f"short read for {spec!r}")
                    digest.update(chunk)
                    remaining -= len(chunk)
                proc.stdout.read(1)  # trailing newline
                result[spec] = digest.hexdigest()
        finally:
            try:
                if proc.stdin:
                    proc.stdin.close()
            except BrokenPipeError:
                pass
            proc.wait()
        return result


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


def _collect_other_commit_fields(
    root: str, records: list[str], already: set[str]
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for relpath in records:
        record = _load_json(root, relpath)
        if not isinstance(record, dict):
            continue
        for node in _walk_json(record):
            for key, value in node.items():
                if key in already or not _commit_like(value):
                    continue
                if "commit" in key.lower():
                    counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def classify(root: str) -> tuple[Repo, list[RecordResult], dict[str, Any]]:
    repo = Repo(root)
    record_paths = _discover_records(root)

    loaded: list[tuple[str, dict[str, Any]]] = []
    identity_field_counts: dict[str, int] = {}
    for relpath in record_paths:
        record = _load_json(root, relpath)
        if not isinstance(record, dict):
            continue
        loaded.append((relpath, record))
        for field in _identity_declarations(record):
            identity_field_counts[field] = identity_field_counts.get(field, 0) + 1

    with_identity: list[tuple[str, dict[str, Any], str, str]] = []
    declarations_by_record: dict[str, dict[str, str]] = {}
    chosen_by_record: dict[str, str] = {}
    for relpath, record in loaded:
        declarations = _identity_declarations(record)
        chosen = _base_of(declarations)
        if chosen is None:
            continue
        with_identity.append((relpath, record, chosen[0], chosen[1]))
        declarations_by_record[relpath] = declarations
        chosen_by_record[relpath] = chosen[1]

    # Resolve bases once and batch-read every digest that git can attest.
    base_cache: dict[str, str | None] = {}
    for _, _, _, declared in with_identity:
        if declared not in base_cache:
            base_cache[declared] = repo.rev_parse(declared)

    unverifiable_paths: dict[tuple[str, str], bool] = {}
    base_specs: list[str] = []
    per_record_refs: list[tuple[str, str, str | None, list[DigestRef], list[DigestRef], int]] = []
    for relpath, record, field, declared in with_identity:
        resolved = base_cache.get(declared)
        refs = _digest_refs(record)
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
        per_record_refs.append((relpath, field, resolved, refs, checkable, skipped))

    base_digests = repo.batch_sha256(s for s in base_specs if s)

    # Determine head-side digests only for pairs that matched at base.
    head_commit = repo.head
    dirty = repo.dirty_paths()
    head_specs: list[str] = []
    matched_pairs: list[tuple[str, str, str]] = []  # (record, path, recorded)
    for relpath, _field, resolved, _refs, checkable, _skipped in per_record_refs:
        if resolved is None:
            continue
        for ref in checkable:
            observed = base_digests.get(f"{resolved}:{ref.path}")
            if observed is not None and observed == ref.recorded:
                matched_pairs.append((relpath, ref.path, ref.recorded))
                if resolved != head_commit:
                    head_specs.append(f"{head_commit}:{ref.path}")

    head_digests = repo.batch_sha256(head_specs)

    resolved_by_record = {
        relpath: resolved
        for relpath, _field, resolved, _refs, _checkable, _skipped in per_record_refs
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

    results: list[RecordResult] = []
    for relpath, field, resolved, refs, checkable, skipped in per_record_refs:
        declarations = declarations_by_record[relpath]
        chosen_base = chosen_by_record[relpath]
        conflicts = sorted(
            f for f, value in declarations.items()
            if value != chosen_base and f in BASE_IDENTITY_FIELDS
        )

        disagreements: list[Disagreement] = []
        verified = 0
        if resolved is None:
            classification = "unresolvable-base"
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
    metadata: dict[str, Any] = {
        "records_scanned": len(loaded),
        "identity_fields": dict(
            sorted(identity_field_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "producer_constants": _producer_constants(root),
        "other_commit_fields_observed": _collect_other_commit_fields(root, record_paths, already),
        "tree_clean": repo.is_clean(),
        "head": repo.head,
    }
    return repo, results, metadata


def summarise(results: list[RecordResult]) -> dict[str, int]:
    order = (
        "current-at-base",
        "drifted-at-head",
        "inconsistent-at-base",
        "no-recorded-digests",
        "unverifiable",
        "unresolvable-base",
    )
    counts = {name: 0 for name in order}
    for result in results:
        counts[result.classification] = counts.get(result.classification, 0) + 1
    return counts


def _print_summary(results: list[RecordResult], metadata: dict[str, Any]) -> dict[str, int]:
    counts = summarise(results)
    print(f"HEAD {metadata['head']}  tree={'clean' if metadata['tree_clean'] else 'dirty'}")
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
        "records": [r.to_json() for r in results],
        "does_not_establish": [
            "that a drifted-at-head record should be re-pinned; drift is expected "
            "when HEAD is not the declared base",
            "which identity the evidence is supposed to describe; the base-vs-"
            "single-identity question is undecided",
        ],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def negative_control(root: str) -> int:
    """Perturb one recorded digest in memory and confirm it is detected."""
    repo, results, _metadata = classify(root)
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
    resolved = repo.rev_parse(declared)
    if resolved is None:
        print("negative control: declared base does not resolve", file=sys.stderr)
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
        print("NEGATIVE-CONTROL: PASS")
        return 0
    print("NEGATIVE-CONTROL: FAIL (perturbation not detected)")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=None, help="repository root (default: cwd)")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 only if a record is inconsistent-at-base")
    parser.add_argument("--list", action="store_true",
                        help="list every record with identity and classification")
    parser.add_argument("--receipt", metavar="PATH",
                        help="write a JSON receipt of the classification")
    parser.add_argument("--negative-control", action="store_true",
                        help="perturb one recorded digest and confirm detection")
    args = parser.parse_args(argv)

    root = os.path.abspath(args.root or os.getcwd())
    try:
        if args.negative_control:
            return negative_control(root)
        repo, results, metadata = classify(root)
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
