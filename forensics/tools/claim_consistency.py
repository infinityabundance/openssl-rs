#!/usr/bin/env python3
"""Fail when a document asserts ``SAFE_COMPATIBLE`` graduation without a receipt.

The campaign has repeatedly produced prose that survives the artifact it
described: a graduation sentence keeps saying ``SAFE_COMPATIBLE`` after the
receipt that backed it was superseded or recorded ``false``.  This check makes
that stale claim detectable on a clean checkout.

Rule
----
Walk the tracked Markdown under ``docs/**/*.md``, ``forensics/memory-safety/**/*.md``
and ``README.md``.  A **positive assertion** is a line that

* contains ``SAFE_COMPATIBLE``, and
* contains a positive token (``true``, ``issued``, ``graduated``/``graduation``,
  ``discharged``) or has a Markdown table cell equal to ``DONE``, and
* contains **no** negation/refutation token (``not``, ``cannot``, ``false``,
  ``refut*``, ``supersed*``, ``retract``, ``risk accept``, ``0/33``,
  ``no SAFE_COMPATIBLE``, ``not issued``, ``pending``, ``PARTIAL``).

Lines that are not assertions are skipped before that test: a Markdown heading,
a table column definition (the token is the first cell), a claim-algebra
identifier (``EG_SAFE_COMPATIBLE_*``/``*_UNBOUND``), or a backtick quotation of
the token without an adjacent positive verb.

Explicit historical exceptions live in ``HISTORICAL_EXEMPTIONS``.  An exception
is substring-scoped (the recorded path *and* the recorded substring), never
file-scoped, and is verified on every run: the substring must still occur in
the file, ``superseded_by`` must name an existing document, and the reason
must be non-empty.  A stale or malformed exception is itself a failure, so an
exception cannot rot into a blanket permit.

Each positive assertion must cite a receipt on the same line or the next three
lines: a path matching ``docs/CLOSURE-[A-Z]+-RUN-\\d+\\.md`` or a JSON path.

A cited receipt is **admissible** only when *all* of the following hold.  A
receipt that merely recorded ``safe_compatible: true`` is not enough: the
historical v1 OpenSSH receipt did exactly that and its graduation is refuted.

1. **Positive verdict.** ``safe_compatible`` is literally ``true``.
2. **Population-wide.** The receipt records ``exclusion_population:
   streamed-population`` (a table cell, ``:``/``=``/``|`` assignment) or an
   explicit ``population_wide: true``.  A prose mention of the field's name is
   not a record.  *And* it records the invariant ``pass + fail + scoped ==
   population`` as ``<n> (pass) + <n> (fail) + <n> (scoped) = <n>`` (commas
   allowed), or the JSON ``closure_discipline`` integers ``pass``/``fail``/
   ``scoped``/``population``.  A missing invariant is a failure.
3. **Current candidate identity.** An exact identity is required; provenance
   is not qualification.  The receipt's candidate digest must equal the
   current build-relevant digest -- the libcrypto ``sha256`` of an
   ``artifacts/install-*/INSTALL-IDENTITY.json`` whose frozen source commit
   equals ``HEAD`` -- *or* the receipt must carry a verified equivalence
   witness of schema ``openssl-rs/equivalence-witness/v1``.  A witness
   qualifies only when it binds its ``artefacts.release.sha256`` to the
   receipt's own candidate digest and its ``artefacts.closure.sha256`` to the
   current install digest, transfers a property its policy is allowed to
   transfer (``exec-section-equality/v1`` may transfer only executable-section
   identity, never memory safety, soundness, constant-time behaviour or a
   ``safe_compatible`` verdict), records byte-identical executable sections
   (``differing_bytes == 0``), names a recognised ``policy``, declares the
   exact current build-relevant input set with per-input ``sha256`` /
   ``git_blob`` records that re-derive its ``build_relevant_digest`` and match
   the current tree, and has its executable-section comparison **recomputed
   from the retained artefact bytes** (a disagreement is a refusal).  A witness
   whose artefacts are not retained, or whose current binary cannot be derived,
   is inadmissible (fail closed); it is never "unverified but allowed".  A
   non-empty ``inputs`` dictionary alone is not a witness.  When no current
   identity can be established the receipt is inadmissible (fail closed).  A
   source commit that is an ancestor-or-equal of ``HEAD`` is recorded only as
   provenance (``provenance_ancestor``); it never admits a receipt.  An
   ancestor receipt with no exact digest fails.
4. **Not superseded.** No supersession/refutation marker occurs in the first
   ``SUPERSESSION_SCAN_LINES`` (40) lines, nor in the body of a level-2+ heading
   whose text begins with ``Superseded`` (the body runs to the next heading of
   the same or a higher level; the heading line itself is not body).  Markers:
   ``supersed*``, ``refut*``, ``withdrawn``, ``not ... a current ...
   credential``, ``pending re-execution``.

A cited JSON receipt is read through ``jq``; a JSON file whose
``.verdict.safe_compatible`` is absent is not a graduation receipt and does not
count as a citation.

A positive assertion with no recognized receipt, or one that cites an
inadmissible receipt, is a finding printed as ``file:line``.  ``--check`` is the
default and enforces every clause above; ``--list`` reports the same scan
without failing.

This module reports; it never edits a document.

Usage
-----
    python3 forensics/tools/claim_consistency.py            # --check (default)
    python3 forensics/tools/claim_consistency.py --list
    python3 forensics/tools/claim_consistency.py --negative-control
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

SAFE = "SAFE_COMPATIBLE"

#: A line is a positive assertion only if it carries one of these tokens.
POSITIVE_PATTERNS = (
    re.compile(r"\btrue\b", re.IGNORECASE),
    re.compile(r"\bissued\b", re.IGNORECASE),
    re.compile(r"\bgraduat", re.IGNORECASE),  # graduated / graduation
    re.compile(r"\bdischarged\b", re.IGNORECASE),
)

#: Negation/refutation tokens suppress a positive reading of the line.
#: ``not`` and ``pending``/``partial`` are matched on word boundaries so that
#: ``annotation``/``note`` and ``partially`` do not hide a real assertion;
#: ``cannot`` is listed because its ``not`` has no preceding word boundary.
NEGATION_PATTERNS = (
    re.compile(r"\bnot\b", re.IGNORECASE),
    re.compile(r"\bcannot\b", re.IGNORECASE),
    re.compile(r"false", re.IGNORECASE),
    re.compile(r"refut", re.IGNORECASE),
    re.compile(r"supersed", re.IGNORECASE),
    re.compile(r"retract", re.IGNORECASE),
    re.compile(r"risk[ _-]accept", re.IGNORECASE),
    re.compile(r"0\s*/\s*33", re.IGNORECASE),
    re.compile(r"\bpending\b", re.IGNORECASE),
    re.compile(r"\bpartial\b", re.IGNORECASE),
    # ``no SAFE_COMPATIBLE``, tolerating ``no `SAFE_COMPATIBLE``` and a single
    # decorated/intervening token (``no verified-release/SAFE_COMPATIBLE``).
    re.compile(r"\bno\b\s+\S*SAFE_COMPATIBLE", re.IGNORECASE),
    # Release notes: ``no verified-release or `SAFE_COMPATIBLE` claim``.
    re.compile(r"\bno\b[^|]{0,48}SAFE_COMPATIBLE[^|]{0,24}\bclaim\b",
               re.IGNORECASE),
    re.compile(r"\bnot\s+issued\b", re.IGNORECASE),
)

#: A table row whose first cell is the bare/decorated token is a column
#: definition (``| `SAFE_COMPATIBLE` | meaning |``), not a result claim.
TABLE_DEFINITION = re.compile(
    r"^\s*\|?\s*[*`_]*SAFE_COMPATIBLE[*`_]*\s*\|", re.IGNORECASE
)

#: Claim-algebra identifiers name a condition, not a graduated family.
CLAIM_ALGEBRA_ID = re.compile(r"EG_SAFE_COMPATIBLE|_UNBOUND\b")

#: A backtick quotation of the token.  A quoted token is an assertion only when
#: a positive verb applies next to the quotation.
QUOTED_SAFE = re.compile(r"`[^`\n]*SAFE_COMPATIBLE[^`\n]*`")
POSITIVE_VERBS = re.compile(
    r"\b(?:true|issued|graduated|discharged)\b", re.IGNORECASE
)
QUOTE_CONTEXT = 30

#: Explicit historical exceptions: ``(path, substring, reason, superseded_by)``.
#: Each is substring-scoped and verified by :func:`verify_exemptions`.
HISTORICAL_EXEMPTIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "README.md",
        "`SAFE_COMPATIBLE` issued for `ssh` and `sshd` at candidate b85c",
        "b85c was reconciled as a principal risk acceptance, not a "
        "SAFE_COMPATIBLE graduation (ETP0-CLM-032 SUPERSEDED)",
        "docs/STATUS-2026-12-08.md",
    ),
    (
        "forensics/memory-safety/campaign/safe-c33/STATUS-2026-10-20.md",
        "`SAFE_COMPATIBLE` issued for `ssh`/`sshd` at b85c on 2026-11-17",
        "b85c was reconciled as a principal risk acceptance, not a "
        "SAFE_COMPATIBLE graduation (ETP0-CLM-032 SUPERSEDED)",
        "docs/STATUS-2026-12-08.md",
    ),
    (
        "forensics/memory-safety/campaign/safe-c33/STATUS-2026-10-20.md",
        "`SAFE_COMPATIBLE` issued for `ssh` and `sshd` at candidate b85c",
        "b85c was reconciled as a principal risk acceptance, not a "
        "SAFE_COMPATIBLE graduation (ETP0-CLM-032 SUPERSEDED)",
        "docs/STATUS-2026-12-08.md",
    ),
    (
        "forensics/memory-safety/campaign/safe-c33/STATUS-2026-10-20.md",
        "`SAFE_COMPATIBLE` is 1/33.",
        "b85c was reconciled as a principal risk acceptance, not a "
        "SAFE_COMPATIBLE graduation (ETP0-CLM-032 SUPERSEDED)",
        "docs/STATUS-2026-12-08.md",
    ),
)

#: A Markdown table row whose cell content is exactly ``DONE``.
DONE_CELL = re.compile(r"(?:^|\|)\s*DONE\s*(?:\||$)", re.IGNORECASE)

CLOSURE_RE = re.compile(r"docs/CLOSURE-[A-Z]+-RUN-\d+\.md")
JSON_RE = re.compile(r"[A-Za-z0-9_./\-]+\.json")

REPO_ROOT = Path(__file__).resolve().parents[2]

#: How many leading lines are scanned for a supersession/refutation marker.
#: The header region of a receipt carries its title, date, verdict and source
#: identity; a supersession notice belongs there.  Matched markers anywhere in
#: the first 40 lines refute the receipt.
SUPERSESSION_SCAN_LINES = 40

#: Marker -> human label.  ``supersed``/``refut`` are stem matches so that
#: ``supersedes``/``supersession`` and ``refutes``/``refutation`` are caught.
#: The credential rule tolerates a newline between ``current`` and
#: ``credential`` (``... not as a current\n`SAFE_COMPATIBLE` credential``).
SUPERSESSION_MARKERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsupersed", re.IGNORECASE), "superseded"),
    (re.compile(r"\brefut", re.IGNORECASE), "refuted"),
    (re.compile(r"\bwithdrawn\b", re.IGNORECASE), "withdrawn"),
    (re.compile(r"\bnot\b.{0,40}\bcurrent\b.{0,80}\bcredential",
                re.IGNORECASE | re.DOTALL), "not a current credential"),
    (re.compile(r"pending\s+re-?execution", re.IGNORECASE),
     "pending re-execution"),
)

#: A recorded population-wide field (not a prose mention of its name).  The
#: separator allows a Markdown table cell, a colon assignment or an ``=``.
POPULATION_WIDE_FIELD = re.compile(
    r"`?exclusion_population`?\s*[:=|]\s*`?streamed-population\b",
    re.IGNORECASE,
)
POPULATION_WIDE_FLAG = re.compile(
    r"`?population_wide`?\s*[:=|]\s*[*`_]*true\b", re.IGNORECASE
)

#: ``2,447 (pass) + 27 (fail) + 40 (scoped) = 2,514``.
POPULATION_INVARIANT = re.compile(
    r"([\d,]+)\s*\(pass\)\s*\+\s*([\d,]+)\s*\(fail\)\s*\+\s*"
    r"([\d,]+)\s*\(scoped\)\s*=\s*([\d,]+)",
    re.IGNORECASE,
)

#: A full sha256, used to read a recorded candidate digest.
SHA256_TOKEN = re.compile(r"\b[0-9a-f]{64}\b", re.IGNORECASE)

#: A labelled source commit.  The trailing ``\b`` keeps a 64-character digest
#: from being read as a 40-character commit prefix.
SOURCE_COMMIT_LABEL = re.compile(
    r"(?:source[_ ]commit|source_identity\.repository_head|repository_head|"
    r"source identity|source|head)\s*[:=]?\s*[*`_]*\s*"
    r"([0-9a-f]{7,40})\b",
    re.IGNORECASE,
)

#: jq filter that projects the receipt fields admissibility needs.  ``// null``
#: keeps a missing key from aborting the projection.
JQ_RECEIPT_FILTER = (
    "{"
    "sc: (.verdict.safe_compatible // null),"
    "ep: (.closure_discipline.exclusion_population // null),"
    "pw: (.closure_discipline.population_wide // null),"
    "pop: (.closure_discipline.population // null),"
    "pass: (.closure_discipline.pass // .closure_discipline.passed // null),"
    "fail: (.closure_discipline.fail // .closure_discipline.failed // null),"
    "scoped: (.closure_discipline.scoped // null),"
    "digest: (.candidate_identity.libcrypto_so_3_sha256 // null),"
    "commit: (.source_commit // .source_identity.repository_head // "
    ".source_identity.source_commit // .candidate_source_commit // null),"
    "superseded: (.supersession.superseded // .verdict.superseded // null),"
    "witness: (.equivalence_witness // null)"
    "}"
)


@dataclass
class Assertion:
    path: str
    line: int
    text: str
    citations: list[str] = field(default_factory=list)
    problem: str | None = None


def in_scope(path: str) -> bool:
    """Whether a tracked path is one of the Markdown files this check reads."""
    if path == "README.md":
        return True
    if path.startswith("docs/") and path.endswith(".md"):
        return True
    if path.startswith("forensics/memory-safety/") and path.endswith(".md"):
        return True
    return False


def _structural_skip(line: str) -> bool:
    """Whether ``line`` is a heading, column definition or claim-algebra id."""
    if line.lstrip().startswith("#"):
        return True
    return bool(CLAIM_ALGEBRA_ID.search(line) or TABLE_DEFINITION.search(line))


def _verb_near_quoted_safe(line: str) -> bool:
    """Whether a positive verb applies adjacent to a quoted token."""
    for match in QUOTED_SAFE.finditer(line):
        start = max(0, match.start() - QUOTE_CONTEXT)
        end = min(len(line), match.end() + QUOTE_CONTEXT)
        context = line[start:match.start()] + " " + line[match.end():end]
        if POSITIVE_VERBS.search(context):
            return True
    return False


def is_positive(line: str) -> bool:
    """Whether ``line`` asserts ``SAFE_COMPATIBLE`` as a positive result."""
    if SAFE not in line:
        return False
    if _structural_skip(line):
        return False
    if any(pattern.search(line) for pattern in NEGATION_PATTERNS):
        return False
    quoted_only = SAFE not in QUOTED_SAFE.sub("", line)
    if quoted_only and not _verb_near_quoted_safe(line):
        return DONE_CELL.search(line) is not None
    if any(pattern.search(line) for pattern in POSITIVE_PATTERNS):
        return True
    return DONE_CELL.search(line) is not None


def is_exempt(
    path: str,
    line: str,
    exemptions: tuple[tuple[str, str, str, str], ...] = HISTORICAL_EXEMPTIONS,
) -> bool:
    """Whether ``line`` matches a recorded historical exception for ``path``."""
    return any(
        exempt_path == path and substring in line
        for exempt_path, substring, _reason, _superseded_by in exemptions
    )


def verify_exemptions(
    root: Path = REPO_ROOT,
    exemptions: tuple[tuple[str, str, str, str], ...] = HISTORICAL_EXEMPTIONS,
) -> list[str]:
    """Return problems that would make a historical exception stale/malformed.

    An exception is only valid while its substring still occurs in its file,
    its ``superseded_by`` document exists, and its reason is non-empty.  This
    keeps an exception from silently widening into a file-wide permit.
    """
    problems: list[str] = []
    for path, substring, reason, superseded_by in exemptions:
        target = root / path
        if not target.is_file():
            problems.append(f"{path}: exemption file does not exist")
            continue
        try:
            text = target.read_text(encoding="utf-8")
        except OSError as exc:
            problems.append(f"{path}: cannot read exemption file: {exc}")
            continue
        if not substring:
            problems.append(f"{path}: exemption substring is empty")
        elif substring not in text:
            problems.append(
                f"{path}: exemption substring is stale: {substring!r}"
            )
        if not reason.strip():
            problems.append(f"{path}: exemption reason is empty")
        if not superseded_by:
            problems.append(f"{path}: exemption superseded_by is empty")
        elif not (root / superseded_by).is_file():
            problems.append(
                f"{path}: superseded_by path is missing: {superseded_by}"
            )
    return problems


def _value_on_line(line: str) -> str | None:
    match = re.search(
        r"safe_compatible[^A-Za-z0-9]*(true|false)\b", line, re.IGNORECASE
    )
    return match.group(1).lower() if match else None


def extract_safe_compatible(text: str) -> str | None:
    """Return the receipt's authoritative ``safe_compatible`` value.

    Receipts also narrate superseded runs (``safe_compatible ... false``) before
    their own verdict row, so a first-match scan would read a historical value
    as the receipt's value.  The ``verdict.safe_compatible`` row is
    authoritative; only when it is absent does a bare ``safe_compatible``
    mention count.  A value split onto the following line (``... is`` then
    ``**`true`**``) is also read.
    """
    lines = text.splitlines()
    for prefer_verdict in (True, False):
        for index, line in enumerate(lines):
            low = line.lower()
            if "safe_compatible" not in low:
                continue
            if "failing_conditions" in low:
                continue
            if prefer_verdict and "verdict.safe_compatible" not in low:
                continue
            value = _value_on_line(line)
            if value is None and index + 1 < len(lines):
                following = lines[index + 1]
                if len(following) <= 40:
                    following_value = re.search(
                        r"\b(true|false)\b", following, re.IGNORECASE
                    )
                    if following_value:
                        value = following_value.group(1).lower()
            if value is not None:
                return value
    return None


# ---------------------------------------------------------------------------
# Candidate identity
# ---------------------------------------------------------------------------


def _git_output(root: Path, args: list[str]) -> str | None:
    try:
        completed = subprocess.run(
            ["git", *args], cwd=str(root), capture_output=True, text=True,
            check=False, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.strip() or None


def _git_is_ancestor_or_equal(root: Path, head: str | None,
                              commit: str) -> bool | None:
    """Whether ``commit`` is ``HEAD`` or an ancestor; ``None`` when unknown."""
    if not head or not commit:
        return None
    resolved = _git_output(
        root, ["rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}"]
    )
    if not resolved:
        return False
    if resolved == head:
        return True
    try:
        completed = subprocess.run(
            ["git", "merge-base", "--is-ancestor", resolved, head],
            cwd=str(root), capture_output=True, check=False, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode == 0:
        return True
    if completed.returncode == 1:
        return False
    return None


def _nested(data: object, *keys: str) -> object | None:
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _first(*values: object) -> object | None:
    for value in values:
        if value is not None:
            return value
    return None


def _install_source_commit(data: dict) -> str | None:
    for path in (("frozen_pair", "source_commit"), ("source", "head_commit")):
        value = _nested(data, *path)
        if isinstance(value, str) and value:
            return value
    return None


def _install_libcrypto_digest(data: dict) -> str | None:
    for path in (("frozen_pair", "libcrypto", "sha256"),
                 ("pair", "libcrypto", "sha256")):
        value = _nested(data, *path)
        if isinstance(value, str) and value:
            return value
    return None


def current_install_digest(root: Path, head: str | None) -> str | None:
    """The libcrypto digest of an install built from exactly ``head``.

    The repository keeps several install prefixes.  Only one built from the
    exact checkout is *current* for identity purposes; when none is, this
    returns ``None`` and callers fall back to source-commit ancestry.
    """
    if not head:
        return None
    for path in sorted(root.glob("artifacts/install-*/INSTALL-IDENTITY.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        commit = _install_source_commit(data)
        digest = _install_libcrypto_digest(data)
        if not commit or not digest:
            continue
        if commit.lower() == head.lower():
            return digest
    return None


#: The build-relevant input paths (AGENTS.md section 22), mirrored from
#: ``evidence_currency.BUILD_RELEVANT_PATHS``.  Kept local so this checker does
#: not import the heavier evidence tool.
BUILD_RELEVANT_PATHS = (
    "src",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    ":(glob)**/build.rs",
    ":(glob)evidence/*/build_evidence.py",
)


def _is_build_relevant_path(path: str) -> bool:
    """Whether ``path`` is a build-relevant input (the pathspecs expanded)."""
    if path in ("Cargo.toml", "Cargo.lock", "build.rs"):
        return True
    if path == "src" or path.startswith("src/"):
        return True
    parts = path.split("/")
    if parts[-1] == "build.rs":  # :(glob)**/build.rs
        return True
    if (len(parts) == 3 and parts[0] == "evidence"
            and parts[2] == "build_evidence.py"):  # evidence/*/build_evidence.py
        return True
    return False


def _build_relevant_tree(root: Path, head: str | None):
    """The build-relevant ``ls-tree`` records at ``head``, or ``None``.

    Each item is ``(record_bytes, meta_fields, text_path)`` where
    ``record_bytes`` is ``<mode> <type> <object-id>\\t<path>`` and
    ``meta_fields`` are ``[mode, type, object-id, ...]``.  ``None`` is
    fail-closed: an unreadable tree establishes nothing.
    """
    if not head:
        return None
    try:
        completed = subprocess.run(
            ["git", "ls-tree", "-r", "-z", "--full-tree", head],
            cwd=str(root), capture_output=True, check=False, timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    records = []
    for raw in completed.stdout.split(b"\0"):
        if not raw:
            continue
        meta, _, path = raw.partition(b"\t")
        try:
            text_path = path.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not _is_build_relevant_path(text_path):
            continue
        fields = meta.decode("ascii", "replace").split()
        if len(fields) < 3:
            continue
        records.append((meta + b"\t" + path, fields, text_path))
    return records or None


def current_build_relevant_digest(root: Path, head: str | None) -> str | None:
    """Digest of every build-relevant input at ``head``, or ``None``.

    The digest is sha256 over the sorted ``mode type object-id<TAB>path``
    records of the build-relevant paths in ``head``'s tree.  An equivalence
    witness that records the same digest therefore binds to the same source
    tree.  ``None`` (an unreadable tree, or no build-relevant input) is
    fail-closed: an unestablished identity never admits.
    """
    records = _build_relevant_tree(root, head)
    if not records:
        return None
    ordered = sorted(record for record, _fields, _path in records)
    return hashlib.sha256(b"\n".join(ordered)).hexdigest()


def _git_blob_sha256(root: Path, oids: list[str]) -> dict[str, str] | None:
    """Content sha256 for each git object id, or ``None`` when unreadable."""
    if not oids:
        return {}
    try:
        completed = subprocess.run(
            ["git", "cat-file", "--batch"],
            cwd=str(root), input=("\n".join(oids) + "\n").encode(),
            capture_output=True, check=False, timeout=300,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    out = completed.stdout
    result: dict[str, str] = {}
    pos = 0
    for oid in oids:
        newline = out.find(b"\n", pos)
        if newline < 0:
            return None
        header = out[pos:newline].decode("ascii", "replace").split()
        if len(header) < 3 or header[1] != "blob":
            return None
        try:
            size = int(header[2])
        except ValueError:
            return None
        start = newline + 1
        end = start + size
        if end > len(out):
            return None
        result[oid] = hashlib.sha256(out[start:end]).hexdigest()
        pos = end + 1
    return result


def current_build_relevant_inputs(
    root: Path, head: str | None,
) -> dict[str, dict[str, str]] | None:
    """Per-input identity of the build-relevant tree at ``head``, or ``None``.

    Each entry carries ``mode``, ``type``, ``git_blob`` (the object id) and
    ``sha256`` (the content digest).  A witness is checked against this map so
    each declared input is re-derived from the current tree rather than trusted.
    """
    records = _build_relevant_tree(root, head)
    if not records:
        return None
    entries: dict[str, dict[str, str]] = {}
    for _record, fields, text_path in records:
        entries[text_path] = {
            "mode": fields[0],
            "type": fields[1],
            "git_blob": fields[2],
            "sha256": "",
        }
    content = _git_blob_sha256(
        root, sorted({entry["git_blob"] for entry in entries.values()}))
    if content is None:
        return None
    for entry in entries.values():
        digest = content.get(entry["git_blob"])
        if digest is None:
            return None
        entry["sha256"] = digest
    return entries


@dataclass
class RepoIdentity:
    """The identity a receipt must bind to: HEAD, the install and the tree."""

    head: str | None = None
    current_install_digest: str | None = None
    current_build_relevant_digest: str | None = None
    #: Per-input identity of the current build-relevant tree, or ``None``.
    current_inputs: dict[str, dict[str, str]] | None = None
    ancestor_checker: Callable[[str], bool | None] | None = None
    #: Checkout root, used to resolve a witness's retained artefact paths.
    root: Path | None = None

    @classmethod
    def detect(cls, root: Path = REPO_ROOT) -> "RepoIdentity":
        head = _git_output(root, ["rev-parse", "HEAD"])
        return cls(
            head=head,
            current_install_digest=current_install_digest(root, head),
            current_build_relevant_digest=current_build_relevant_digest(
                root, head),
            current_inputs=current_build_relevant_inputs(root, head),
            root=Path(root),
        )

    def commit_is_ancestor_or_equal(self, commit: str) -> bool | None:
        if self.ancestor_checker is not None:
            return self.ancestor_checker(commit)
        return _git_is_ancestor_or_equal(REPO_ROOT, self.head, commit)


# ---------------------------------------------------------------------------
# Receipts and admissibility
# ---------------------------------------------------------------------------


@dataclass
class Receipt:
    """The admissibility-relevant facts a cited receipt records."""

    kind: str
    safe_compatible: str | None
    population_wide: bool = False
    invariant_found: bool = False
    invariant_holds: bool = False
    candidate_digest: str | None = None
    source_commit: str | None = None
    equivalence_witness: dict | None = None
    superseded: bool = False
    superseded_detail: str | None = None
    #: Ancestry is provenance only.  Recorded for inspection, never admitted on.
    provenance_ancestor: bool | None = None

    def admissibility_problem(self, identity: RepoIdentity) -> str | None:
        """Return why this receipt is inadmissible, or ``None`` when admissible."""
        if self.safe_compatible != "true":
            return f"has safe_compatible={self.safe_compatible!r}, not true"
        if self.superseded:
            detail = f" ({self.superseded_detail})" if self.superseded_detail else ""
            return f"is superseded/refuted{detail}"
        if not self.population_wide:
            return ("is not population-wide: no `exclusion_population: "
                    "streamed-population` and no `population_wide: true`")
        if not self.invariant_found:
            return ("does not record the population invariant "
                    "`pass + fail + scoped == population`")
        if not self.invariant_holds:
            return ("records a population invariant that does not hold "
                    "(`pass + fail + scoped != population`)")
        return self._identity_problem(identity)

    def _identity_problem(self, identity: RepoIdentity) -> str | None:
        """Exact identity or a verified equivalence witness; else fail closed.

        Ancestry is recorded in ``provenance_ancestor`` for information but is
        never a qualification: a source commit that is an ancestor of HEAD does
        not admit a receipt whose bytes and tree have not been shown current.
        """
        self.provenance_ancestor = (
            identity.commit_is_ancestor_or_equal(self.source_commit)
            if self.source_commit else None)

        # 1. Exact candidate digest against the current install.
        if self.candidate_digest and identity.current_install_digest:
            if (self.candidate_digest.lower()
                    == identity.current_install_digest.lower()):
                return None

        # 2. A schema-validated equivalence witness that binds both artefacts
        #    and every current build-relevant input.  A non-empty ``inputs``
        #    dictionary alone is not a witness: the aggregate is re-derived
        #    from it and each input is re-checked against the current tree.
        witness = self.equivalence_witness
        if witness is not None:
            problem = _equivalence_witness_problem(
                witness, identity, self.candidate_digest)
            if problem is None:
                return None
            return problem

        # 3. Neither route established an exact identity: fail closed.
        if not identity.current_install_digest:
            return ("no current build-relevant digest can be established and "
                    "the receipt carries no verified equivalence witness; "
                    "ancestry is not qualification")
        if not self.candidate_digest:
            return ("names no candidate digest equal to the current "
                    f"build-relevant digest {identity.current_install_digest} "
                    "and carries no equivalence witness")
        return (f"candidate digest {self.candidate_digest} != current "
                f"build-relevant digest {identity.current_install_digest}")


def _population_wide(text: str) -> bool:
    return bool(POPULATION_WIDE_FIELD.search(text)
                or POPULATION_WIDE_FLAG.search(text))


def _population_invariant(text: str) -> tuple[bool, bool]:
    match = POPULATION_INVARIANT.search(text)
    if match is None:
        return (False, False)
    numbers = [int(group.replace(",", "")) for group in match.groups()]
    return (True, numbers[0] + numbers[1] + numbers[2] == numbers[3])


def _candidate_digest(text: str) -> str | None:
    for line in text.splitlines():
        if "libcrypto_so_3_sha256" in line:
            match = SHA256_TOKEN.search(line)
            if match:
                return match.group(0)
    for line in text.splitlines():
        if "candidate_identity" in line:
            match = SHA256_TOKEN.search(line)
            if match:
                return match.group(0)
    return None


def _source_commit(text: str) -> str | None:
    match = SOURCE_COMMIT_LABEL.search(text)
    return match.group(1) if match else None


#: The equivalence-witness schema this checker admits (JSON and Markdown form).
EQUIVALENCE_WITNESS_SCHEMA = "openssl-rs/equivalence-witness/v1"
#: Recognised comparison policies.  A witness whose policy is not listed here
#: has not established that the property it transfers is the one compared.
EQUIVALENCE_WITNESS_POLICIES = frozenset({"exec-section-equality/v1"})

#: The properties each comparison policy is allowed to transfer.  A policy may
#: transfer **only** the properties listed for it, compared after whitespace
#: normalisation and case folding.  ``exec-section-equality`` establishes that
#: two images carry byte-identical executable sections at the compared
#: positions; it does **not** establish memory safety, soundness, constant-time
#: behaviour, or any ``safe_compatible`` verdict.  Those are deliberately absent
#: from the allowlist, so a witness that names one is refused.
EQUIVALENCE_POLICY_PROPERTIES: dict[str, frozenset[str]] = {
    "exec-section-equality/v1": frozenset({
        "the two images have identical executable sections at the compared "
        "positions",
        "executable-sections-identical",
    }),
}

_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z", re.IGNORECASE)
_HEX_OBJECT = re.compile(r"\A[0-9a-f]{40,64}\Z", re.IGNORECASE)

#: Markdown form of the witness: each field is a dotted label on its own line.
#:
#:     equivalence_witness.schema: openssl-rs/equivalence-witness/v1
#:     equivalence_witness.artefacts.release.path: ...
#:     equivalence_witness.artefacts.release.sha256: <64 hex>
#:     equivalence_witness.artefacts.closure.path: ...
#:     equivalence_witness.artefacts.closure.sha256: <64 hex>
#:     equivalence_witness.comparison.executable_sections_identical: true
#:     equivalence_witness.comparison.sections: .text, .rodata
#:     equivalence_witness.comparison.differing_bytes: 0
#:     equivalence_witness.policy: exec-section-equality/v1
#:     equivalence_witness.property: <the transferred property>
#:     equivalence_witness.build_relevant_digest: <64 hex>
#:     equivalence_witness.inputs.<path>.sha256: <64 hex>
#:     equivalence_witness.inputs.<path>.git_blob: <40 hex object id>
EQUIVALENCE_WITNESS_SCHEMA_LABEL = re.compile(
    r"`?equivalence_witness\.schema`?\s*[:=]\s*`?([^\s`|]+)",
    re.IGNORECASE)
_EQUIVALENCE_WITNESS_FIELD = re.compile(
    r"`?equivalence_witness\.("
    r"policy|property|build_relevant_digest|"
    r"artefacts\.release\.path|artefacts\.release\.sha256|"
    r"artefacts\.closure\.path|artefacts\.closure\.sha256|"
    r"comparison\.executable_sections_identical|comparison\.sections|"
    r"comparison\.differing_bytes"
    r")`?\s*[:=]\s*`?([^`|\n]*?)`?\s*(?:\||$)",
    re.IGNORECASE | re.MULTILINE)
_EQUIVALENCE_WITNESS_INPUT = re.compile(
    r"`?equivalence_witness\.inputs\.(.+?)\.(sha256|git_blob)`?\s*[:=]\s*"
    r"`?([0-9a-f]{40,64})`?",
    re.IGNORECASE)


def equivalence_witness_aggregate(inputs: dict) -> str | None:
    """Re-derive the aggregate digest over a witness's input records.

    sha256 over the sorted ``<path>\\t<sha256>\\t<git_blob>`` lines.  ``None``
    when any record is not a well-formed ``{"sha256", "git_blob"}`` entry, so a
    malformed witness never produces a matching digest by accident.
    """
    lines = []
    for path, record in inputs.items():
        if not isinstance(path, str) or not isinstance(record, dict):
            return None
        sha = record.get("sha256")
        blob = record.get("git_blob")
        if not isinstance(sha, str) or not _HEX64.match(sha):
            return None
        if not isinstance(blob, str) or not _HEX_OBJECT.match(blob):
            return None
        lines.append(f"{path}\t{sha.lower()}\t{blob.lower()}")
    if not lines:
        return None
    lines.sort()
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def _witness_nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalise_property(value: object) -> str | None:
    """Whitespace-collapsed, case-folded property text, or ``None``."""
    if not isinstance(value, str):
        return None
    normalised = " ".join(value.split()).lower()
    return normalised or None


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _retained_artifact(root: Path | None, value: object) -> Path | None:
    """The on-disk file a witness ``path`` names, or ``None`` when absent."""
    if root is None or not isinstance(value, str) or not value.strip():
        return None
    path = Path(value)
    if not path.is_absolute():
        path = Path(root) / path
    try:
        return path if path.is_file() else None
    except OSError:
        return None


def _section_difference(a_path: Path, a_sec: object, b_path: Path,
                        b_sec: object, chunk: int = 1 << 20) -> int | None:
    """Differing bytes between two sections, or ``None`` on a short read.

    Bytes past the shorter section count as differing, matching the tool that
    emits these witnesses.  A truncated read is a failure of the comparison and
    therefore ``None`` -- never a spurious zero.
    """
    differing = abs(a_sec.size - b_sec.size)
    overlap = min(a_sec.size, b_sec.size)
    try:
        with open(a_path, "rb") as a, open(b_path, "rb") as b:
            a.seek(a_sec.offset)
            b.seek(b_sec.offset)
            remaining = overlap
            while remaining:
                take = min(chunk, remaining)
                a_chunk = a.read(take)
                b_chunk = b.read(take)
                if len(a_chunk) != take or len(b_chunk) != take:
                    return None
                if a_chunk != b_chunk:
                    differing += sum(
                        1 for x, y in zip(a_chunk, b_chunk) if x != y)
                remaining -= take
    except OSError:
        return None
    return differing


def _recompute_executable_difference(release_path: Path,
                                     closure_path: Path) -> int | None:
    """Total differing bytes across executable sections, or ``None``.

    Over the **retained bytes**, not the recorded claim: every
    ``SHF_EXECINSTR`` section present in both ELF files is compared.  A section
    present on only one side, an ``SHT_NOBITS`` executable section, a short read
    or an unparseable file is ``None`` (fail closed), never zero.
    """
    try:
        from debug_sidecar_binding import Elf
    except Exception:  # pragma: no cover - an unimportable parser is absence
        return None
    try:
        with Elf(release_path, "release") as release_elf, \
                Elf(closure_path, "closure") as closure_elf:
            release = {sec.name: sec for sec in release_elf.sections
                       if sec.is_exec}
            closure = {sec.name: sec for sec in closure_elf.sections
                       if sec.is_exec}
            if set(release) != set(closure):
                return None
            total = 0
            for name in sorted(release):
                a = release[name]
                b = closure[name]
                if a.is_nobits or b.is_nobits:
                    return None
                count = _section_difference(release_path, a, closure_path, b)
                if count is None:
                    return None
                total += count
            return total
    except Exception:  # BindingRefusal, malformed ELF, I/O after open, ...
        return None


def _equivalence_witness_problem(
    witness: object, identity: RepoIdentity, subject_digest: str | None = None,
) -> str | None:
    """Why a purported equivalence witness does not qualify, or ``None``.

    A matching aggregate alone is insufficient.  Admission requires that the
    witness: names the receipt's own candidate (``artefacts.release``), names the
    current distributed binary (``artefacts.closure``), transfers only a
    property the policy is allowed to transfer, re-derives every build-relevant
    input against the current tree, and has its executable-section comparison
    **recomputed from retained bytes**.  When the artefacts are not retained or
    the current binary cannot be derived, the witness is inadmissible (fail
    closed) -- it is never "unverified but allowed".
    """
    if not isinstance(witness, dict):
        return "carries a malformed equivalence witness (not a JSON object)"
    schema = witness.get("schema")
    if schema != EQUIVALENCE_WITNESS_SCHEMA:
        return (f"equivalence witness schema {schema!r} != "
                f"{EQUIVALENCE_WITNESS_SCHEMA!r}")

    artefacts = witness.get("artefacts")
    if not isinstance(artefacts, dict):
        return "equivalence witness names no artefacts"
    for side in ("release", "closure"):
        artefact = artefacts.get(side)
        if not isinstance(artefact, dict):
            return f"equivalence witness has no artefacts.{side} digest"
        digest = artefact.get("sha256")
        if not isinstance(digest, str) or not _HEX64.match(digest):
            return (f"equivalence witness artefacts.{side}.sha256 is not a "
                    "64-hex digest")
        if not _witness_nonempty(artefact.get("path")):
            return f"equivalence witness artefacts.{side} names no path"

    comparison = witness.get("comparison")
    if not isinstance(comparison, dict):
        return "equivalence witness records no comparison"
    if comparison.get("executable_sections_identical") is not True:
        return ("equivalence witness does not assert "
                "executable_sections_identical is true")
    differing = comparison.get("differing_bytes")
    if isinstance(differing, bool) or differing != 0:
        return (f"equivalence witness records differing_bytes={differing!r}, "
                "not 0")

    policy = witness.get("policy")
    if not _witness_nonempty(policy):
        return "equivalence witness names no policy"
    if policy not in EQUIVALENCE_WITNESS_POLICIES:
        return f"equivalence witness policy {policy!r} is not recognised"
    property_value = witness.get("property")
    allowed = EQUIVALENCE_POLICY_PROPERTIES.get(policy, frozenset())
    normalised_property = _normalise_property(property_value)
    if normalised_property is None:
        return "equivalence witness names no transferable property"
    if normalised_property not in {_normalise_property(p) for p in allowed}:
        return (f"equivalence witness property {property_value!r} is not "
                f"transferable under policy {policy!r}; that policy transfers "
                "only: " + "; ".join(sorted(allowed)))

    declared = witness.get("build_relevant_digest")
    if not isinstance(declared, str) or not _HEX64.match(declared):
        return ("equivalence witness build_relevant_digest is not a 64-hex "
                "digest")
    inputs = witness.get("inputs")
    if not isinstance(inputs, dict) or not inputs:
        return ("carries an equivalence witness that names no build-relevant "
                "input digests")

    recomputed = equivalence_witness_aggregate(inputs)
    if recomputed is None:
        return ("equivalence witness inputs are malformed (each needs a "
                "64-hex sha256 and a git_blob)")
    if recomputed.lower() != declared.lower():
        return (f"equivalence witness digest {declared} != aggregate "
                f"{recomputed} recomputed over its inputs")

    current = identity.current_inputs
    if not current:
        return ("carries an equivalence witness but no current build-relevant "
                "input identity can be established; ancestry is not "
                "qualification")

    missing = sorted(set(current) - set(inputs))
    extra = sorted(set(inputs) - set(current))
    if missing:
        return ("equivalence witness omits build-relevant inputs: "
                + ", ".join(missing[:5])
                + (" ..." if len(missing) > 5 else ""))
    if extra:
        return ("equivalence witness declares inputs that are not "
                "build-relevant: " + ", ".join(extra[:5])
                + (" ..." if len(extra) > 5 else ""))

    for path in sorted(inputs):
        record = inputs[path]
        tree = current.get(path)
        if not isinstance(tree, dict):
            return f"equivalence witness input {path} has no current identity"
        sha_ok = (
            isinstance(record.get("sha256"), str)
            and record["sha256"].lower() == str(tree.get("sha256", "")).lower())
        blob_ok = (
            isinstance(record.get("git_blob"), str)
            and record["git_blob"].lower()
            == str(tree.get("git_blob", "")).lower())
        if not (sha_ok or blob_ok):
            return (f"equivalence witness input {path} does not match the "
                    "current tree (sha256 and git_blob both differ)")

    # --- Subject identity binding -----------------------------------------
    # The witness must name the receipt's candidate and the current distributed
    # binary, and those records must agree with bytes that are actually
    # present.  Syntactically valid 64-hex strings are not enough.
    if not isinstance(subject_digest, str) or not _HEX64.match(subject_digest):
        return ("equivalence witness cannot bind a subject: the receipt names "
                "no 64-hex candidate digest equal to artefacts.release.sha256")
    release_digest = artefacts["release"]["sha256"]
    if release_digest.lower() != subject_digest.lower():
        return (f"equivalence witness artefacts.release.sha256 {release_digest} "
                f"does not match the receipt candidate digest {subject_digest}")

    current_digest = identity.current_install_digest
    if not isinstance(current_digest, str) or not current_digest:
        return ("equivalence witness cannot bind the current distributed "
                "binary: no current install digest can be derived; fail closed")
    closure_digest = artefacts["closure"]["sha256"]
    if closure_digest.lower() != current_digest.lower():
        return (f"equivalence witness artefacts.closure.sha256 {closure_digest} "
                f"does not match the current distributed binary digest "
                f"{current_digest}")

    # --- Recompute the comparison from retained bytes, or fail closed. ----
    root = identity.root
    release_path = _retained_artifact(root, artefacts["release"].get("path"))
    closure_path = _retained_artifact(root, artefacts["closure"].get("path"))
    absent = [side for side, path in (("release", release_path),
                                      ("closure", closure_path))
              if path is None]
    if absent:
        return ("equivalence witness artefacts are not retained on disk ("
                + ", ".join(absent) + "); the executable-section comparison "
                "cannot be recomputed and no authenticated comparison receipt "
                "is bound; fail closed")
    for side, path, recorded in (("release", release_path, release_digest),
                                 ("closure", closure_path, closure_digest)):
        try:
            actual = _file_sha256(path)
        except OSError as exc:
            return f"equivalence witness artefacts.{side} cannot be read: {exc}"
        if actual.lower() != recorded.lower():
            return (f"equivalence witness artefacts.{side}.sha256 {recorded} "
                    f"does not match the retained bytes ({actual})")
    recomputed_bytes = _recompute_executable_difference(
        release_path, closure_path)
    if recomputed_bytes is None:
        return ("equivalence witness retained artefacts cannot be compared as "
                "ELF executable sections; fail closed")
    if recomputed_bytes != differing:
        return (f"equivalence witness records differing_bytes={differing} but "
                f"recomputation over the retained artefacts finds "
                f"{recomputed_bytes} differing byte(s)")
    return None


def _witness_put(tree: dict, dotted: str, value: object) -> None:
    """Assign ``value`` at a dotted key path inside ``tree``."""
    node = tree
    parts = dotted.split(".")
    for part in parts[:-1]:
        child = node.get(part)
        if not isinstance(child, dict):
            child = {}
            node[part] = child
        node = child
    node[parts[-1]] = value


def _equivalence_witness(text: str) -> dict | None:
    """The receipt's equivalence witness (Markdown dotted form), or ``None``."""
    schema = EQUIVALENCE_WITNESS_SCHEMA_LABEL.search(text)
    field_found = list(_EQUIVALENCE_WITNESS_FIELD.finditer(text))
    input_found = list(_EQUIVALENCE_WITNESS_INPUT.finditer(text))
    if schema is None and not field_found and not input_found:
        return None
    witness: dict = {}
    if schema is not None:
        witness["schema"] = schema.group(1).strip().strip("`").strip()
    for found in field_found:
        key = found.group(1).lower()
        raw = found.group(2).strip().strip("`").strip()
        value: object = raw
        if key == "comparison.executable_sections_identical":
            value = raw.lower() == "true"
        elif key == "comparison.differing_bytes":
            try:
                value = int(raw.replace(",", ""))
            except ValueError:
                value = raw
        elif key == "comparison.sections":
            value = [item for item in re.split(r"[,\s]+", raw) if item]
        _witness_put(witness, key, value)
    for found in input_found:
        path = found.group(1)
        record = witness.setdefault("inputs", {}).setdefault(path, {})
        record[found.group(2).lower()] = found.group(3)
    return witness


def _superseded_sections(lines: list[str]) -> list[str]:
    """Bodies of headings whose text begins with ``Superseded``."""
    bodies: list[str] = []
    index = 0
    total = len(lines)
    while index < total:
        heading = re.match(r"^(#{1,6})\s+(.*)$", lines[index])
        if heading and re.match(r"superseded\b", heading.group(2), re.IGNORECASE):
            level = len(heading.group(1))
            body: list[str] = []
            cursor = index + 1
            while cursor < total:
                nested = re.match(r"^(#{1,6})\s", lines[cursor])
                if nested and len(nested.group(1)) <= level:
                    break
                body.append(lines[cursor])
                cursor += 1
            bodies.append("\n".join(body))
            index = cursor
        else:
            index += 1
    return bodies


def _supersession(text: str) -> tuple[bool, str | None]:
    lines = text.splitlines()
    head_region = "\n".join(lines[:SUPERSESSION_SCAN_LINES])
    for pattern, label in SUPERSESSION_MARKERS:
        if pattern.search(head_region):
            return (True, f"marker {label!r} in the first "
                          f"{SUPERSESSION_SCAN_LINES} lines")
    for body in _superseded_sections(lines):
        for pattern, label in SUPERSESSION_MARKERS:
            if pattern.search(body):
                return (True, f"marker {label!r} in a Superseded section")
    return (False, None)


def parse_markdown_receipt(text: str) -> Receipt:
    superseded, detail = _supersession(text)
    found, holds = _population_invariant(text)
    return Receipt(
        kind="md",
        safe_compatible=extract_safe_compatible(text),
        population_wide=_population_wide(text),
        invariant_found=found,
        invariant_holds=holds,
        candidate_digest=_candidate_digest(text),
        source_commit=_source_commit(text),
        equivalence_witness=_equivalence_witness(text),
        superseded=superseded,
        superseded_detail=detail,
    )


def _normalise_safe_compatible(value: object) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        normalised = value.strip().lower()
        if normalised in ("true", "false"):
            return normalised
    return None


def _project_json(data: dict) -> dict:
    """Project a full receipt object onto the fields admissibility reads."""
    def dig(*keys: str) -> object | None:
        return _nested(data, *keys)

    return {
        "sc": dig("verdict", "safe_compatible"),
        "ep": dig("closure_discipline", "exclusion_population"),
        "pw": dig("closure_discipline", "population_wide"),
        "pop": dig("closure_discipline", "population"),
        "pass": _first(dig("closure_discipline", "pass"),
                       dig("closure_discipline", "passed")),
        "fail": _first(dig("closure_discipline", "fail"),
                       dig("closure_discipline", "failed")),
        "scoped": dig("closure_discipline", "scoped"),
        "digest": dig("candidate_identity", "libcrypto_so_3_sha256"),
        "commit": _first(dig("source_commit"),
                         dig("source_identity", "repository_head"),
                         dig("source_identity", "source_commit"),
                         dig("candidate_source_commit")),
        "superseded": _first(dig("supersession", "superseded"),
                             dig("verdict", "superseded")),
        "witness": dig("equivalence_witness"),
    }


def _receipt_from_json(data: dict) -> Receipt | None:
    safe = _normalise_safe_compatible(data.get("sc"))
    if safe is None:
        # A JSON file with no verdict.safe_compatible is not a receipt.
        return None
    population = data.get("pop")
    passed = data.get("pass")
    failed = data.get("fail")
    scoped = data.get("scoped")
    numbers = (population, passed, failed, scoped)
    if all(isinstance(n, int) and not isinstance(n, bool) for n in numbers):
        invariant_found = True
        invariant_holds = passed + failed + scoped == population
    else:
        invariant_found = invariant_holds = False
    digest = data.get("digest")
    commit = data.get("commit")
    superseded = bool(data.get("superseded"))
    witness_value = data.get("witness")
    if isinstance(witness_value, dict):
        witness: dict | None = witness_value
    elif witness_value is not None:
        # Present but not an object: keep a marker so validation reports the
        # malformed shape instead of silently treating it as absent.
        witness = {}
    else:
        witness = None
    return Receipt(
        kind="json",
        safe_compatible=safe,
        population_wide=(
            data.get("ep") == "streamed-population" or data.get("pw") is True
        ),
        invariant_found=invariant_found,
        invariant_holds=invariant_holds,
        candidate_digest=digest if isinstance(digest, str) else None,
        source_commit=commit if isinstance(commit, str) else None,
        equivalence_witness=witness,
        superseded=superseded,
        superseded_detail="superseded flag in JSON" if superseded else None,
    )


class DiskLookup:
    """Resolve cited receipts against the checkout on disk."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.identity = RepoIdentity.detect(self.root)

    def _resolve(self, citation: str, citing_path: str) -> Path | None:
        candidates = [self.root / citation]
        citing_dir = (self.root / citing_path).parent
        candidates.append(citing_dir / citation)
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _jq_receipt(self, path: Path) -> Receipt | None:
        try:
            completed = subprocess.run(
                ["jq", "-c", JQ_RECEIPT_FILTER, str(path)],
                capture_output=True, text=True, check=False, timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if completed.returncode != 0:
            return None
        try:
            data = json.loads(completed.stdout)
        except ValueError:
            return None
        return _receipt_from_json(data) if isinstance(data, dict) else None

    def lookup(self, citation: str, citing_path: str) -> Receipt | None:
        """Return the cited receipt, or ``None`` when it is absent/not a receipt."""
        resolved = self._resolve(citation, citing_path)
        if resolved is None:
            return None
        if citation.endswith(".json"):
            return self._jq_receipt(resolved)
        try:
            text = resolved.read_text(encoding="utf-8")
        except OSError:
            return None
        receipt = parse_markdown_receipt(text)
        return receipt if receipt.safe_compatible is not None else None


def _permissive_identity() -> RepoIdentity:
    """Identity for in-memory fixtures: any named commit counts as an ancestor."""
    return RepoIdentity(head="test-head", ancestor_checker=lambda _commit: True)


class MemoryLookup:
    """Resolve receipts from in-memory fixtures (used by the controls)."""

    def __init__(
        self,
        md: dict[str, str] | None = None,
        js: dict[str, str] | None = None,
        identity: RepoIdentity | None = None,
    ) -> None:
        self.md = md or {}
        self.js = js or {}
        self.identity = identity or _permissive_identity()

    def lookup(self, citation: str, citing_path: str) -> Receipt | None:
        if citation.endswith(".json"):
            text = self.js.get(citation)
            if text is None:
                return None
            try:
                data = json.loads(text)
            except ValueError:
                return None
            if not isinstance(data, dict):
                return None
            return _receipt_from_json(_project_json(data))
        text = self.md.get(citation)
        if text is None:
            return None
        receipt = parse_markdown_receipt(text)
        return receipt if receipt.safe_compatible is not None else None


def scan(
    texts: dict[str, str],
    lookup: DiskLookup | MemoryLookup,
    exemptions: tuple[tuple[str, str, str, str], ...] = HISTORICAL_EXEMPTIONS,
    identity: RepoIdentity | None = None,
) -> list[Assertion]:
    """Find positive assertions and evaluate their cited receipts."""
    if identity is None:
        identity = getattr(lookup, "identity", None)
    if identity is None:
        identity = RepoIdentity.detect(REPO_ROOT)
    assertions: list[Assertion] = []
    for path in sorted(texts):
        lines = texts[path].splitlines()
        for index, line in enumerate(lines):
            if is_exempt(path, line, exemptions):
                continue
            if not is_positive(line):
                continue
            window = "\n".join(lines[index:index + 4])
            citations = list(dict.fromkeys(
                CLOSURE_RE.findall(window) + JSON_RE.findall(window)
            ))
            assertion = Assertion(path=path, line=index + 1,
                                  text=line.strip(), citations=citations)
            assertion.problem = _evaluate(assertion, lookup, identity)
            assertions.append(assertion)
    return assertions


def _evaluate(
    assertion: Assertion,
    lookup: DiskLookup | MemoryLookup,
    identity: RepoIdentity,
) -> str | None:
    recognized: list[tuple[str, Receipt]] = []
    for citation in assertion.citations:
        receipt = lookup.lookup(citation, assertion.path)
        if receipt is None:
            # An absent receipt (or a JSON file without a verdict) is not a
            # citation at all.
            continue
        recognized.append((citation, receipt))
    if not recognized:
        return "no graduation receipt cited on this line or the next three"
    for citation, receipt in recognized:
        problem = receipt.admissibility_problem(identity)
        if problem is not None:
            return f"cited receipt {citation} {problem}"
    return None


def positive_assertions() -> list[Assertion]:
    """Read every in-scope tracked Markdown file and scan it."""
    exemption_problems = verify_exemptions(REPO_ROOT)
    if exemption_problems:
        raise SystemExit(
            "claim-consistency: invalid historical exemption(s):\n  "
            + "\n  ".join(exemption_problems)
        )
    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z", "--", "docs", "README.md",
             "forensics/memory-safety"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise SystemExit(f"claim-consistency: cannot run git: {exc}")
    if completed.returncode != 0:
        raise SystemExit("claim-consistency: git ls-files failed; cannot enumerate "
                         "tracked documents")
    paths = [p for p in completed.stdout.decode("utf-8").split("\0") if p]
    texts: dict[str, str] = {}
    for path in paths:
        if not in_scope(path):
            continue
        try:
            texts[path] = (REPO_ROOT / path).read_text(encoding="utf-8")
        except OSError:
            continue
    return scan(texts, DiskLookup(REPO_ROOT))


def run_check() -> int:
    assertions = positive_assertions()
    problems = [a for a in assertions if a.problem]
    if problems:
        print(f"claim-consistency: FAIL: {len(problems)} positive SAFE_COMPATIBLE "
              f"assertion(s) not backed by an admissible receipt")
        for assertion in problems:
            print(f"  {assertion.path}:{assertion.line}: {assertion.problem}")
            print(f"    {assertion.text}")
        return 1
    print(f"claim-consistency: ok: {len(assertions)} positive SAFE_COMPATIBLE "
          f"assertion(s), each bound to an admissible receipt")
    return 0


def run_list() -> int:
    assertions = positive_assertions()
    print(f"claim-consistency: {len(assertions)} positive SAFE_COMPATIBLE "
          f"assertion(s) found")
    for assertion in assertions:
        if assertion.problem:
            status = f"NOT ADMISSIBLE: {assertion.problem}"
        else:
            status = "admissible: " + ", ".join(assertion.citations)
        print(f"{assertion.path}:{assertion.line}: {assertion.text}")
        print(f"    [{status}]")
    return 0


def run_negative_control() -> int:
    """Prove the check fires: a graduation assertion with no receipt must fail."""
    fixture = {
        "docs/FIXTURE.md": (
            "The consumer family was graduated SAFE_COMPATIBLE.\n"
        )
    }
    assertions = scan(fixture, MemoryLookup())
    detected = (
        len(assertions) == 1
        and assertions[0].problem is not None
        and "no graduation receipt" in assertions[0].problem
    )
    if not detected:
        print("claim-consistency: negative-control: FAIL: an in-memory "
              "graduation claim with no receipt was not detected")
        return 1
    print("claim-consistency: negative-control: ok (a graduation claim with no "
          "receipt is detected)")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="enforce receipt admissibility (positive verdict, "
                             "population-wide invariant, current identity, not "
                             "superseded); the default")
    parser.add_argument("--list", action="store_true",
                        help="list the positive assertions and their admissibility")
    parser.add_argument("--negative-control", action="store_true",
                        help="prove the check detects an uncited graduation claim")
    args = parser.parse_args(argv)
    if args.negative_control:
        return run_negative_control()
    if args.list:
        return run_list()
    return run_check()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
