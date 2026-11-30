#!/usr/bin/env python3
"""openssl-rs — a release receipt must agree with itself and with the lifecycle.

Why this gate exists
--------------------
`render_docs.py --check` proves that a document agrees with the *inputs* it is
rendered from.  It does not prove that an input agrees with itself.  The
0.0.51 publish receipt shipped four contradictions that a document/evidence
comparison cannot see:

    status: PUBLISHED                 release_process: nothing was uploaded
    registry_verification: VERIFIED   download_sha256_recomputed: PENDING
    packaging.crate_path_note:        no publish has run
    non_claims:                       every package detail is pending

The README carried the same stale story in hand-written prose outside its
generated blocks.  This tool reads the receipts and that prose and refuses the
four contradiction classes, one stable code per class:

* ``RS_PUBLISHED_WITH_PREPUBLICATION_CLAIM`` — a receipt says ``PUBLISHED``
  while ``release_process``, ``disclosure``, a ``packaging.*note`` or a
  ``non_claims`` entry still asserts a pre-publication state (no upload, status
  pending, pre-publish, ...).  When the associated build receipt asserts a
  released identity, the same rule covers its ``status``, ``published_as`` and
  ``crate_package`` fields: a released build that still says "pending publish"
  is the same contradiction (this is what the 0.0.51 build receipt carried after
  the publish receipt was corrected).
* ``RS_VERIFIED_WITHOUT_RECOMPUTED_HASH`` — ``registry_verification.status`` is
  ``VERIFIED`` but ``download_sha256_recomputed`` is absent, ``PENDING``,
  ``NOT_RUN`` or unequal to ``checksum``; or the download verification says it
  did not run.
* ``RS_TREE_EQUIVALENCE_UNPROVEN`` — a receipt claims the packaging tree equals
  the release tree without a digest value recorded at the released commit, or a
  released build receipt names a different source commit than its publish
  receipt without a stated reconciliation.  A ``release_tree_digest_recomputed_at``
  that names a working tree (or no commit at all) is refused even when the
  publish receipt states the same digest: the receipt that carries the
  recomputation field must name the released commit.
* ``RS_DOC_CONTRADICTS_LIFECYCLE`` — README prose outside the generated blocks
  says a published version is unreleased, not pushed, or checksum-pending.
* ``RS_LIFECYCLE_UNEARNED`` — the receipt declares a lifecycle state higher than
  the events its own fields evidence.  ``PUBLISHED``/``RELEASED`` normalise to
  ``VERIFIED``; each step needs the previous step's record, and a verified
  download additionally needs a well-formed checksum and a matching recomputed
  hash, so a claim cannot exceed its evidence.
* ``RS_INSTRUMENT_DENIES_EVIDENCED_EVENT`` — an
  ``instruments_not_run_at_this_identity`` entry denies an event (upload, or the
  registry download check) that the same receipt evidences.  Before this code,
  both 0.0.51 and 0.0.52 listed the upload as not run after it had run.

The supersede rule (code 4)
---------------------------
A correction record is allowed to quote the false text it corrects.  Text inside
a *marked* supersede/correction sentence or paragraph is non-asserting:

  * a paragraph whose first sentence begins ``Superseded`` / ``Correction``
    (markdown emphasis and ``>`` markers allowed), or
  * a sentence whose first word is ``Superseded`` / ``Superseding`` /
    ``Correction`` / ``Corrected``.

This is deliberately narrow: it exempts one explicitly marked unit, not "any
text mentioning an old version".  An unqualified copy of the same claim fails.
The rule is applied to README prose and to receipt fields that carry the same
correction record (the 0.0.51 disclosure explicitly supersedes its pre-publish
text), never as a general escape hatch.

test-baseline.json
------------------
The baseline is a single current record.  It is read and applied to the newest
published version as a corroborating identity witness: the build receipt's
measured source commit and the baseline's ``source_commit`` must name the same
tree.  A mismatch is a code-3 refusal, because a released build has then named a
second, unreconciled source identity.

Usage
-----
    python3 forensics/tools/release_state.py             # check the repository
    python3 forensics/tools/release_state.py --list      # print the codes
    python3 forensics/tools/release_state.py --version 0.0.51

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))

from atlas_common import REPO_ROOT  # noqa: E402
import build_identity  # noqa: E402

ATLAS = Path("forensics/memory-safety/campaign/safe-c33/atlas-refresh")
README = Path("README.md")
BASELINE = ATLAS / "test-baseline.json"

RS_PUBLISHED_WITH_PREPUBLICATION_CLAIM = "RS_PUBLISHED_WITH_PREPUBLICATION_CLAIM"
RS_VERIFIED_WITHOUT_RECOMPUTED_HASH = "RS_VERIFIED_WITHOUT_RECOMPUTED_HASH"
RS_TREE_EQUIVALENCE_UNPROVEN = "RS_TREE_EQUIVALENCE_UNPROVEN"
RS_DOC_CONTRADICTS_LIFECYCLE = "RS_DOC_CONTRADICTS_LIFECYCLE"
RS_LIFECYCLE_UNEARNED = "RS_LIFECYCLE_UNEARNED"
RS_INSTRUMENT_DENIES_EVIDENCED_EVENT = "RS_INSTRUMENT_DENIES_EVIDENCED_EVENT"
RS_BUILD_INPUT_MISMATCH = "RS_BUILD_INPUT_MISMATCH"

CODES: tuple[str, ...] = (
    RS_PUBLISHED_WITH_PREPUBLICATION_CLAIM,
    RS_VERIFIED_WITHOUT_RECOMPUTED_HASH,
    RS_TREE_EQUIVALENCE_UNPROVEN,
    RS_DOC_CONTRADICTS_LIFECYCLE,
    RS_LIFECYCLE_UNEARNED,
    RS_INSTRUMENT_DENIES_EVIDENCED_EVENT,
    RS_BUILD_INPUT_MISMATCH,
)

GENERATED_BEGIN = re.compile(r"<!--\s*BEGIN GENERATED\b.*?-->")
GENERATED_END = re.compile(r"<!--\s*END GENERATED\b.*?-->")


@dataclass(frozen=True)
class Finding:
    code: str
    version: str
    field: str
    detail: str

    def render(self) -> str:
        return f"[{self.code}] {self.version}: {self.field}: {self.detail}"


# ---------------------------------------------------------------------------
# Shared text helpers
# ---------------------------------------------------------------------------

_CORRECTION_MARK = re.compile(
    r"^[\s>*_`\"'(\[]*(?:\*\*|__)?\s*"
    r"(?:supersed(?:ed|ing)|correction|corrected)\b",
    re.IGNORECASE,
)

_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(_as_text(v) for _k, v in sorted(value.items()) if v is not None)
    if isinstance(value, (list, tuple)):
        return " ".join(_as_text(v) for v in value)
    return str(value)


def _sentences(text: str) -> list[str]:
    flat = re.sub(r"\s+", " ", text).strip()
    return [s for s in _SENTENCE_SPLIT.split(flat) if s]


def is_correction_marker(sentence: str) -> bool:
    """True when a sentence begins with an explicit supersede/correction mark."""
    return bool(_CORRECTION_MARK.match(sentence))


def asserting_sentences(text: str) -> list[str]:
    """Sentences that are not inside an explicitly marked correction."""
    return [s for s in _sentences(text) if not is_correction_marker(s)]


def readme_prose(text: str) -> str:
    """README text with every ``BEGIN/END GENERATED`` block removed, inclusive."""
    kept: list[str] = []
    inside = False
    for line in text.splitlines():
        if GENERATED_BEGIN.search(line):
            inside = True
            continue
        if GENERATED_END.search(line):
            inside = False
            continue
        if not inside:
            kept.append(line)
    return "\n".join(kept)


def _snippet(text: str, limit: int = 140) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# Code 1: PUBLISHED beside a pre-publication assertion
# ---------------------------------------------------------------------------

_PREPUBLICATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bno\s+(?:cargo\s+)?(?:publish|upload|push)\b", re.I),
    re.compile(r"\bno\s+(?:release\s+)?(?:commit|tag)\b[^.]{0,50}\b(?:push|upload)\b", re.I),
    re.compile(r"\bnothing\s+(?:has|was|had)\s+(?:been\s+)?(?:uploaded|published|pushed)\b", re.I),
    re.compile(r"\b(?:has|have|had)\s+not\s+(?:yet\s+)?(?:been\s+)?"
               r"(?:uploaded|published|pushed)\b", re.I),
    re.compile(r"\b(?:was|is|are|were)\s+not\s+(?:yet\s+)?(?:been\s+)?"
               r"(?:uploaded|published|pushed)\b", re.I),
    re.compile(r"\bnot\s+(?:yet\s+)?(?:been\s+)?(?:uploaded|published|pushed)\b", re.I),
    re.compile(r"\bis\s+(?:still\s+)?pre-?publish\b", re.I),
    re.compile(r"\bpending\s+publish\b", re.I),
    re.compile(r"^\s*(?:still\s+)?pending\b", re.I),
    re.compile(r"\bpre-?publication\s+state\b", re.I),
    # NOT_RUN is a valid verdict for a BOUNDARY/SEAL gate, so it is not, by
    # itself, a pre-publication claim.  Only the publication vocabulary counts
    # here; a download that did not run is code 2's subject.
    re.compile(r"\bstatus\s+(?:PENDING|unpublished|unreleased)\b", re.I),
    re.compile(r"\b(?:checksum|upload|publish|release|packaging|details?)\b"
               r"[^.\n]{0,40}?\b(?:is|are|remains?)\s+(?:still\s+)?"
               r"(?:PENDING|unpublished|unreleased)\b", re.I),
    re.compile(r"\b(?:is|are|remains?)\s+(?:still\s+)?"
               r"(?:PENDING|unpublished|unreleased)\b", re.I),
    re.compile(r"\bchecksum\s+(?:is|was|remains?)\s+(?:deliberately\s+|still\s+)?"
               r"(?:PENDING|pending)\b", re.I),
    re.compile(r"\bchecksum\b[^.\n]{0,20}?\brecorded\s+as\s+(?:PENDING|pending)\b", re.I),
    re.compile(r"\bno\b[^.\n]{0,30}?\b(?:package|upload|publish)\b"
               r"[^.\n]{0,30}?\b(?:produced|created|uploaded|published|occurred)\b", re.I),
    # A "VERIFIED" registry block that still says the payload was never seen is
    # the 0.0.52 defect: the note predates the upload and the status postdates
    # it.  Both statements are about the same event and cannot both be true.
    re.compile(r"\bno\s+(?:registry\s+)?payload\b[^.\n]{0,40}?"
               r"\b(?:observed|retrieved|downloaded|seen|available)\b", re.I),
    re.compile(r"\b(?:not|never)\s+(?:yet\s+)?"
               r"\b(?:observed|retrieved|downloaded|seen)\b", re.I),
    # Container publication is a lifecycle event with the same shape.
    re.compile(r"\bno\s+(?:container\s+)?image\b[^.\n]{0,40}?"
               r"\b(?:built|pushed|published)\b", re.I),
    re.compile(r"\b(?:image|container)\b[^.\n]{0,30}?"
               r"\b(?:not|never)\s+(?:been\s+)?(?:built|pushed|published)\b", re.I),
)


def _prepublication_assertions(text: str) -> list[str]:
    hits: list[str] = []
    # A field whose whole value is a placeholder is itself the assertion.
    if text.strip().strip("`*_ '").upper() in {
        "PENDING", "NOT_RUN", "NOT RUN", "UNPUBLISHED", "UNRELEASED",
    }:
        hits.append(text.strip())
    for sentence in asserting_sentences(text):
        for pattern in _PREPUBLICATION_PATTERNS:
            match = pattern.search(sentence)
            if match:
                hits.append(match.group(0).strip())
                break
    return hits


def _publish_text_fields(publish: dict) -> Iterable[tuple[str, str]]:
    release_process = publish.get("release_process")
    if isinstance(release_process, dict):
        for key, value in sorted(release_process.items()):
            yield f"release_process.{key}", _as_text(value)
    elif release_process is not None:
        yield "release_process", _as_text(release_process)

    if "disclosure" in publish:
        yield "disclosure", _as_text(publish.get("disclosure"))

    packaging = publish.get("packaging")
    if isinstance(packaging, dict):
        for key, value in sorted(packaging.items()):
            if "note" in key.lower() or "status" in key.lower():
                yield f"packaging.{key}", _as_text(value)

    for index, entry in enumerate(publish.get("non_claims") or []):
        yield f"non_claims[{index}]", _as_text(entry)

    # The registry block's own prose is part of the claim.  A note describing a
    # pre-upload state beside ``status: VERIFIED`` is a contradiction whether it
    # lives in ``release_process`` or here.
    verification = publish.get("registry_verification")
    if isinstance(verification, dict):
        for key, value in sorted(verification.items()):
            if "superseded" in key.lower():
                continue  # an explicitly marked correction is non-asserting
            if "note" in key.lower() or "verification" in key.lower():
                yield f"registry_verification.{key}", _as_text(value)

    # Container publication, where recorded, follows the same rule.
    container = publish.get("container_package")
    if isinstance(container, dict):
        for key, value in sorted(container.items()):
            if "superseded" in key.lower():
                continue
            if "note" in key.lower() or "status" in key.lower():
                yield f"container_package.{key}", _as_text(value)


def _build_text_fields(build: dict) -> Iterable[tuple[str, str]]:
    """The build receipt's publication-lifecycle fields.

    A candidate build that explicitly says it is pending is not making a
    lifecycle claim; only a build that asserts a released identity has to agree
    with the publish receipt, so the caller scans only those.
    """
    yield "status", _as_text(build.get("status"))
    yield "published_as", _as_text(build.get("published_as"))
    crate_package = build.get("crate_package")
    if isinstance(crate_package, dict):
        for key, value in sorted(crate_package.items()):
            if key.lower() in {"status", "note", "path"} or "note" in key.lower():
                yield f"crate_package.{key}", _as_text(value)


def _check_published_prepublication(
    version: str, publish: dict, build: dict | None = None
) -> list[Finding]:
    if str(publish.get("status", "")).upper() != "PUBLISHED":
        return []
    fields = list(_publish_text_fields(publish))
    if isinstance(build, dict) and _release_claiming_build(build):
        fields.extend(_build_text_fields(build))
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for field, text in fields:
        for claim in _prepublication_assertions(text):
            key = (field, claim.lower())
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                RS_PUBLISHED_WITH_PREPUBLICATION_CLAIM,
                version,
                field,
                f"status is PUBLISHED but {field} still asserts a pre-publication "
                f"state: {claim!r}",
            ))
    return findings


# ---------------------------------------------------------------------------
# Code 2: VERIFIED without a matching recomputed download hash
# ---------------------------------------------------------------------------

_NOT_RUN = re.compile(r"\bNOT[ _]RUN\b|\bnot[ _]run\b", re.IGNORECASE)


def _check_registry_verification(version: str, publish: dict) -> list[Finding]:
    verification = publish.get("registry_verification")
    if not isinstance(verification, dict):
        return []

    findings: list[Finding] = []
    status = str(verification.get("status", "")).upper()
    recomputed = verification.get("download_sha256_recomputed")
    checksum = verification.get("checksum")
    download_text = _as_text(verification.get("download_verification"))

    if status == "VERIFIED":
        if not _is_hex64(checksum):
            findings.append(Finding(
                RS_VERIFIED_WITHOUT_RECOMPUTED_HASH, version,
                "registry_verification.checksum",
                f"status is VERIFIED but the registry checksum {checksum!r} is not a "
                "64-hex-digit SHA-256",
            ))
        if not isinstance(recomputed, str) or not recomputed.strip():
            findings.append(Finding(
                RS_VERIFIED_WITHOUT_RECOMPUTED_HASH, version,
                "registry_verification.download_sha256_recomputed",
                "status is VERIFIED but no recomputed download hash is recorded",
            ))
        elif recomputed.strip().upper() in {"PENDING", "NOT_RUN", "NOT RUN"}:
            findings.append(Finding(
                RS_VERIFIED_WITHOUT_RECOMPUTED_HASH, version,
                "registry_verification.download_sha256_recomputed",
                f"status is VERIFIED but the recomputed hash is {recomputed!r}",
            ))
        elif not _is_hex64(recomputed):
            findings.append(Finding(
                RS_VERIFIED_WITHOUT_RECOMPUTED_HASH, version,
                "registry_verification.download_sha256_recomputed",
                f"the recomputed hash {recomputed!r} is not a 64-hex-digit SHA-256",
            ))
        elif not isinstance(checksum, str) or recomputed.strip().lower() != checksum.strip().lower():
            findings.append(Finding(
                RS_VERIFIED_WITHOUT_RECOMPUTED_HASH, version,
                "registry_verification.download_sha256_recomputed",
                f"recomputed hash {recomputed!r} differs from registry checksum "
                f"{checksum!r}",
            ))
        if not download_text or _NOT_RUN.search(download_text):
            findings.append(Finding(
                RS_VERIFIED_WITHOUT_RECOMPUTED_HASH, version,
                "registry_verification.download_verification",
                f"status is VERIFIED but download verification says {download_text!r}",
            ))
    elif download_text and _NOT_RUN.search(download_text):
        findings.append(Finding(
            RS_VERIFIED_WITHOUT_RECOMPUTED_HASH, version,
            "registry_verification.download_verification",
            f"download verification says {download_text!r}",
        ))
    return findings


# ---------------------------------------------------------------------------
# A typed lifecycle: a claim may never exceed the events the receipt evidences
# ---------------------------------------------------------------------------
#
# The contradiction classes above are the symptoms.  The defect is that a
# receipt had no notion of a *state*, so a field written before an event could
# survive beside a field written after it.  This section gives the receipt an
# ordered lifecycle and requires the declared state to be earned:
#
#   PREPARED  ->  TAGGED  ->  UPLOADED  ->  VERIFIED
#
# A receipt may declare a state only when the evidence for every earlier state
# is present and none of the prose denies it.  This is Article 1 of the earned
# trust constitution (a claim may not exceed its evidence) applied to the
# release record itself.

LIFECYCLE_ORDER: tuple[str, ...] = ("PREPARED", "TAGGED", "UPLOADED", "VERIFIED")
_RANK = {state: rank for rank, state in enumerate(LIFECYCLE_ORDER)}

# "PUBLISHED" is the receipt's terminal claim; it is earned at VERIFIED, since
# the only post-upload event the receipt can itself evidence is the verified
# download.
_DECLARED_ALIASES = {"PUBLISHED": "VERIFIED", "RELEASED": "VERIFIED"}

_UPLOAD_NOT_RUN = re.compile(
    r"\b(?:upload|publish)\b[^.;]{0,40}?\b(?:not[ _]run|PENDING|no\s+upload)\b"
    r"|\bno\s+upload\b[^.;]{0,20}?\b(?:performed|occurred|run|done)\b",
    re.IGNORECASE,
)
# The event's *key* already names it, so a value that negates the event ("Not yet
# performed", "nothing was uploaded") must count as not-run even when the value
# does not repeat the word "upload".  A bare "not" is enough: every positive
# form the receipts use ("cargo publish succeeded", "the registry served the
# payload") is written without it.
_NEGATED = re.compile(r"\b(?:not|never|no|nothing|pending|unrun)\b", re.IGNORECASE)
_REGISTRY_NOT_RUN = re.compile(
    r"\b(?:registry|download|checksum)\b[^.;]{0,50}?"
    r"\b(?:not[ _]run|PENDING|not\s+performed|not\s+verified)\b",
    re.IGNORECASE,
)


def declared_lifecycle(publish: dict) -> str:
    """The state the receipt asserts, normalised to the ordered vocabulary."""
    explicit = str(publish.get("lifecycle", "")).upper()
    if explicit in _RANK:
        return explicit
    status = str(publish.get("status", "")).upper()
    if status in _RANK:
        return status
    return _DECLARED_ALIASES.get(status, "PREPARED")


def evidenced_lifecycle(publish: dict) -> str:
    """The highest state the receipt's own fields *evidence*.

    This is deliberately conservative: an event counts only when its record is
    present and the surrounding prose does not deny it.
    """
    state = "PREPARED"
    process = publish.get("release_process")
    process = process if isinstance(process, dict) else {}
    source = publish.get("source_identity")
    source = source if isinstance(source, dict) else {}
    verification = publish.get("registry_verification")
    verification = verification if isinstance(verification, dict) else {}
    packaging = publish.get("packaging")
    packaging = packaging if isinstance(packaging, dict) else {}

    # TAGGED: a tag is named.  Older receipts carry it on the source identity.
    tag = _as_text(process.get("tag")) or _as_text(source.get("tag"))
    if tag.strip() and not _NOT_RUN.search(tag) and not _NEGATED.search(tag):
        state = "TAGGED"

    # UPLOADED: the registry records the version, or the receipt records an
    # upload.  A registry ``published_at``/``checksum`` for this version is
    # stronger evidence than a prose claim, so either suffices.
    upload = _as_text(process.get("upload"))
    uploaded = bool(verification.get("published_at")) or _is_hex64(
        verification.get("checksum")
    ) or _is_hex64(packaging.get("crate_sha256"))
    if (
        upload
        and not _UPLOAD_NOT_RUN.search(upload)
        and not _NEGATED.search(upload)
    ) or uploaded:
        state = "UPLOADED"

    # VERIFIED: a registry checksum and a downloaded payload that was re-hashed
    # to the same value and not reported as not-run.  The ``status`` field is
    # optional in the older schema; the hashes are what carry the evidence.
    recomputed = verification.get("download_sha256_recomputed")
    download_text = _as_text(verification.get("download_verification"))
    declared_status = str(verification.get("status", "")).upper()
    if (
        declared_status in {"", "VERIFIED"}
        and _is_hex64(verification.get("checksum"))
        and _is_hex64(recomputed)
        and str(recomputed).strip().lower() == str(verification.get("checksum")).strip().lower()
        and download_text
        and not _NOT_RUN.search(download_text)
    ):
        state = "VERIFIED"
    return state


def _check_lifecycle_evidence(version: str, publish: dict) -> list[Finding]:
    """Refuse a declared state that the receipt has not earned."""
    declared = declared_lifecycle(publish)
    evidenced = evidenced_lifecycle(publish)
    if _RANK[declared] <= _RANK[evidenced]:
        return []
    return [Finding(
        RS_LIFECYCLE_UNEARNED, version,
        "lifecycle",
        f"declared state {declared} exceeds the evidenced state {evidenced}",
    )]


def _check_instrument_ledger(version: str, publish: dict) -> list[Finding]:
    """An ``instruments_not_run`` entry may not deny an evidenced event.

    ``instruments_not_run_at_this_identity`` is a list of things that were not
    done.  It is a *claim* like any other, and it is exactly where 0.0.51 and
    0.0.52 kept saying the upload had not run after it had.
    """
    entries = publish.get("instruments_not_run_at_this_identity") or []
    if not isinstance(entries, list):
        return []
    evidenced = _RANK[evidenced_lifecycle(publish)]
    findings: list[Finding] = []
    for index, entry in enumerate(entries):
        text = _as_text(entry)
        if any(is_correction_marker(sentence) for sentence in _sentences(text)):
            continue
        if evidenced >= _RANK["UPLOADED"] and _UPLOAD_NOT_RUN.search(text):
            findings.append(Finding(
                RS_INSTRUMENT_DENIES_EVIDENCED_EVENT, version,
                f"instruments_not_run_at_this_identity[{index}]",
                f"the receipt evidences an upload but the entry says {_snippet(text)!r}",
            ))
        if evidenced >= _RANK["VERIFIED"] and _REGISTRY_NOT_RUN.search(text):
            findings.append(Finding(
                RS_INSTRUMENT_DENIES_EVIDENCED_EVENT, version,
                f"instruments_not_run_at_this_identity[{index}]",
                f"the receipt evidences a verified download but the entry says "
                f"{_snippet(text)!r}",
            ))
    return findings


# ---------------------------------------------------------------------------
# Code 3: a tree-equivalence claim without a released-commit digest
# ---------------------------------------------------------------------------

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX64_ANY = re.compile(r"\b[0-9a-fA-F]{64}\b")
_EQUIVALENCE_NOTE = re.compile(
    r"(?:packaging|release)[- ]tree[^.]{0,120}?"
    r"(?:identical|equals|same\s+tree|same\s+content\s+identity)"
    r"|(?:identical|equals|same\s+tree)\b[^.]{0,80}?"
    r"(?:packaging|release)[- ]tree",
    re.IGNORECASE | re.DOTALL,
)
_TREE_DIGEST_IN_NOTE = re.compile(
    r"(?:packaging|release)[- ]tree(?:[- ]digest)?[^.]{0,100}?"
    r"\b(?P<digest>[0-9a-fA-F]{64})\b",
    re.IGNORECASE | re.DOTALL,
)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.match(value.strip()))


def _commit_matches(left: Any, right: Any) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    left, right = left.strip().lower(), right.strip().lower()
    if len(left) < 7 or len(right) < 7:
        return False
    return left.startswith(right) or right.startswith(left)


def _release_claiming_build(build: dict | None) -> bool:
    """A build asserts a released identity rather than merely a candidate one."""
    if not isinstance(build, dict):
        return False
    source = build.get("source_identity") or {}
    return (
        str(build.get("status", "")).upper() == "RELEASED"
        or bool(build.get("release_commit"))
        or bool(source.get("release_tree_digest_recomputed_at"))
    )


def _build_source_commits(build: dict | None) -> list[str]:
    if not isinstance(build, dict):
        return []
    source = build.get("source_identity") or {}
    values = [
        build.get("release_commit"),
        source.get("measured_source_commit"),
        source.get("build_head"),
        source.get("build_ran_at_head"),
        source.get("install_source_commit"),
    ]
    return [v.strip() for v in values if isinstance(v, str) and v.strip()]


def _publish_source_commits(publish: dict) -> list[str]:
    source = publish.get("source_identity") or {}
    values = [
        source.get("commit"),
        source.get("candidate_commit"),
        source.get("release_commit"),
    ]
    return [v.strip() for v in values if isinstance(v, str) and v.strip()]


def _publish_reconciliation_text(publish: dict) -> str:
    source = publish.get("source_identity") or {}
    parts = [_as_text(source)]
    packaging = publish.get("packaging") or {}
    parts.extend(_as_text(v) for k, v in sorted(packaging.items())
                 if "note" in k.lower() or "status" in k.lower())
    parts.append(_as_text(publish.get("reconciliation")))
    return " ".join(parts)


def _equivalence_claim(publish: dict, build: dict | None) -> bool:
    source = publish.get("source_identity") or {}
    if _is_hex64(source.get("release_tree_digest")):
        return True
    if source.get("release_tree_digest_recomputed_at") is not None:
        return True
    if _EQUIVALENCE_NOTE.search(_as_text(source)):
        return True
    if _release_claiming_build(build):
        build_source = build.get("source_identity") or {}  # type: ignore[union-attr]
        if _is_hex64(build_source.get("release_tree_digest")):
            return True
        if build_source.get("release_tree_digest_recomputed_at") is not None:
            return True
        if _EQUIVALENCE_NOTE.search(_as_text(build_source)):
            return True
    return False


def _digest_recorded_at_release(publish: dict, build: dict | None) -> bool:
    source = publish.get("source_identity") or {}
    if not isinstance(source.get("commit"), str) or not source.get("commit", "").strip():
        return False
    if _is_hex64(source.get("release_tree_digest")):
        return True
    if _TREE_DIGEST_IN_NOTE.search(_as_text(source)):
        return True

    if isinstance(build, dict) and _release_claiming_build(build):
        build_source = build.get("source_identity") or {}
        digest = build_source.get("release_tree_digest")
        recomputed_at = build_source.get("release_tree_digest_recomputed_at")
        if _is_hex64(digest) and isinstance(recomputed_at, str):
            if any(_commit_matches(recomputed_at, c) for c in _publish_source_commits(publish)):
                return True
            if _commit_matches(recomputed_at, build.get("release_commit")):
                return True

    # A publish receipt may reconcile explicitly to the build receipt by naming
    # it and carrying the same digest.
    text = _publish_reconciliation_text(publish)
    build_digest = ((build or {}).get("source_identity") or {}).get("release_tree_digest")
    if _is_hex64(build_digest) and build_digest.lower() in text.lower():
        return True
    return False


def _stated_reconciliation(version: str, publish: dict, build: dict) -> bool:
    publish_commits = _publish_source_commits(publish)
    build_commits = _build_source_commits(build)
    if any(_commit_matches(b, p) for b in build_commits for p in publish_commits):
        return True

    text = _publish_reconciliation_text(publish)
    if _as_text(publish.get("reconciliation")).strip():
        return True
    if _as_text(build.get("reconciliation")).strip():
        return True
    if f"build-{version}.json" in text or f"build-{version}" in text:
        return True
    for commit in build_commits:
        if commit.lower() in text.lower():
            return True

    build_source = build.get("source_identity") or {}
    digest = build_source.get("release_tree_digest")
    if _is_hex64(digest) and digest.lower() in text.lower():
        return True
    recomputed_at = build_source.get("release_tree_digest_recomputed_at")
    if isinstance(recomputed_at, str) and any(
        _commit_matches(recomputed_at, p) for p in publish_commits
    ):
        return True
    return False


def _check_build_input_identity(
    version: str, build: dict | None, root: Path
) -> list[Finding]:
    """The build receipt's build-input identity must match the manifest it names.

    This is the cheap pre-filter in front of the reproducible DSO digest, and it
    is checkable without a rebuild: the receipt names a committed manifest, and
    the manifest carries the root over every input cargo recorded.  A receipt
    that names a manifest whose root, input count or profile disagrees is
    refused.  A manifest whose own ``inputs`` list does not re-hash to its
    recorded ``root`` is refused as internally inconsistent, never trusted; a
    consistent edit to the receipt and the manifest's ``root`` field alone can
    therefore no longer pass.  A manifest present for the version under check
    but unbound by the receipt is refused too: the artefact then has no single
    build-input identity.
    """
    if not isinstance(build, dict):
        return []
    block = build.get("build_input_identity")
    if block is None:
        # The block is mandatory only when a manifest exists for this version;
        # an older release with no committed manifest is not made invalid.
        if (root / ATLAS / f"build-inputs-{version}-release.json").is_file():
            return [Finding(
                RS_BUILD_INPUT_MISMATCH, version, "build_input_identity",
                "the manifest exists but the receipt does not bind it",
            )]
        return []
    if not isinstance(block, dict):
        return [Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity",
            "the field is present but is not an object",
        )]
    name = block.get("manifest")
    if not isinstance(name, str) or not name.strip():
        return [Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.manifest",
            "no build-input manifest is named",
        )]
    path = root / ATLAS / Path(name).name
    if not path.is_file():
        return [Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.manifest",
            f"the named manifest {name!r} is absent",
        )]
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return [Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.manifest",
            f"the manifest is unreadable: {error}",
        )]
    findings: list[Finding] = []
    if document.get("schema") not in (
        "openssl-rs.build-input-identity/v1",
        "openssl-rs.build-input-identity/v2",
    ):
        findings.append(Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.manifest",
            f"the manifest schema is {document.get('schema')!r}",
        ))
    # A manifest must be internally consistent: its own ``inputs`` list, re-hashed
    # with the canonical root, must reproduce the recorded ``root``.  Otherwise a
    # consistent edit to the receipt and the manifest's ``root`` field would pass
    # without ever touching a built input.
    inputs = document.get("inputs")
    if isinstance(inputs, list) and all(
        isinstance(item, dict)
        and isinstance(item.get("path"), str)
        and isinstance(item.get("sha256"), str)
        for item in inputs
    ):
        recomputed = build_identity._root(
            [(item["path"], item["sha256"]) for item in inputs]
        )
        if recomputed != str(document.get("root") or ""):
            findings.append(Finding(
                RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.root",
                f"the manifest's inputs do not hash to its recorded root: "
                f"recomputed {recomputed[:16]}…, recorded "
                f"{str(document.get('root'))[:16]}…",
            ))
    else:
        findings.append(Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.manifest",
            "the manifest has no well-formed inputs list",
        ))
    # A v2 manifest additionally declares families; each must reproduce its own
    # root, and the combined root must cover every family entry.  Without this, a
    # family could be edited without moving any root the release gate checks.
    families = document.get("families")
    if families is not None:
        if not isinstance(families, list) or not families:
            findings.append(Finding(
                RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.families",
                "the manifest declares an empty or malformed families list",
            ))
        else:
            combined: list[tuple[str, str]] = []
            for family in families:
                entries = family.get("inputs") if isinstance(family, dict) else None
                if not isinstance(entries, list) or not all(
                    isinstance(item, dict)
                    and isinstance(item.get("path"), str)
                    and isinstance(item.get("sha256"), str)
                    for item in entries
                ):
                    findings.append(Finding(
                        RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.families",
                        f"family {family.get('name')!r} has no well-formed inputs list",
                    ))
                    continue
                recomputed_family = build_identity._root(
                    [(item["path"], item["sha256"]) for item in entries]
                )
                if recomputed_family != str(family.get("root") or ""):
                    findings.append(Finding(
                        RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.families",
                        f"family {family.get('name')!r} inputs do not hash to its root: "
                        f"recomputed {recomputed_family[:16]}…, recorded "
                        f"{str(family.get('root'))[:16]}…",
                    ))
                combined.extend(
                    (f"{family.get('name')}/{item['path']}", item["sha256"])
                    for item in entries
                )
            manifest_root = document.get("manifest_root")
            if manifest_root is not None and combined:
                if build_identity._root(combined) != str(manifest_root):
                    findings.append(Finding(
                        RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.families",
                        "the family entries do not hash to the recorded manifest_root",
                    ))
    if str(document.get("root") or "") != str(block.get("root") or ""):
        findings.append(Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.root",
            f"the receipt records {block.get('root')!r}; the manifest records "
            f"{document.get('root')!r}",
        ))
    if int(document.get("input_count") or -1) != int(block.get("input_count") or -2):
        findings.append(Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.input_count",
            f"the receipt records {block.get('input_count')!r}; the manifest records "
            f"{document.get('input_count')!r}",
        ))
    if str(document.get("profile") or "") != str(block.get("profile") or ""):
        findings.append(Finding(
            RS_BUILD_INPUT_MISMATCH, version, "build_input_identity.profile",
            f"the receipt records {block.get('profile')!r}; the manifest records "
            f"{document.get('profile')!r}",
        ))
    return findings


def _check_tree_equivalence(
    version: str,
    publish: dict,
    build: dict | None,
    baseline: dict | None,
) -> list[Finding]:
    findings: list[Finding] = []
    if _equivalence_claim(publish, build) and not _digest_recorded_at_release(publish, build):
        findings.append(Finding(
            RS_TREE_EQUIVALENCE_UNPROVEN, version,
            "source_identity (publish/build)",
            "a packaging-tree/release-tree equivalence is claimed, but no digest "
            "value is recorded at the released commit",
        ))

    if isinstance(build, dict) and _release_claiming_build(build):
        build_source = build.get("source_identity") or {}
        recomputed_at = build_source.get("release_tree_digest_recomputed_at")
        if isinstance(recomputed_at, str) and recomputed_at.strip():
            publish_commits = _publish_source_commits(publish)
            named = re.search(r"\b[0-9a-fA-F]{7,40}\b", recomputed_at)
            if named is None or not any(
                _commit_matches(named.group(0), commit) for commit in publish_commits
            ):
                findings.append(Finding(
                    RS_TREE_EQUIVALENCE_UNPROVEN, version,
                    "build-%s.source_identity.release_tree_digest_recomputed_at" % version,
                    "the digest is not recorded at the released commit %r: %r"
                    % (publish_commits, recomputed_at),
                ))

        publish_commits = _publish_source_commits(publish)
        build_commits = _build_source_commits(build)
        if not any(_commit_matches(b, p) for b in build_commits for p in publish_commits):
            if not _stated_reconciliation(version, publish, build):
                findings.append(Finding(
                    RS_TREE_EQUIVALENCE_UNPROVEN, version,
                    "build-%s.source_identity.measured_source_commit" % version,
                    "build source identity %r differs from publish source identity "
                    "%r with no stated reconciliation"
                    % (build_commits, publish_commits),
                ))

    if isinstance(build, dict) and isinstance(baseline, dict):
        measured = (build.get("source_identity") or {}).get("measured_source_commit")
        baseline_commit = baseline.get("source_commit")
        if (
            isinstance(measured, str)
            and isinstance(baseline_commit, str)
            and not _commit_matches(measured, baseline_commit)
        ):
            findings.append(Finding(
                RS_TREE_EQUIVALENCE_UNPROVEN, version,
                "build-%s.source_identity.measured_source_commit" % version,
                f"build measured {measured!r} but test-baseline.json names "
                f"{baseline_commit!r}",
            ))
    return findings


# ---------------------------------------------------------------------------
# Code 4: README prose contradicts the published lifecycle
# ---------------------------------------------------------------------------

_LIFECYCLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bunpublished\b", re.I),
    re.compile(r"\bunreleased\b", re.I),
    re.compile(r"\bnot\s+(?:yet\s+)?(?:been\s+)?(?:published|released|pushed|uploaded)\b", re.I),
    re.compile(r"\bno\s+(?:release\s+)?(?:commit|tag)\b[^.]{0,50}\b(?:push|upload)\b", re.I),
    re.compile(r"\bno\s+(?:release\s+)?(?:push|upload|publish)\b", re.I),
    re.compile(r"\bno\s+upload\s+(?:has|had)\s+(?:occurred|happened)\b", re.I),
    re.compile(r"\bchecksum\s+(?:is|was|remains?)\b[^.]{0,20}?\bPENDING\b", re.I),
    re.compile(r"\bchecksum\b[^.]{0,30}?\bPENDING\b", re.I),
    re.compile(r"\bstatus\s+(?:is\s+|was\s+|remains?\s+)?PENDING\b", re.I),
)

_VERSION = re.compile(r"\b(?:v)?(?P<version>\d+\.\d+\.\d+)\b")


def _check_readme(version: str, publish: dict, prose: str) -> list[Finding]:
    if str(publish.get("status", "")).upper() != "PUBLISHED":
        return []
    findings: list[Finding] = []
    for paragraph in re.split(r"\n\s*\n", prose):
        sentences = _sentences(paragraph)
        if sentences and is_correction_marker(sentences[0]):
            # An explicitly marked correction paragraph is non-asserting.
            continue
        for sentence in sentences:
            if is_correction_marker(sentence):
                continue
            if version not in _VERSION.findall(sentence):
                continue
            for pattern in _LIFECYCLE_PATTERNS:
                match = pattern.search(sentence)
                if match:
                    findings.append(Finding(
                        RS_DOC_CONTRADICTS_LIFECYCLE, version,
                        "README.md (prose outside generated blocks)",
                        f"publish receipt is PUBLISHED but prose asserts {match.group(0)!r}: "
                        f"{_snippet(sentence)}",
                    ))
                    break
    return findings


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------


def check_version(
    version: str,
    publish: dict,
    build: dict | None = None,
    baseline: dict | None = None,
    readme: str = "",
) -> list[Finding]:
    """All refusal codes for one version's documents."""
    findings: list[Finding] = []
    findings.extend(_check_published_prepublication(version, publish, build))
    findings.extend(_check_registry_verification(version, publish))
    findings.extend(_check_lifecycle_evidence(version, publish))
    findings.extend(_check_instrument_ledger(version, publish))
    findings.extend(_check_build_input_identity(version, build, REPO_ROOT))
    findings.extend(_check_tree_equivalence(version, publish, build, baseline))
    findings.extend(_check_readme(version, publish, readme_prose(readme)))
    return findings


def _version_key(version: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in version.split("."))
    except ValueError:
        return (0,)


def versions(root: Path = REPO_ROOT) -> list[str]:
    atlas = root / ATLAS
    found = {path.stem[len("publish-"):] for path in atlas.glob("publish-*.json")}
    return sorted(found, key=_version_key)


def _load(root: Path, relative: Path) -> dict:
    return json.loads((root / relative).read_text(encoding="utf-8"))


def check_root(root: Path = REPO_ROOT, only: Iterable[str] | None = None) -> list[Finding]:
    """Check every publish receipt under the atlas-refresh directory."""
    atlas = root / ATLAS
    readme_text = (root / README).read_text(encoding="utf-8")
    baseline_path = root / BASELINE
    baseline = _load(root, BASELINE) if baseline_path.is_file() else None

    all_versions = versions(root)
    selected = list(only) if only is not None else all_versions
    newest = max(all_versions, key=_version_key) if all_versions else None

    findings: list[Finding] = []
    for version in selected:
        publish_path = atlas / f"publish-{version}.json"
        if not publish_path.is_file():
            continue
        publish = _load(root, publish_path.relative_to(root))
        build_path = atlas / f"build-{version}.json"
        build = (
            _load(root, build_path.relative_to(root)) if build_path.is_file() else None
        )
        # The baseline is one current record, so it is a witness only for the
        # newest published version.
        version_baseline = baseline if version == newest else None
        findings.extend(check_version(
            version, publish, build, version_baseline, readme_text
        ))
    return findings


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=None, help="repository root")
    parser.add_argument("--version", action="append", default=None,
                        help="check one version (repeatable)")
    parser.add_argument("--list", action="store_true", help="print the refusal codes")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root else REPO_ROOT

    if args.list:
        print("README.md + atlas-refresh/publish-*.json: release_state_consistency")
        for code in CODES:
            print(f"  {code}")
        return 0

    findings = check_root(root, only=args.version)
    for finding in findings:
        print(finding.render())
    if findings:
        print(f"release-state: {len(findings)} refusal(s) across "
              f"{len({f.version for f in findings})} version(s)")
        return 1
    print("release-state: ok: every publish receipt agrees with itself, with its "
          "build identity, and with the README lifecycle")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
