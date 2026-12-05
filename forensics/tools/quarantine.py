#!/usr/bin/env python3
"""openssl-rs — explicit quarantine for pre-existing gate failures.

Why this exists
---------------
A required check that is red because of debt predating the change under review
blocks every promotion equally, and the pressure that creates is to bypass the
check (this repository has already deleted branch protection once). The fix is
not to weaken the check and not to delete it: it is to name the known debt
precisely and require the check to pass only when *nothing else* fails.

This module is the one place that answers "is this exact failure one of the
named, pre-existing ones, and is the list still honest?":

  * a failure is tolerated only when **both** its gate item and its exact
    signature digest match a manifest entry;
  * a manifest entry whose failure no longer reproduces is a **stale entry** and
    is itself a failure -- the list cannot rot into a permanent waiver;
  * a failure with no entry blocks, exactly as before;
  * a failure for a quarantined item with a *different* signature blocks: it is
    a new failure that happens to share a name with an old one.

The manifest is `docs/CI-QUARANTINE.json`. Each entry carries the pre-existence
evidence (the commit at which the same signature is recorded), the exact
signature digest, an owner, an exit condition and a review date. Wildcards and
empty/blanket signatures are refused by `load_manifest`, so "any failure in this
area" cannot be expressed.

Signature
---------
A court's failure signature is the SHA-256 of the canonical JSON of the fields
that state *what went wrong* -- the failing assertions, residuals and counts --
never the court name alone and never the whole record (which would make an
unrelated identity bump look like a new failure, or the same failure look new).
`signature_text` renders the same fields for a human; the digest is what is
matched.

Subcommands
-----------
    python3 forensics/tools/quarantine.py report          # classify committed records
    python3 forensics/tools/quarantine.py explain --id ID # print one entry
    python3 forensics/tools/quarantine.py --self-test     # prove the five cases

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "docs" / "CI-QUARANTINE.json"
ARTIFACTS = REPO_ROOT / "artifacts"

# The fields that define *what* failed. Selecting these and hashing them is the
# signature. Deliberately excluded: the court name (it is the gate item), the
# probe/binary paths, exit codes and staged-binary paths (venue identity, not the
# assertion), and provenance-only values that move with every candidate commit.
SIGNATURE_FIELDS: tuple[str, ...] = (
    "problems",
    "instrument_findings",
    "findings",
    "residuals",
    "residual_count",
    "counts",
    "totals",
    "control",
)

GATE_ITEM_RE = re.compile(r"^run_courts/phase\d+/[A-Za-z0-9][A-Za-z0-9._-]*$")
ID_RE = re.compile(r"^q-[a-z0-9][a-z0-9-]*$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# A signature must name one failure, not a class of them. We reject a signature
# that *is* a blanket token or a raw regex, not text that merely contains a glob:
# a finding may legitimately quote `src/**/*.rs`. Exactness is carried by the
# SHA-256 match; this guard stops a human from writing a meaningless waiver.
BLANKET_SIGNATURES: frozenset[str] = frozenset(
    {"", "*", ".*", "any", "all", "any failure", "any failure in this area",
     "any failure in this gate", "<any>"}
)


def canonical(value: object) -> str:
    """A stable serialisation for hashing and for structural comparison."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def signature_fields(court_row: dict) -> dict:
    """The failure-defining projection of a court row."""
    return {k: court_row.get(k) for k in SIGNATURE_FIELDS if k in court_row}


def signature_digest(court_row: dict) -> str:
    """The SHA-256 of the failure-defining fields: the signature matched on."""
    return hashlib.sha256(canonical(signature_fields(court_row)).encode("utf-8")).hexdigest()


def digest_text(text: str) -> str:
    """A signature for failures that are not a court row (runner/reproduction)."""
    return hashlib.sha256(canonical({"text": text}).encode("utf-8")).hexdigest()


def signature_text(court_row: dict) -> str:
    """A compact, exact, human-readable statement of the failure.

    This is evidence for a reviewer, not the matching key: `signature_digest`
    is what is matched, so a paraphrase cannot be substituted for it.
    """
    parts: list[str] = []
    if court_row.get("problems"):
        parts.append("problems: " + " | ".join(str(p) for p in court_row["problems"]))
    if court_row.get("instrument_findings"):
        parts.append(
            "instrument_findings: "
            + " | ".join(str(p) for p in court_row["instrument_findings"])
        )
    residuals = court_row.get("residuals")
    if isinstance(residuals, list):
        differing = [
            r
            for r in residuals
            if isinstance(r, dict) and r.get("authority") != r.get("candidate")
        ]
        if differing:
            parts.append(
                "residuals: "
                + " | ".join(
                    "{obs}: authority={a!r} candidate={c!r}".format(
                        obs=r.get("observation", "?"),
                        a=r.get("authority"),
                        c=r.get("candidate"),
                    )
                    for r in differing
                )
            )
        if "residual_count" in court_row:
            parts.append(f"residual_count={court_row['residual_count']}")
    if court_row.get("findings") and not parts:
        parts.append("findings: " + " | ".join(str(p) for p in court_row["findings"]))
    for key in ("counts", "totals"):
        value = court_row.get(key)
        if isinstance(value, dict):
            excerpt_keys = (
                "un_dispositioned",
                "not_applicable_families",
                "measurable_families",
                "gaps",
                "obligations",
                "obligations_joined",
                "failures_p1000",
                "residuals_unresolved",
                "sites",
                "residuals",
                "warnings",
                "unsafe_sites",
            )
            excerpt = {k: value[k] for k in excerpt_keys if k in value}
            if excerpt:
                parts.append(f"{key}={canonical(excerpt)}")
    return " ; ".join(parts) if parts else "(no failure-bearing fields)"


@dataclass(frozen=True)
class Entry:
    id: str
    gate_item: str
    owner: str
    pre_existence: dict
    signature: str
    signature_sha256: str
    summary: str
    exit_condition: str
    review_date: str
    raw: dict = field(default_factory=dict, repr=False, compare=False)


@dataclass(frozen=True)
class Failure:
    gate_item: str
    signature_sha256: str
    signature: str
    detail: str = ""


@dataclass
class Result:
    allowed: list[tuple[Failure, Entry]] = field(default_factory=list)
    blocking: list[Failure] = field(default_factory=list)
    stale: list[Entry] = field(default_factory=list)
    not_exercised: list[Entry] = field(default_factory=list)
    skipped: list[Entry] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.blocking and not self.stale and not self.not_exercised


class ManifestError(RuntimeError):
    """The manifest cannot be used, so the gate must refuse rather than proceed."""


class Manifest:
    def __init__(self, entries: list[Entry], body: dict):
        self.entries = entries
        self.body = body

    @classmethod
    def load(cls, path: Path = MANIFEST_PATH) -> "Manifest":
        if not path.is_file():
            #  An absent manifest is not an error: an empty list means "nothing is
            #  tolerated", which is exactly today's behaviour. A *malformed*
            #  manifest is an error, because a policy that cannot be read must not
            #  silently become "allow nothing" or "allow everything".
            return cls([], {"entries": []})
        try:
            body = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ManifestError(f"{path.relative_to(REPO_ROOT)} is not valid JSON: {exc}") from exc
        if body.get("schema") != "openssl-rs/ci-quarantine/v1":
            raise ManifestError(
                f"{path.relative_to(REPO_ROOT)}: schema is {body.get('schema')!r}, "
                "expected 'openssl-rs/ci-quarantine/v1'"
            )
        entries_raw = body.get("entries")
        if not isinstance(entries_raw, list):
            raise ManifestError(f"{path.relative_to(REPO_ROOT)}: `entries` is not a list")
        entries: list[Entry] = []
        seen_ids: set[str] = set()
        seen_keys: set[tuple[str, str]] = set()
        for i, raw in enumerate(entries_raw):
            where = f"entries[{i}]"
            if not isinstance(raw, dict):
                raise ManifestError(f"{where}: not an object")
            for key in ("id", "gate_item", "owner", "pre_existence", "signature",
                        "signature_sha256", "summary", "exit_condition", "review_date"):
                if key not in raw:
                    raise ManifestError(f"{where}: missing required field {key!r}")
            entry_id = str(raw["id"])
            gate_item = str(raw["gate_item"])
            if not ID_RE.match(entry_id):
                raise ManifestError(f"{where}: id {entry_id!r} is not `q-<slug>`")
            if entry_id in seen_ids:
                raise ManifestError(f"{where}: duplicate id {entry_id!r}")
            seen_ids.add(entry_id)
            if not GATE_ITEM_RE.match(gate_item):
                raise ManifestError(
                    f"{where}: gate_item {gate_item!r} is not `run_courts/phase<N>/<court>`"
                )
            if not str(raw["owner"]).strip():
                raise ManifestError(f"{where}: owner is empty")
            if not str(raw["exit_condition"]).strip():
                raise ManifestError(f"{where}: exit_condition is empty")
            if not DATE_RE.match(str(raw["review_date"])):
                raise ManifestError(f"{where}: review_date {raw['review_date']!r} is not YYYY-MM-DD")
            signature = str(raw["signature"])
            digest = str(raw["signature_sha256"])
            lowered = signature.strip().lower()
            if lowered in BLANKET_SIGNATURES:
                raise ManifestError(
                    f"{where}: signature {signature!r} is a blanket; a quarantine entry "
                    "must name one exact failure, not a class"
                )
            if lowered.startswith(("re:", "regex:")):
                raise ManifestError(
                    f"{where}: signature {signature!r} is a regular expression; "
                    "a quarantine entry must be exact"
                )
            if not SHA256_RE.match(digest):
                raise ManifestError(f"{where}: signature_sha256 {digest!r} is not 64 hex")
            pre = raw["pre_existence"]
            if not isinstance(pre, dict):
                raise ManifestError(f"{where}: pre_existence is not an object")
            for key in ("commit", "date", "artifact", "court", "verdict", "signature_sha256"):
                if key not in pre:
                    raise ManifestError(f"{where}.pre_existence: missing {key!r}")
            if not COMMIT_RE.match(str(pre["commit"])):
                raise ManifestError(f"{where}.pre_existence: commit is not a full 40-hex hash")
            if not DATE_RE.match(str(pre["date"])):
                raise ManifestError(f"{where}.pre_existence: date is not YYYY-MM-DD")
            if str(pre["verdict"]) != "fail":
                raise ManifestError(f"{where}.pre_existence: verdict must be 'fail'")
            if str(pre["signature_sha256"]) != digest:
                raise ManifestError(
                    f"{where}: pre_existence.signature_sha256 does not equal signature_sha256; "
                    "the entry is not evidence that *this* failure pre-existed"
                )
            key = (gate_item, digest)
            if key in seen_keys:
                raise ManifestError(f"{where}: duplicate (gate_item, signature) pair")
            seen_keys.add(key)
            entries.append(
                Entry(
                    id=entry_id,
                    gate_item=gate_item,
                    owner=str(raw["owner"]),
                    pre_existence=pre,
                    signature=signature,
                    signature_sha256=digest,
                    summary=str(raw["summary"]),
                    exit_condition=str(raw["exit_condition"]),
                    review_date=str(raw["review_date"]),
                    raw=raw,
                )
            )
        return cls(entries, body)


def classify(
    entries: list[Entry],
    failures: list[Failure],
    exercised: set[str],
    complete: bool = True,
) -> Result:
    """Match failures against the manifest and decide what the gate may tolerate.

    `exercised` is the set of gate items the run actually evaluated. An entry
    whose item was evaluated and produced no matching failure has **resolved**;
    an entry whose item was not evaluated in a complete run is an **omission**.
    Both block: a stale entry is rot, and an unexercised entry proves nothing.
    """
    by_key: dict[tuple[str, str], Entry] = {
        (e.gate_item, e.signature_sha256): e for e in entries
    }
    matched: set[str] = set()
    result = Result()
    for failure in failures:
        key = (failure.gate_item, failure.signature_sha256)
        entry = by_key.get(key)
        if entry is not None and entry.id not in matched:
            matched.add(entry.id)
            result.allowed.append((failure, entry))
        else:
            result.blocking.append(failure)
    for entry in entries:
        if entry.id in matched:
            continue
        if entry.gate_item in exercised:
            result.stale.append(entry)
        elif complete:
            result.not_exercised.append(entry)
        else:
            result.skipped.append(entry)
    return result


def failures_from_committed(root: Path = REPO_ROOT) -> tuple[list[Failure], set[str]]:
    """Every failing court in the committed court records, as gate failures.

    This is a *report* over evidence of record, not the gate: the gate
    (`run_courts.py`) re-derives the records from the authority and classifies
    those. This exists so a reviewer can see the current state without a rebuild.
    """
    failures: list[Failure] = []
    exercised: set[str] = set()
    for path in sorted((root / "artifacts").glob("phase*/COURTS.json")):
        phase = path.parent.name.removeprefix("phase")
        try:
            body = json.loads(path.read_text(encoding="utf-8")).get("body", {})
        except (OSError, json.JSONDecodeError):
            continue
        for row in body.get("courts", []):
            court = str(row.get("court"))
            item = f"run_courts/phase{phase}/{court}"
            exercised.add(item)
            if str(row.get("verdict")) != "pass":
                failures.append(
                    Failure(
                        gate_item=item,
                        signature_sha256=signature_digest(row),
                        signature=signature_text(row),
                        detail=f"phase {phase}: {court} failed",
                    )
                )
    return failures, exercised


def _print_result(result: Result, entries: list[Entry]) -> None:
    for failure, entry in result.allowed:
        print(f"QUARANTINED {entry.id} ({entry.gate_item})")
        print(f"    signature: {failure.signature[:400]}")
        print(f"    owner: {entry.owner}; exit: {entry.exit_condition}")
    for entry in result.stale:
        print(f"STALE {entry.id} ({entry.gate_item}): the quarantined failure no longer "
              "reproduces; remove the entry and regenerate the court record")
    for entry in result.not_exercised:
        print(f"NOT_EXERCISED {entry.id} ({entry.gate_item}): the complete run did not "
              "evaluate this item, so the entry proves nothing")
    for entry in result.skipped:
        print(f"SKIPPED {entry.id} ({entry.gate_item}): not evaluated by this subset run")
    for failure in result.blocking:
        print(f"BLOCKING {failure.gate_item}: no quarantine entry matches signature "
              f"{failure.signature_sha256}")
        if failure.signature:
            print(f"    signature: {failure.signature[:400]}")
    used = ", ".join(sorted(entry.id for _, entry in result.allowed)) or "(none)"
    print(f"quarantine entries used: {used}")
    if result.ok:
        print(f"quarantine: ok ({len(result.allowed)} tolerated, {len(entries)} declared)")
    else:
        print(
            "quarantine: FAIL "
            f"({len(result.blocking)} blocking, {len(result.stale)} stale, "
            f"{len(result.not_exercised)} not-exercised, {len(result.allowed)} tolerated)"
        )


def self_test() -> list[str]:
    """The five controls. Returns failure strings; empty means all held."""
    problems: list[str] = []

    def entry(id_: str, item: str, digest: str = "a" * 64) -> Entry:
        return Entry(
            id=id_, gate_item=item, owner="owner", pre_existence={},
            signature="problems: one exact assertion", signature_sha256=digest,
            summary="summary", exit_condition="the court passes", review_date="2026-12-15",
        )

    def failure(item: str, digest: str) -> Failure:
        return Failure(gate_item=item, signature_sha256=digest, signature="problems: x")

    # 1. all green with an empty manifest passes.
    r = classify([], [], set(), complete=True)
    if not r.ok:
        problems.append("green with an empty manifest did not pass")

    # 2. exactly quarantined passes and names the entry it used.
    e = entry("q-exact", "run_courts/phase9/RT-EXACT")
    r = classify([e], [failure(e.gate_item, e.signature_sha256)], {e.gate_item}, True)
    if not r.ok or len(r.allowed) != 1 or r.allowed[0][1].id != "q-exact":
        problems.append("exactly-quarantined failure did not pass/name its entry")

    # 3. same item, different signature blocks.
    r = classify([e], [failure(e.gate_item, "b" * 64)], {e.gate_item}, True)
    if r.ok or not r.blocking or not r.stale:
        problems.append("changed signature did not block (expected blocking + stale)")

    # 4. a brand-new failure blocks.
    r = classify([e], [failure("run_courts/phase9/RT-NEW", "c" * 64)], set(), True)
    if r.ok or len(r.blocking) != 1:
        problems.append("brand-new failure did not block")

    # 5. a stale entry blocks.
    r = classify([e], [], {e.gate_item}, True)
    if r.ok or len(r.stale) != 1:
        problems.append("stale entry did not block")

    # 6 (control of the control): a subset run does not call an unexercised entry stale.
    r = classify([e], [], set(), complete=False)
    if not r.ok or r.stale or len(r.skipped) != 1:
        problems.append("subset run wrongly treated an unexercised entry as stale")

    return problems


def _cmd_report(args: argparse.Namespace) -> int:
    manifest = Manifest.load(Path(args.manifest) if args.manifest else MANIFEST_PATH)
    failures, exercised = failures_from_committed(REPO_ROOT)
    result = classify(manifest.entries, failures, exercised, complete=True)
    _print_result(result, manifest.entries)
    return 0 if result.ok else 1


def _cmd_check(args: argparse.Namespace) -> int:
    manifest = Manifest.load(Path(args.manifest) if args.manifest else MANIFEST_PATH)
    records = json.loads(Path(args.failures).read_text(encoding="utf-8"))
    failures = [
        Failure(
            gate_item=str(r["gate_item"]),
            signature_sha256=str(r["signature_sha256"]),
            signature=str(r.get("signature", "")),
            detail=str(r.get("detail", "")),
        )
        for r in records
    ]
    exercised = set(filter(None, (args.exercised or "").split(",")))
    result = classify(manifest.entries, failures, exercised, complete=not args.partial)
    _print_result(result, manifest.entries)
    return 0 if result.ok else 1


def _cmd_explain(args: argparse.Namespace) -> int:
    manifest = Manifest.load(Path(args.manifest) if args.manifest else MANIFEST_PATH)
    for entry in manifest.entries:
        if entry.id == args.id:
            print(json.dumps(entry.raw, indent=2, sort_keys=True))
            return 0
    print(f"no entry {args.id!r}", file=sys.stderr)
    return 1


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", help="manifest path (default docs/CI-QUARANTINE.json)")
    ap.add_argument("--self-test", action="store_true", help="run the five controls and exit")
    sub = ap.add_subparsers(dest="command")
    p_report = sub.add_parser("report", help="classify the committed court records")
    p_report.set_defaults(func=_cmd_report)
    p_check = sub.add_parser("check", help="classify an explicit failure list (JSON)")
    p_check.add_argument("--failures", required=True)
    p_check.add_argument("--exercised", default="", help="comma-separated gate items evaluated")
    p_check.add_argument("--partial", action="store_true", help="do not treat unexercised entries as omissions")
    p_check.set_defaults(func=_cmd_check)
    p_explain = sub.add_parser("explain", help="print one manifest entry")
    p_explain.add_argument("--id", required=True)
    p_explain.set_defaults(func=_cmd_explain)
    args = ap.parse_args(argv)

    if args.self_test:
        problems = self_test()
        if problems:
            print("quarantine: SELF-TEST FAIL")
            for p in problems:
                print(f"  {p}")
            return 1
        print("quarantine: self-test ok (5 cases + subset control)")
        return 0
    if getattr(args, "func", None) is None:
        ap.print_help()
        return 2
    try:
        return args.func(args)
    except ManifestError as exc:
        print(f"quarantine: FAIL {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
