#!/usr/bin/env python3
"""Deterministic producer of the B8 records.

The enforcement is declared in ``forensics/tools/continuous_enforcement.py`` and
described in ``docs/CONTINUOUS-ENFORCEMENT.md``.  This producer reads the tool,
the claim schema and the claim document, runs the controls, and writes four
records:

    ENFORCEMENT.json   the gate item, what it refuses, where it is wired, the
                       before/after refusal counts;
    SCHEMA.json        the schema field, its closed enum and the population;
    PENDING.json       the applications this batch may not make, each with the
                       state a live check derives and the reason it was written;
    CONTROLS.json      one control per refusal code.

    python3 evidence/b8/build_evidence.py --source-commit COMMIT [--out DIR] [--check]

The default output directory is this file's directory.  ``--out`` exists so the
gate can compare two runs; ``--check`` re-derives the records in memory and
compares them with the committed bytes.  ``--source-commit`` is the identity the
records describe: it is honoured when supplied, and when it is absent the
identity the committed ``ENFORCEMENT.json`` already declares is used.  The
historical ``BASE_COMMIT`` constant is never used as a default identity -- an
absent or invalid identity is a refusal, not a fallback.  No clock, environment
variable or absolute path is written, every array is built in a deterministic
order, and two runs over the same tree reproduce the same bytes.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
TOOLS = REPO / "forensics" / "tools"
sys.path.insert(0, str(TOOLS))

import continuous_enforcement as ce  # noqa: E402

HERE = Path(__file__).resolve().parent
#: The historical base at which the before-counts below were observed, and the
#: declared pin the freeze driver reports.  It is **not** a default record
#: identity: the record's ``baseCommit`` comes from ``--source-commit`` or, when
#: that is absent, from the identity the committed ``ENFORCEMENT.json`` declares.
#: A missing explicit identity and a missing record is a refusal, never a
#: fallback to this value.
BASE_COMMIT = "2ed2cd79f"
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
TOOL = "forensics/tools/continuous_enforcement.py"
GATE = "forensics/tools/release_gate.py"
DOCUMENT = "docs/CONTINUOUS-ENFORCEMENT.md"
NONCLAIMS = "docs/TRANSPARENCY-NON-CLAIMS.md"
SCHEMA = "evidence/etp/claim.schema.json"
CLAIMS = "evidence/etp/claims.json"
ARTICLES = "evidence/etp-t14/ARTICLES.json"
EARNED_TRUST = "forensics/tools/earned_trust.py"
RELEASE_GATES = "docs/RELEASE_GATES.md"

#: The gate's refusals at ``BASE_COMMIT``, before item 10 existed, observed with
#: ``python3 forensics/tools/release_gate.py --json``.  The count is 35 rather
#: than the 34 the B8 task statement expected because this venue has no
#: ``valgrind``, so item 4 refuses ``valgrind-ctgrind`` with ``rc=127``.  The
#: record states the observed number and the reason for the difference.
BEFORE_TOTAL = 35
BEFORE_BY_RULE = {
    "RG_AUTHORISATION_REFUSED": 1,
    "RG_CLAIM_HISTORICAL_EVIDENCE": 11,
    "RG_CLAIM_UNCERTIFIABLE_EVIDENCE": 19,
    "RG_INSTRUMENT": 1,
    "RG_PACKAGE_MISSING": 1,
    "RG_POLICY_DENIED": 1,
    "RG_THRESHOLD_UNMET": 1,
}
BEFORE_NOTE = (
    "observed at 2ed2cd79f with item 10 absent; 35, not the expected 34, because "
    "this venue has no valgrind and item 4 refuses valgrind-ctgrind with rc=127"
)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _declared_identity(record: Path) -> str:
    """The commit the committed record declares; never the historical base.

    Used only when ``--source-commit`` is absent.  A missing explicit identity
    is taken from the record under observation rather than silently defaulted
    to ``BASE_COMMIT``; a record that is absent, unreadable or declares no valid
    commit is a refusal, not a fallback.
    """
    try:
        document = json.loads(record.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as error:
        raise SystemExit(
            f"b8: no --source-commit was given and {record} declares no readable "
            f"identity: {error}"
        )
    identity = document.get("baseCommit") if isinstance(document, dict) else None
    if not isinstance(identity, str) or not _COMMIT_RE.match(identity):
        raise SystemExit(
            f"b8: no --source-commit was given and {record} declares no valid "
            "baseCommit; refusing rather than defaulting to the historical base"
        )
    return identity


def _git_apply_check(patch: Path) -> bool:
    run = subprocess.run(
        ["git", "--no-optional-locks", "apply", "--check", str(patch)],
        cwd=str(REPO),
        text=True,
        capture_output=True,
        timeout=120,
    )
    return run.returncode == 0


def _run_check(tool: str) -> tuple[int, str]:
    """Run a checker in-process-adjacent and return its exit status and output."""
    run = subprocess.run(
        [sys.executable, str(REPO / tool), "check"],
        cwd=str(REPO),
        text=True,
        capture_output=True,
        timeout=300,
    )
    return run.returncode, (run.stdout + run.stderr).strip()


def enforcement_record(source_commit: str) -> dict[str, Any]:
    """The gate item, its codes, its wiring and the observed/derived counts."""
    provisional = {"refusalCodes": list(ce.REFUSAL_CODES)}
    result = ce.check(enforcement_record=provisional)
    transparency_codes = [finding.code for finding in result.findings]
    by_rule = dict(BEFORE_BY_RULE)
    for code in transparency_codes:
        by_rule[code] = by_rule.get(code, 0) + 1
    return {
        "schema": ce.SCHEMA_ENFORCEMENT,
        "item": "B8",
        "baseCommit": source_commit,
        "tool": TOOL,
        "document": DOCUMENT,
        "gate": GATE,
        "gateItem": {
            "number": 10,
            "function": "check_transparency",
            "wiredIn": "release_gate.py evaluate() after item 9",
            "docstringItem": "10. transparency",
            "required": True,
        },
        "gateItems": [
            {"id": number, "label": label, "symbol": symbol}
            for number, label, symbol in ce.GATE_ITEMS
        ],
        "positiveCode": ce.CODE_OK,
        "refusalCodes": list(ce.REFUSAL_CODES),
        "refusals": dict(ce.REFUSALS),
        "wiring": {
            "releaseGate": {
                "path": GATE,
                "item": 10,
                "function": "check_transparency",
                "toolInvocation": "continuous_enforcement.py check --json",
            },
            "claimSchema": {
                "path": SCHEMA,
                "field": "$defs/transparency",
                "requiredWhen": {"authority.kind": ce.TRANSPARENCY_REQUIRED_AUTHORITY},
            },
            "nonClaims": {"path": NONCLAIMS, "checkedBy": "CE_REFUSED_NONCLAIMS_ABSENT"},
            "enforcementRecord": {"path": "evidence/b8/ENFORCEMENT.json"},
            "agents": {
                "path": "forensics/etp8/agents-patch.diff",
                "state": "PENDING_MAINTAINER_APPLICATION",
            },
            "ci": {
                "path": "forensics/etp8/ci-transparency-job.patch",
                "state": "PENDING_CREDENTIAL",
            },
        },
        "refusalCounts": {
            "before": {
                "observedAt": BASE_COMMIT,
                "total": BEFORE_TOTAL,
                "byRule": BEFORE_BY_RULE,
                "note": BEFORE_NOTE,
            },
            "transparencyItem": {
                "findings": len(result.findings),
                "codes": sorted(set(transparency_codes)),
                "population": result.population,
            },
            "after": {
                "derivedFrom": "before + item 10's measured findings",
                "total": BEFORE_TOTAL + len(result.findings),
                "byRule": dict(sorted(by_rule.items())),
                "note": (
                    "the full gate was also re-run at the working tree and its "
                    "output is recorded in evidence/b8/RECEIPT.md; this record "
                    "reports the observed before count plus the item-10 delta "
                    "rather than claiming a second full observation it did not make"
                ),
            },
        },
        "digests": {
            "tool": _sha(REPO / TOOL),
            "gate": _sha(REPO / GATE),
            "schema": _sha(REPO / SCHEMA),
            "nonClaims": _sha(REPO / NONCLAIMS),
            "document": _sha(REPO / DOCUMENT),
        },
    }


def schema_record(source_commit: str) -> dict[str, Any]:
    """The field, the closed enum and the (zero) population."""
    schema = ce.load_json(REPO / SCHEMA)
    fields, states = ce.transparency_definition(schema)
    block = schema["$defs"]["transparency"]
    profile = tuple(block["properties"]["profile"]["enum"])
    requirements: dict[str, list[str]] = {}
    for rule in block.get("allOf", []):
        state = rule.get("if", {}).get("properties", {}).get("state", {}).get("const")
        required = rule.get("then", {}).get("required")
        if isinstance(state, str) and isinstance(required, list):
            requirements[state] = required
    requirements.setdefault("NOT_ADMITTED", ["state"])
    document = ce.load_json(REPO / CLAIMS)
    claims = [row for row in document.get("claims", []) if isinstance(row, dict)]
    carrying = [row for row in claims if "transparency" in row]
    by_state: dict[str, int] = {}
    for row in carrying:
        state = row["transparency"].get("state") if isinstance(row["transparency"], dict) else None
        by_state[str(state)] = by_state.get(str(state), 0) + 1
    return {
        "schema": "openssl-rs/b8/schema/1",
        "item": "B8",
        "baseCommit": source_commit,
        "path": SCHEMA,
        "definition": "$defs/transparency",
        "fields": list(fields),
        "stateEnum": list(states),
        "profileEnum": list(profile),
        "additionalProperties": block.get("additionalProperties", True),
        "freeText": False,
        "stateRequirements": dict(sorted(requirements.items())),
        "requiredWhen": {"authority.kind": ce.TRANSPARENCY_REQUIRED_AUTHORITY},
        "population": {
            "claims": len(claims),
            "carrying": len(carrying),
            "byState": dict(sorted(by_state.items())),
            "claimsRewritten": 0,
            "absenceCheck": "VACUOUS",
            "note": (
                "no committed claim carries the field, so the schema's "
                "absence requirement has no subject today. The check is "
                "vacuous, not a pass; no claim was rewritten to populate it."
            ),
        },
    }


def _section10_state(applies: bool) -> dict[str, Any]:
    """Derive the section-10 entry's state from the check that refused it.

    The entry was written because ``earned_trust.py`` refused the mapping with
    ``ET_GATE_ITEM_DRIFT``.  That refusal is the blocker, so the state is
    derived from the checker rather than hand-set: while it still refuses, the
    entry is pending and its recorded reason is current; once it passes, a diff
    that still applies is an edit that has not been made (pending), and a diff
    that no longer applies describes a tree that already carries the mapping
    (superseded, with the recorded reason kept as history).
    """
    checker_exit, checker_output = _run_check(EARNED_TRUST)
    registered = [entry["id"] for entry in ce.load_json(REPO / ARTICLES)["gate_items"]]
    if checker_exit != 0:
        state = "PENDING_MAINTAINER_APPLICATION"
        reason_is_history = False
        because_field = None
        because = None
    elif applies:
        state = "PENDING_MAINTAINER_APPLICATION"
        reason_is_history = True
        because_field = "pendingBecause"
        because = (
            "the refusal this entry records no longer reproduces because "
            f"forensics/tools/{EARNED_TRUST.rsplit('/', 1)[-1]} check exits 0 "
            f"and {ARTICLES} registers {registered}, but "
            "forensics/etp8/release-gates-section10-attempt.diff still applies "
            "(git apply --check exits 0) and has not been applied"
        )
    else:
        state = "SUPERSEDED"
        reason_is_history = True
        because_field = "supersededBecause"
        because = (
            "the refusal this entry records no longer reproduces: "
            f"forensics/tools/{EARNED_TRUST.rsplit('/', 1)[-1]} check exits 0, "
            f"{ARTICLES} registers {registered}, and "
            "forensics/etp8/release-gates-section10-attempt.diff no longer applies "
            f"(git apply --check exits 1) because {RELEASE_GATES} section 10 already "
            "names the gate items the attempt added. Nothing remains for a maintainer "
            "to apply; the attempt and its refusal are kept as history."
        )
    derived: dict[str, Any] = {
        "state": state,
        "reasonIsHistory": reason_is_history,
        "checkerOutputObserved": {"exit": checker_exit, "output": checker_output},
        "registeredGateItems": registered,
        "appliesToWorkingTree": applies,
    }
    if because is not None and because_field is not None:
        derived[because_field] = because
    return derived


def pending_record(source_commit: str) -> dict[str, Any]:
    """The applications this batch may not make, with their state and reason."""
    agents = REPO / "forensics/etp8/agents-patch.diff"
    ci = REPO / "forensics/etp8/ci-transparency-job.patch"
    release_gates = REPO / "forensics/etp8/release-gates-section10-attempt.diff"
    section10 = _section10_state(_git_apply_check(release_gates))
    section10.update({
        "id": "release-gates-section10",
        "target": "docs/RELEASE_GATES.md section 10",
        "path": "forensics/etp8/release-gates-section10-attempt.diff",
        "reason": (
            "forensics/tools/earned_trust.py refused the mapping with "
            "ET_GATE_ITEM_DRIFT because evidence/etp-t14/ARTICLES.json "
            "registers gate-1..gate-6 only; editing that record is "
            "outside this item's write scope, and the checker was not "
            "weakened. The edit was reverted with `git checkout`."
        ),
        "checkerOutput": (
            "docs/RELEASE_GATES.md: ET_GATE_ITEM_DRIFT the gate table lists "
            "['gate-1', 'gate-10', 'gate-2', 'gate-2b', 'gate-3', 'gate-4', "
            "'gate-5', 'gate-6', 'gate-7', 'gate-8', 'gate-9'] but the record "
            "registers ['gate-1', 'gate-2', 'gate-2b', 'gate-3', 'gate-4', "
            "'gate-5', 'gate-6']"
        ),
        "sha256": _sha(release_gates),
    })
    return {
        "schema": "openssl-rs/b8/pending/1",
        "item": "B8",
        "baseCommit": source_commit,
        "applications": [
            {
                "id": "agents-continuous-enforcement",
                "target": "AGENTS.md",
                "path": "forensics/etp8/agents-patch.diff",
                "state": "PENDING_MAINTAINER_APPLICATION",
                "reason": (
                    "AGENTS.md is the user's standing document; a conversion "
                    "batch does not edit it."
                ),
                "appliesToWorkingTree": _git_apply_check(agents),
                "sha256": _sha(agents),
            },
            {
                "id": "ci-transparency-job",
                "target": ".github/workflows/ci.yml",
                "path": "forensics/etp8/ci-transparency-job.patch",
                "state": "PENDING_CREDENTIAL",
                "reason": (
                    "the credential that pushes this branch is an OAuth app "
                    "without the workflow scope, and GitHub refuses a workflow "
                    "update from such a token, as recorded for "
                    "forensics/etp7/ci-assurance-job.patch."
                ),
                "appliesToWorkingTree": _git_apply_check(ci),
                "sha256": _sha(ci),
            },
            section10,
        ],
    }


def build_records(source_commit: str) -> dict[str, dict[str, Any]]:
    return {
        "ENFORCEMENT.json": enforcement_record(source_commit),
        "SCHEMA.json": schema_record(source_commit),
        "PENDING.json": pending_record(source_commit),
        "CONTROLS.json": ce.controls_record(),
    }


def write_records(records: dict[str, dict[str, Any]], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, record in records.items():
        (out / name).write_bytes(ce.pretty(record))


def check_records(records: dict[str, dict[str, Any]], out: Path) -> list[str]:
    problems = []
    for name, record in records.items():
        target = out / name
        if not target.is_file():
            problems.append(f"{name} is absent")
            continue
        if target.read_bytes() != ce.pretty(record):
            problems.append(f"{name} differs from the derived record")
    return problems


def summary(records: dict[str, dict[str, Any]]) -> str:
    enforcement = records["ENFORCEMENT.json"]
    schema = records["SCHEMA.json"]
    controls = records["CONTROLS.json"]
    applications = records["PENDING.json"]["applications"]
    counts = enforcement["refusalCounts"]
    return (
        f"code={ce.CODE_OK} b8: gateItems={len(enforcement['gateItems'])} "
        f"codes={len(enforcement['refusalCodes'])} "
        f"claims={schema['population']['claims']} "
        f"withTransparency={schema['population']['carrying']} "
        f"before={counts['before']['total']} after={counts['after']['total']} "
        f"controls={len(controls['controls'])} "
        f"codesCovered={len(controls['codesCovered'])} "
        f"coversEveryCode={str(controls['coversEveryCode']).lower()} "
        f"applications={len(applications)} "
        f"pending={sum(1 for row in applications if str(row['state']).startswith('PENDING'))} "
        f"superseded={sum(1 for row in applications if row['state'] == 'SUPERSEDED')}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Produce the B8 enforcement, schema, pending and control records."
    )
    parser.add_argument("--out", default=str(HERE), help="output directory (default: this directory)")
    parser.add_argument(
        "--source-commit",
        default=None,
        help=(
            "the commit the records describe; default: the baseCommit the "
            "committed evidence/b8/ENFORCEMENT.json already declares"
        ),
    )
    parser.add_argument("--check", action="store_true",
                        help="compare the committed records with a fresh derivation")
    arguments = parser.parse_args(sys.argv[1:] if argv is None else list(argv))
    source_commit = arguments.source_commit
    if source_commit is None:
        source_commit = _declared_identity(HERE / "ENFORCEMENT.json")
    elif not _COMMIT_RE.match(source_commit):
        parser.error("--source-commit must be a 7-40 character hex commit")
    out = Path(arguments.out)
    records = build_records(source_commit)
    if arguments.check:
        problems = check_records(records, out)
        if problems:
            print(f"code=CE_REFUSED_ENFORCEMENT_REGRESSION b8: {'; '.join(problems)}")
            return 1
        print(f"code={ce.CODE_OK} b8: check ok files={len(records)}")
        return 0
    write_records(records, out)
    print(summary(records))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
