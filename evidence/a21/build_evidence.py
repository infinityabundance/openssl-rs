#!/usr/bin/env python3
"""Deterministic producer of the A21 records.

The summary is computed from A20's committed decision, the sources it cites and
the policy that supplied the mapping; it is signed as a DSSE envelope, then
reconstructed from the cited bytes. Nothing is typed by hand: the obligations,
counts, unmet set, source paths and digests are all read. No timestamp is
written, every array is sorted by the writer, and two runs over the same records
reproduce the same bytes.

    python3 evidence/a21/build_evidence.py [--out DIR]

The default output directory is this file's directory. ``--out`` exists so the
gate can compare two runs, and so a refusal can be inspected without touching the
committed records.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
TOOLS = REPO / "forensics/tools"
sys.path.insert(0, str(TOOLS))

import dsse  # noqa: E402
import policy_engine as pe  # noqa: E402
import verification_summary as vs  # noqa: E402

HERE = Path(__file__).resolve().parent
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def _git(*arguments: str) -> str:
    result = subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(REPO), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"a21: git {' '.join(arguments)} failed: {result.stderr.strip()}"
        )
    return result.stdout.strip()


def _resolved_commit(commit: str) -> str:
    """The full object id of ``commit``; a non-commit is a refusal."""
    return _git("rev-parse", "--verify", f"{commit}^{{commit}}")


def _decision_identity(decision: Any) -> str:
    """The identity the decision record declares it was produced for."""
    candidate = decision.get("candidate") if isinstance(decision, dict) else None
    identity = candidate.get("commit") if isinstance(candidate, dict) else None
    if not isinstance(identity, str) or not _COMMIT_RE.match(identity):
        raise SystemExit(
            "a21: the decision declares no valid candidate.commit; the summary "
            "has no identity to describe and none is invented"
        )
    return identity


def _declared_identity(record: Path) -> str:
    """The identity the committed decision declares; never a hardcoded base.

    A21 has no identity field of its own: its records are summaries *of* A20's
    decision, whose ``candidate.commit`` is the identity they describe.  Used
    only when ``--source-commit`` is absent; a missing or invalid record is a
    refusal.
    """
    try:
        document = pe.parse_json(record.read_bytes())
    except (OSError, ValueError) as error:
        raise SystemExit(
            f"a21: no --source-commit was given and {record} declares no readable "
            f"identity: {error}"
        )
    return _decision_identity(document)


def _require_identity(source_commit: str, decision: Any) -> None:
    """Refuse an identity the decision does not corroborate.

    The producer reads one decision; the declared identity must be that
    decision's candidate.  A caller cannot make the summary claim an unrelated
    commit by passing a syntactically valid flag.
    """
    declared = _decision_identity(decision)
    if _resolved_commit(source_commit) != _resolved_commit(declared):
        raise SystemExit(
            f"a21: --source-commit {source_commit} is not the decision candidate "
            f"{declared}; the summary is about that record and no other"
        )


def load_json(path: Path) -> Any:
    return pe.parse_json(path.read_bytes())


def write(path: Path, value: Any) -> None:
    path.write_bytes(
        (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(HERE))
    parser.add_argument(
        "--source-commit",
        default=None,
        help=(
            "the commit the summary is about; default: the candidate.commit the "
            "committed evidence/a20/DECISION.json declares"
        ),
    )
    args = parser.parse_args(argv)
    if args.source_commit is not None and not _COMMIT_RE.match(args.source_commit):
        parser.error("--source-commit must be a 7-40 character hex commit")

    decision = load_json(REPO / vs.DECISION_PATH)
    if args.source_commit is None:
        source_commit = _declared_identity(REPO / vs.DECISION_PATH)
    else:
        source_commit = args.source_commit
    _require_identity(source_commit, decision)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    summary = vs.summarise(decision, pe.filesystem_reader(REPO))
    statement, envelope = vs.sign_summary(summary, repo=REPO)
    summary_bytes = vs.encode_summary(summary)
    envelope_bytes = dsse.encode_envelope(envelope)

    verified = vs.verify_summary(summary_bytes, envelope_bytes, REPO)
    if not verified["equal"]:
        raise SystemExit(
            "a21: the produced summary does not reconstruct to itself: "
            f"{verified['counts']}"
        )

    reconstruction = vs.reconstruct(summary, REPO)
    if not reconstruction["equal"]:
        raise SystemExit(
            "a21: the produced reconstruction does not equal the summary: "
            f"{reconstruction['counts']}"
        )
    controls = vs.controls_document()

    (out / "SUMMARY.json").write_bytes(summary_bytes)
    (out / "SUMMARY.envelope.json").write_bytes(envelope_bytes)
    write(out / "RECONSTRUCTION.json", reconstruction)
    write(out / "CONTROLS.json", controls)

    counts = summary["counts"]
    print(
        "a21: "
        f"decision={summary['decision']} obligations={len(summary['obligations'])} "
        f"met={counts['met']} unmet={counts['unmet']} unknown={counts['unknown']} "
        f"notApplicable={counts['notApplicable']} sources={len(summary['reconstructedFrom'])} "
        f"topLevel={summary['topLevel']} "
        f"replacesEvidence={str(summary['replacesEvidence']).lower()} "
        f"decisionDigest={summary['decisionDigest'][:16]} "
        f"summaryDigest={vs.summary_digest(summary)[:16]} "
        f"label={vs.SIGNATURE_LABEL} keyid={dsse.test_only_keyid()} "
        f"controls={controls['totals']['controls']} "
        f"codesCovered={controls['totals']['coveredCodes']}/{controls['totals']['refusalCodes']} "
        f"commit={source_commit}"
    )
    print(
        f"a21: unmet = {','.join(summary['unmet']) if summary['unmet'] else 'NONE'}"
    )
    return vs.EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
