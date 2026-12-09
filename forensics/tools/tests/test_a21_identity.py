#!/usr/bin/env python3
"""Focused controls for the A21 producer's source identity.

A21 has a real producer, but its records carry no identity field of their own:
they summarise A20's decision, whose ``candidate.commit`` is the identity they
describe.  The producer must therefore take its identity from that committed
record (or from ``--source-commit`` corroborated against it), never from the
historical ``BASE_COMMIT`` constant, which is gone.

Because the summary schema forbids unknown fields (``AS_REFUSED_OVERCLAIM``), no
``sourceIdentity`` field is added to the records; the conversion is in the
producer's identity handling, and the records remain ``NO_OBSERVATION`` for
``evidence_currency``.

Run by name:

    python3 -m unittest forensics.tools.tests.test_a21_identity -v
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
PRODUCER = REPO / "evidence/a21/build_evidence.py"
DECISION = REPO / "evidence/a20/DECISION.json"

HEAD = subprocess.run(
    ["git", "-C", str(REPO), "rev-parse", "HEAD"],
    capture_output=True,
    text=True,
    check=True,
).stdout.strip()
HISTORICAL_BASE = "ad49d33f2"


def load_builder():
    spec = importlib.util.spec_from_file_location("a21_builder_identity", PRODUCER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def decision_candidate() -> str:
    return json.loads(DECISION.read_text(encoding="utf-8"))["candidate"]["commit"]


def _resolve(rev: str) -> str:
    return subprocess.run(
        ["git", "-C", str(REPO), "rev-parse", "--verify", f"{rev}^{{commit}}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


#: A real commit that is *not* the A20 decision candidate.  The re-emission
#: writes the decision *at* HEAD, so ``HEAD`` is not a stable "other" identity:
#: on the re-emission commit it equals the candidate and a mismatch control
#: built from it would silently become a match.  The candidate's parent is a
#: resolvable, distinct commit regardless of where HEAD has since moved.
OTHER_COMMIT = _resolve(f"{decision_candidate()}^")


class DeclaredIdentity(unittest.TestCase):
    def test_the_identity_is_read_from_the_committed_decision(self) -> None:
        builder = load_builder()
        declared = builder._declared_identity(DECISION)
        self.assertEqual(declared, decision_candidate())
        self.assertNotEqual(declared, HISTORICAL_BASE)

    def test_a_missing_decision_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(SystemExit):
                builder._declared_identity(Path(out) / "absent.json")

    def test_an_invalid_decision_identity_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            record = Path(out) / "DECISION.json"
            record.write_text(
                json.dumps({"candidate": {"commit": "nope"}}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit):
                builder._declared_identity(record)

    def test_there_is_no_hardcoded_base_to_fall_back_to(self) -> None:
        builder = load_builder()
        self.assertFalse(hasattr(builder, "BASE_COMMIT"))

    def test_the_summary_schema_admits_no_identity_field(self) -> None:
        builder = load_builder()
        self.assertNotIn("sourceIdentity", builder.vs.SUMMARY_FIELDS)
        with self.assertRaises(builder.vs.Refusal):
            builder.vs._check_summary_shape({"sourceIdentity": {"baseCommit": HEAD}})


class IdentityGate(unittest.TestCase):
    def test_the_matching_identity_is_accepted(self) -> None:
        builder = load_builder()
        decision = builder.load_json(DECISION)
        builder._require_identity(decision_candidate(), decision)

    def test_a_different_identity_is_refused(self) -> None:
        builder = load_builder()
        decision = builder.load_json(DECISION)
        self.assertNotEqual(OTHER_COMMIT, decision_candidate())
        with self.assertRaises(SystemExit):
            builder._require_identity(OTHER_COMMIT, decision)

    def test_a_syntactically_valid_non_commit_is_refused(self) -> None:
        builder = load_builder()
        decision = builder.load_json(DECISION)
        with self.assertRaises(SystemExit):
            builder._require_identity("0" * 40, decision)


class MainPath(unittest.TestCase):
    def test_a_matching_flag_reaches_the_decision(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out, mock.patch.object(
            builder.vs, "summarise", side_effect=RuntimeError("reached-summarise")
        ):
            with self.assertRaises(RuntimeError):
                builder.main(["--out", out, "--source-commit", decision_candidate()])

    def test_an_absent_flag_reaches_the_decision(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out, mock.patch.object(
            builder.vs, "summarise", side_effect=RuntimeError("reached-summarise")
        ):
            with self.assertRaises(RuntimeError):
                builder.main(["--out", out])

    def test_a_mismatched_flag_is_refused_before_writing(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "a21"
            with self.assertRaises(SystemExit):
                builder.main(["--out", str(target), "--source-commit", OTHER_COMMIT])
            self.assertFalse(target.exists() and any(target.iterdir()))

    def test_a_non_hex_flag_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(SystemExit):
                builder.main(
                    ["--out", str(Path(out) / "a21"), "--source-commit", "not-a-commit"]
                )


if __name__ == "__main__":
    unittest.main()
