#!/usr/bin/env python3
"""Focused controls for the A16 producer's source identity.

The producer must honour the commit passed to it, and it must not accept that
identity on the caller's word: the id has to resolve to a commit and the tool
that executes has to be the tool that commit carries.  When no identity is
passed it takes the identity the committed ``INVENTORY.json`` already declares
(``sourceIdentity.baseCommit``); a missing or invalid record is a refusal.  The
historical ``BASE_COMMIT``/``BASE_COMMIT_SHORT`` constants are gone, so there is
no value left to fall back to.

The real population cannot be reproduced at the committed record's identity in
this tree (the record is frozen at ``983d1ef20`` and members have since
changed), so the controls exercise the identity path directly with ``build`` and
``_declared_population`` stubbed.  They never write under ``evidence/``.

Run by name:

    python3 -m unittest forensics.tools.tests.test_a16_identity -v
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
EVIDENCE = REPO / "evidence/a16"
PRODUCER = EVIDENCE / "build_evidence.py"
INVENTORY = EVIDENCE / "INVENTORY.json"

HEAD = subprocess.run(
    ["git", "-C", str(REPO), "rev-parse", "HEAD"],
    capture_output=True,
    text=True,
    check=True,
).stdout.strip()
#: The base the producer used to hardcode.  The absent-identity path must never
#: return it merely because no argument was passed.
HISTORICAL_BASE = "e946294ff0950d704852d06e79abd2d2bf30d60a"
#: A real ancestor, used to prove an injected record is followed.
INJECTED = "157ffc0cd"


def load_builder():
    spec = importlib.util.spec_from_file_location("a16_builder_identity", PRODUCER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def stub_records(_source_commit: str) -> dict:
    return {
        "INVENTORY.json": {
            "bundles": 0,
            "transparencyLogs": 0,
            "certificates": 0,
            "population": {"binding": "FROZEN"},
            "populationFiles": 0,
        },
        "PROFILE.json": {},
        "CONTROLS.json": {
            "summary": {"controls": 0, "codesCovered": 0, "boundaryCases": 0},
            "positive": {"observed": {"outcome": "STUB"}},
        },
    }


def run_with_stubs(builder, arguments):
    """Run ``main`` with the population and the record builders stubbed."""
    captured: dict[str, str] = {}

    def build(source_commit, _population=None):
        captured["source_commit"] = source_commit
        return stub_records(source_commit)

    population = {
        "members": [],
        "certificateMembers": [],
        "frozenAtCandidate": HEAD,
    }
    with mock.patch.object(builder, "_declared_population", return_value=population), \
         mock.patch.object(builder.sb, "growth_report", return_value=[]), \
         mock.patch.object(builder, "build", side_effect=build):
        code = builder.main(arguments)
    return code, captured


class PassedIdentity(unittest.TestCase):
    def test_a_passed_commit_is_honoured_and_is_not_the_historical_base(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            code, captured = run_with_stubs(
                builder, ["--out", out, "--source-commit", HEAD]
            )
        self.assertEqual(code, 0)
        self.assertEqual(captured["source_commit"], HEAD)
        self.assertNotEqual(captured["source_commit"], HISTORICAL_BASE)
        self.assertEqual(
            builder.source_identity(HEAD)["baseCommit"], HEAD
        )

    def test_a_syntactically_valid_non_commit_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "a16"
            with self.assertRaises(SystemExit):
                builder.main(["--out", str(target), "--source-commit", "0" * 40])
            self.assertFalse(target.exists() and any(target.iterdir()))

    def test_a_non_hex_identity_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(SystemExit):
                builder.main(
                    ["--out", str(Path(out) / "a16"), "--source-commit", "not-a-commit"]
                )


class AbsentIdentity(unittest.TestCase):
    def test_absent_identity_is_read_from_the_record_not_the_constant(self) -> None:
        builder = load_builder()
        declared = builder._declared_identity(INVENTORY)
        committed = json.loads(INVENTORY.read_text(encoding="utf-8"))[
            "sourceIdentity"
        ]["baseCommit"]
        self.assertEqual(declared, committed)
        self.assertNotEqual(declared, HISTORICAL_BASE)

    def test_absent_identity_with_no_record_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(SystemExit):
                builder._declared_identity(Path(out) / "absent.json")

    def test_absent_identity_with_an_invalid_record_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            record = Path(out) / "INVENTORY.json"
            record.write_text(
                json.dumps({"sourceIdentity": {"baseCommit": "nope"}}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit):
                builder._declared_identity(record)

    def test_there_is_no_hardcoded_base_to_fall_back_to(self) -> None:
        builder = load_builder()
        self.assertFalse(hasattr(builder, "BASE_COMMIT"))
        self.assertFalse(hasattr(builder, "BASE_COMMIT_SHORT"))

    def test_an_absent_flag_follows_the_record_not_the_constant(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as record_dir, tempfile.TemporaryDirectory() as out:
            record = Path(record_dir) / "INVENTORY.json"
            record.write_text(
                json.dumps({"sourceIdentity": {"baseCommit": INJECTED}}) + "\n",
                encoding="utf-8",
            )
            original = builder.A16
            builder.A16 = Path(record_dir)
            try:
                code, captured = run_with_stubs(builder, ["--out", out])
            finally:
                builder.A16 = original
        self.assertEqual(code, 0)
        self.assertEqual(captured["source_commit"], INJECTED)
        self.assertNotEqual(captured["source_commit"], HISTORICAL_BASE)


class IdentityHardening(unittest.TestCase):
    def test_the_executed_tool_must_be_the_declared_tools(self) -> None:
        builder = load_builder()
        builder._require_executed_tools(HEAD)  # the module under test ran at HEAD

    def test_a_tool_that_differs_from_the_declared_identity_is_refused(self) -> None:
        builder = load_builder()
        with mock.patch.object(builder, "_candidate_bytes", return_value=b"other tool"):
            with self.assertRaises(SystemExit):
                builder._require_executed_tools(HEAD)


if __name__ == "__main__":
    unittest.main()
