#!/usr/bin/env python3
"""Focused controls for the A11 producer's source identity.

The producer must honour the commit passed to it.  When no identity is passed it
takes the identity the committed ``SCAN.json`` already declares
(``sourceIdentity.baseCommit``); a missing or invalid record is a refusal.  The
historical ``BASE_COMMIT`` constant is gone, so there is no value left to fall
back to.

The scan hashes the working tree, so ``--source-commit`` is not accepted on the
caller's word: it must resolve to a commit, the checkout must be that commit,
and the executed ``harden.py`` must be the tool that commit carries.  The
controls stub the three builders so they never write under ``evidence/``.

Run by name:

    python3 -m unittest forensics.tools.tests.test_a11_identity -v
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
EVIDENCE = REPO / "evidence/a11"
PRODUCER = EVIDENCE / "build_evidence.py"
SCAN = EVIDENCE / "SCAN.json"
TOOL = REPO / "forensics/tools/harden.py"

HEAD = subprocess.run(
    ["git", "-C", str(REPO), "rev-parse", "HEAD"],
    capture_output=True,
    text=True,
    check=True,
).stdout.strip()
HISTORICAL_BASE = "ceef3c6f33e2aee8b0fb8468b1c8599d95ea6fde"
INJECTED = "157ffc0cd"


def load_builder():
    spec = importlib.util.spec_from_file_location("a11_builder_identity", PRODUCER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def stub_scan(source_commit, _members=None):
    return {
        "population": {"binding": "FROZEN", "files": 0},
        "summary": {
            "examined": 0,
            "strictOk": 0,
            "skippedSize": 0,
            "refused": 0,
        },
    }


def stub_differential(_source_commit):
    return {}


def stub_controls(_source_commit):
    return {"summary": {"codes": 0, "controls": 0}}


def run_with_stubs(builder, arguments):
    captured: dict[str, str] = {}

    def scan(source_commit, members=None):
        captured["source_commit"] = source_commit
        return stub_scan(source_commit, members)

    with mock.patch.object(builder, "build_scan", side_effect=scan), \
         mock.patch.object(builder, "build_differential", side_effect=stub_differential), \
         mock.patch.object(builder, "build_controls", side_effect=stub_controls):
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

    def test_a_syntactically_valid_non_commit_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "a11"
            with self.assertRaises(SystemExit):
                builder.main(["--out", str(target), "--source-commit", "0" * 40])
            self.assertFalse(target.exists() and any(target.iterdir()))

    def test_a_non_hex_identity_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(SystemExit):
                builder.main(
                    ["--out", str(Path(out) / "a11"), "--source-commit", "not-a-commit"]
                )


class AbsentIdentity(unittest.TestCase):
    def test_absent_identity_is_read_from_the_record(self) -> None:
        builder = load_builder()
        declared = builder._declared_identity(SCAN)
        committed = json.loads(SCAN.read_text(encoding="utf-8"))["sourceIdentity"][
            "baseCommit"
        ]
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
            record = Path(out) / "SCAN.json"
            record.write_text(
                json.dumps({"sourceIdentity": {"baseCommit": "nope"}}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit):
                builder._declared_identity(record)

    def test_there_is_no_hardcoded_base_to_fall_back_to(self) -> None:
        builder = load_builder()
        self.assertFalse(hasattr(builder, "BASE_COMMIT"))

    def test_absent_identity_uses_the_committed_record_identity(self) -> None:
        builder = load_builder()
        declared = builder._declared_identity(SCAN)
        with mock.patch.object(builder, "_require_working_tree"), \
             tempfile.TemporaryDirectory() as out:
            code, captured = run_with_stubs(builder, ["--out", out])
        self.assertEqual(code, 0)
        self.assertEqual(captured["source_commit"], declared)

    def test_an_absent_flag_follows_the_record_not_the_constant(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as record_dir, tempfile.TemporaryDirectory() as out:
            record = Path(record_dir) / "SCAN.json"
            record.write_text(
                json.dumps({"sourceIdentity": {"baseCommit": INJECTED}}) + "\n",
                encoding="utf-8",
            )
            original = builder.SCAN_RECORD
            builder.SCAN_RECORD = record
            try:
                with mock.patch.object(builder, "_require_working_tree"):
                    code, captured = run_with_stubs(builder, ["--out", out])
            finally:
                builder.SCAN_RECORD = original
        self.assertEqual(code, 0)
        self.assertEqual(captured["source_commit"], INJECTED)
        self.assertNotEqual(captured["source_commit"], HISTORICAL_BASE)


class IdentityHardening(unittest.TestCase):
    def test_the_checked_out_tree_must_be_the_declared_identity(self) -> None:
        builder = load_builder()
        builder._require_working_tree(HEAD)  # the tree under test is at HEAD

    def test_a_different_checked_out_identity_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "a11"
            with self.assertRaises(SystemExit):
                builder.main(["--out", str(target), "--source-commit", INJECTED])
            self.assertFalse(target.exists() and any(target.iterdir()))

    def test_a_tool_that_differs_from_the_declared_identity_is_refused(self) -> None:
        builder = load_builder()
        with mock.patch.object(builder, "_blob_at", return_value=b"other tool"):
            with self.assertRaises(SystemExit):
                builder._require_working_tree(HEAD)

    def test_the_recorded_tool_is_the_declared_tool(self) -> None:
        builder = load_builder()
        identity = builder.tool_identity(HEAD)
        self.assertEqual(
            identity["sha256"], hashlib.sha256(TOOL.read_bytes()).hexdigest()
        )

    def test_freeze_population_must_name_the_source_identity(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "a11"
            code = builder.main(
                [
                    "--out",
                    str(target),
                    "--source-commit",
                    HEAD,
                    "--freeze-population",
                    INJECTED,
                ]
            )
            self.assertEqual(code, 2)
            self.assertFalse(target.exists() and any(target.iterdir()))


if __name__ == "__main__":
    unittest.main()
