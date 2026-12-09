#!/usr/bin/env python3
"""Focused controls for the A20 producer's source identity.

The producer must honour the commit passed to it.  When no identity is passed it
must not silently fall back to a hardcoded base: it takes the identity the
committed ``POLICY-PIN.json`` already declares, and a missing or unreadable
record is a refusal.  The historical ``BASE_COMMIT`` constant is gone, so there
is no value left to fall back to.

Run by name:

    python3 -m unittest forensics.tools.tests.test_a20_identity -v
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
EVIDENCE = REPO / "evidence/a20"
PRODUCER = EVIDENCE / "build_evidence.py"
PIN = EVIDENCE / "POLICY-PIN.json"

SYNTHETIC = "0123456789abcdef0123456789abcdef01234567"


def load_builder():
    spec = importlib.util.spec_from_file_location("a20_builder_identity", PRODUCER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def run_producer(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PRODUCER), *arguments],
        cwd=str(REPO),
        text=True,
        capture_output=True,
        timeout=300,
    )


class PassedIdentity(unittest.TestCase):
    def test_a_passed_identity_is_used(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            run = run_producer("--out", out, "--source-commit", SYNTHETIC)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            pin = json.loads((Path(out) / "POLICY-PIN.json").read_text(encoding="utf-8"))
            decision = json.loads((Path(out) / "DECISION.json").read_text(encoding="utf-8"))
        self.assertEqual(pin["candidate"]["commit"], SYNTHETIC)
        self.assertEqual(decision["candidate"]["commit"], SYNTHETIC)

    def test_a_non_commit_identity_is_refused_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "a20"
            run = run_producer("--out", str(target), "--source-commit", "not-a-commit")
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(target.exists() and any(target.iterdir()))


class AbsentIdentity(unittest.TestCase):
    def test_absent_identity_is_read_from_the_record(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            record = Path(out) / "POLICY-PIN.json"
            record.write_text(
                json.dumps({"candidate": {"commit": "a" * 40}}) + "\n",
                encoding="utf-8",
            )
            declared = builder._declared_identity(record)
        self.assertEqual(declared, "a" * 40)

    def test_absent_identity_with_no_record_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(SystemExit):
                builder._declared_identity(Path(out) / "absent.json")

    def test_absent_identity_with_an_invalid_record_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            record = Path(out) / "POLICY-PIN.json"
            record.write_text(
                json.dumps({"candidate": {"commit": "nope"}}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit):
                builder._declared_identity(record)

    def test_there_is_no_hardcoded_base_to_fall_back_to(self) -> None:
        builder = load_builder()
        self.assertFalse(hasattr(builder, "BASE_COMMIT"))

    def test_absent_identity_uses_the_committed_records_identity(self) -> None:
        builder = load_builder()
        declared = builder._declared_identity(PIN)
        committed = json.loads(PIN.read_text(encoding="utf-8"))["candidate"]["commit"]
        self.assertEqual(declared, committed)
        with tempfile.TemporaryDirectory() as out:
            run = run_producer("--out", out)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            pin = json.loads((Path(out) / "POLICY-PIN.json").read_text(encoding="utf-8"))
        self.assertEqual(pin["candidate"]["commit"], declared)

    def test_an_absent_flag_follows_the_record_not_the_committed_identity(self) -> None:
        # Point the producer at a record that declares a different identity and
        # prove the run follows it, rather than any hardcoded value.
        builder = load_builder()
        synthetic = "fedcba9876543210fedcba9876543210fedcba98"
        committed = json.loads(PIN.read_text(encoding="utf-8"))["candidate"]["commit"]
        with tempfile.TemporaryDirectory() as record_dir, tempfile.TemporaryDirectory() as out:
            record = Path(record_dir) / "POLICY-PIN.json"
            record.write_text(
                json.dumps({"candidate": {"commit": synthetic}}) + "\n",
                encoding="utf-8",
            )
            builder.HERE = Path(record_dir)
            code = builder.main(["--out", out])
            pin = json.loads((Path(out) / "POLICY-PIN.json").read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertEqual(pin["candidate"]["commit"], synthetic)
        self.assertNotEqual(synthetic, committed)


if __name__ == "__main__":
    unittest.main()
