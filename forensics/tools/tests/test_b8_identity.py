#!/usr/bin/env python3
"""Focused controls for the B8 producer's source identity.

The producer must honour the commit passed to it.  When no identity is passed it
must not silently fall back to the historical ``BASE_COMMIT``: it takes the
identity the committed record already declares, and a missing or unreadable
record is a refusal.  These are the controls for the re-observation hand-off
(``docs/RE-FREEZE-PLAN.md``, B8 under ``EVIDENCE-REBASE-DECISION``).

SPDX-License-Identifier: Apache-2.0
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
EVIDENCE = REPO / "evidence/b8"
PRODUCER = EVIDENCE / "build_evidence.py"
ENFORCEMENT = EVIDENCE / "ENFORCEMENT.json"

#: The historical base the producer used to hardcode.  The absent-identity path
#: must never return it merely because no argument was passed.
HISTORICAL_BASE = "2ed2cd79f"

SYNTHETIC = "0123456789abcdef0123456789abcdef01234567"


def load_builder():
    spec = importlib.util.spec_from_file_location("b8_builder_identity", PRODUCER)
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
    def test_a_passed_identity_is_used_and_is_not_the_historical_base(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            run = run_producer("--out", out, "--source-commit", SYNTHETIC)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for name in ("ENFORCEMENT.json", "SCHEMA.json", "PENDING.json"):
                with self.subTest(name=name):
                    document = json.loads((Path(out) / name).read_text(encoding="utf-8"))
                    self.assertEqual(document["baseCommit"], SYNTHETIC)
                    self.assertNotEqual(document["baseCommit"], HISTORICAL_BASE)
            enforcement = json.loads(
                (Path(out) / "ENFORCEMENT.json").read_text(encoding="utf-8")
            )
            # The before-counts were observed at the historical base; that
            # provenance is retained and is not re-stamped with the record
            # identity.
            self.assertEqual(
                enforcement["refusalCounts"]["before"]["observedAt"],
                HISTORICAL_BASE,
            )

    def test_a_non_commit_identity_is_refused_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "b8"
            run = run_producer("--out", str(target), "--source-commit", "not-a-commit")
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(target.exists() and any(target.iterdir()))


class AbsentIdentity(unittest.TestCase):
    def test_absent_identity_is_read_from_the_record_not_the_constant(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            record = Path(out) / "ENFORCEMENT.json"
            record.write_text(
                json.dumps({"baseCommit": "a" * 40}) + "\n", encoding="utf-8"
            )
            declared = builder._declared_identity(record)
        self.assertEqual(declared, "a" * 40)
        self.assertNotEqual(declared, HISTORICAL_BASE)
        self.assertNotEqual(declared, builder.BASE_COMMIT)

    def test_absent_identity_with_no_record_is_refused(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            with self.assertRaises(SystemExit):
                builder._declared_identity(Path(out) / "absent.json")

    def test_absent_identity_uses_the_committed_records_identity(self) -> None:
        builder = load_builder()
        declared = builder._declared_identity(ENFORCEMENT)
        self.assertEqual(
            declared,
            json.loads(ENFORCEMENT.read_text(encoding="utf-8"))["baseCommit"],
        )
        with tempfile.TemporaryDirectory() as out:
            run = run_producer("--out", out)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            enforcement = json.loads(
                (Path(out) / "ENFORCEMENT.json").read_text(encoding="utf-8")
            )
        self.assertEqual(enforcement["baseCommit"], declared)


if __name__ == "__main__":
    unittest.main()
