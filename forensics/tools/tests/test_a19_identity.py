#!/usr/bin/env python3
"""Focused controls for the A19 producer's source identity.

The producer must honour the commit passed to it.  When no identity is passed it
must not silently fall back to a hardcoded base: it takes the identity the
committed record already declares, and a missing or unreadable record is a
refusal.  The historical ``BASE_COMMIT``/``BASE_COMMIT_SHORT`` constants are
gone, so there is no value left to fall back to.

The producer's *real* log builder (``real_specs``) was once blocked in this
working tree by the ``ETP0-CLM-032`` live-digest drift; that pin was advanced in
``forensics/ETP0-CLM-032-PIN-CORRECTION.md`` and ``real_specs`` now succeeds
(see ``test_a19_pin``).  These controls still exercise the identity path
directly and run ``main`` with a minimal empty log, so they isolate identity
from the correction log's contents; they never touch ``evidence/``.

Run by name:

    python3 -m unittest forensics.tools.tests.test_a19_identity -v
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
EVIDENCE = REPO / "evidence/a19"
PRODUCER = EVIDENCE / "build_evidence.py"
CONTROLS = EVIDENCE / "CONTROLS.json"

SYNTHETIC = "0123456789abcdef0123456789abcdef01234567"


def load_builder():
    spec = importlib.util.spec_from_file_location("a19_builder_identity", PRODUCER)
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


def run_main_with_empty_log(builder, arguments):
    """Run ``main`` with the drifted real-log builder replaced by an empty log.

    Only the injected empty log is exempted from ``verify_log``; the control
    fixtures inside ``build_controls`` still verify their own real log.
    """
    empty = {}
    real_verify = builder.cr.verify_log

    def build_log_stub(source_commit):
        log = builder.cr.new_log(source_identity=builder.source_identity(source_commit))
        empty["log"] = log
        return log, []

    def selective_verify(log):
        return {"outcomes": {}} if log is empty.get("log") else real_verify(log)

    with mock.patch.object(builder, "build_real_log", build_log_stub), \
         mock.patch.object(builder.cr, "verify_log", selective_verify):
        return builder.main(arguments)


class PassedIdentity(unittest.TestCase):
    def test_the_builders_stamp_the_passed_identity(self) -> None:
        builder = load_builder()
        self.assertEqual(builder.candidate_record(SYNTHETIC)["baseCommit"], SYNTHETIC)
        self.assertEqual(
            builder.candidate_record(SYNTHETIC)["baseCommitShort"], SYNTHETIC[:9]
        )
        self.assertEqual(builder.source_identity(SYNTHETIC)["baseCommit"], SYNTHETIC)
        log = builder.cr.new_log()
        self.assertEqual(
            builder.build_status(log, [], SYNTHETIC)["candidate"]["baseCommit"],
            SYNTHETIC,
        )
        propagation = builder.build_propagation(log, SYNTHETIC)
        self.assertEqual(propagation["candidate"]["baseCommit"], SYNTHETIC)
        self.assertEqual(propagation["sourceIdentity"]["baseCommit"], SYNTHETIC)
        self.assertEqual(
            builder.build_controls(SYNTHETIC)["candidate"]["baseCommit"], SYNTHETIC
        )

    def test_main_threads_the_passed_identity(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            code = run_main_with_empty_log(
                builder, ["--out", out, "--source-commit", SYNTHETIC]
            )
            self.assertEqual(code, 0)
            for name in ("CONTROLS.json", "STATUS.json"):
                document = json.loads(
                    (Path(out) / name).read_text(encoding="utf-8")
                )
                self.assertEqual(document["candidate"]["baseCommit"], SYNTHETIC)
            propagation = json.loads(
                (Path(out) / "PROPAGATION.json").read_text(encoding="utf-8")
            )
            self.assertEqual(propagation["candidate"]["baseCommit"], SYNTHETIC)
            self.assertEqual(
                propagation["sourceIdentity"]["baseCommit"], SYNTHETIC
            )
            events = json.loads((Path(out) / "EVENTS.json").read_text(encoding="utf-8"))
            self.assertEqual(events["sourceIdentity"]["baseCommit"], SYNTHETIC)

    def test_a_non_commit_identity_is_refused_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            target = Path(out) / "a19"
            run = run_producer("--out", str(target), "--source-commit", "not-a-commit")
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(target.exists() and any(target.iterdir()))


class AbsentIdentity(unittest.TestCase):
    def test_absent_identity_is_read_from_the_record(self) -> None:
        builder = load_builder()
        with tempfile.TemporaryDirectory() as out:
            record = Path(out) / "CONTROLS.json"
            record.write_text(
                json.dumps({"candidate": {"baseCommit": "a" * 40}}) + "\n",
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
            record = Path(out) / "CONTROLS.json"
            record.write_text(
                json.dumps({"candidate": {"baseCommit": "nope"}}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit):
                builder._declared_identity(record)

    def test_there_is_no_hardcoded_base_to_fall_back_to(self) -> None:
        builder = load_builder()
        self.assertFalse(hasattr(builder, "BASE_COMMIT"))
        self.assertFalse(hasattr(builder, "BASE_COMMIT_SHORT"))

    def test_absent_identity_uses_the_committed_records_identity(self) -> None:
        builder = load_builder()
        declared = builder._declared_identity(CONTROLS)
        committed = json.loads(CONTROLS.read_text(encoding="utf-8"))["candidate"]["baseCommit"]
        self.assertEqual(declared, committed)
        with tempfile.TemporaryDirectory() as out:
            code = run_main_with_empty_log(builder, ["--out", out])
            self.assertEqual(code, 0)
            controls = json.loads(
                (Path(out) / "CONTROLS.json").read_text(encoding="utf-8")
            )
        self.assertEqual(controls["candidate"]["baseCommit"], declared)

    def test_an_absent_flag_follows_the_record_not_the_committed_identity(self) -> None:
        # Point the producer at a record that declares a different identity and
        # prove the run follows it, rather than any hardcoded value.
        builder = load_builder()
        synthetic = "fedcba9876543210fedcba9876543210fedcba98"
        committed = json.loads(CONTROLS.read_text(encoding="utf-8"))["candidate"]["baseCommit"]
        with tempfile.TemporaryDirectory() as record_dir, tempfile.TemporaryDirectory() as out:
            record = Path(record_dir) / "CONTROLS.json"
            record.write_text(
                json.dumps({"candidate": {"baseCommit": synthetic}}) + "\n",
                encoding="utf-8",
            )
            builder.EVIDENCE = Path(record_dir)
            code = run_main_with_empty_log(builder, ["--out", out])
            controls = json.loads(
                (Path(out) / "CONTROLS.json").read_text(encoding="utf-8")
            )
        self.assertEqual(code, 0)
        self.assertEqual(controls["candidate"]["baseCommit"], synthetic)
        self.assertNotEqual(synthetic, committed)


if __name__ == "__main__":
    unittest.main()
