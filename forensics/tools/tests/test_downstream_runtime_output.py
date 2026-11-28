#!/usr/bin/env python3
"""The corpus harness must honour --output in every mode (PFP-100).

`--check` used to return before `--output` was resolved, so `--check --output
<scratch>` silently validated the committed atlas instead of the scratch file --
a checker that reads the wrong subject reports on something other than what was
asked.  This control proves the scratch path is the subject and that validating
it never touches the committed atlas.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TOOLS))

import downstream_runtime as dr  # noqa: E402


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class OutputPathIsTheSubject(unittest.TestCase):
    def setUp(self) -> None:
        self.committed = ROOT / "forensics" / "downstream" / "runtime-functional-atlas.json"
        self.before = _digest(self.committed)

    def tearDown(self) -> None:
        self.assertEqual(_digest(self.committed), self.before,
                         "a check of a scratch atlas must not write the committed atlas")

    def test_check_reads_the_scratch_atlas(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory) / "atlas.json"
            # An empty body cannot satisfy the runtime findings, so a check that
            # reads this file must refuse.
            scratch.write_text(json.dumps({"body": {}}), encoding="utf-8")
            buffer = io.StringIO()
            with mock.patch.object(dr.phase24_guard, "require_admitted", lambda: None):
                with redirect_stdout(buffer):
                    code = dr.main(["--check", "--output", str(scratch)])
        self.assertEqual(code, 1)
        self.assertIn("atlas.json", buffer.getvalue())
        self.assertEqual(dr.ATLAS_PATH.name, "atlas.json")

    def test_a_missing_scratch_atlas_is_absent_not_silently_committed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory) / "missing.json"
            buffer = io.StringIO()
            with mock.patch.object(dr.phase24_guard, "require_admitted", lambda: None):
                with redirect_stdout(buffer):
                    code = dr.main(["--check", "--output", str(scratch)])
        self.assertEqual(code, 1)
        self.assertIn("missing.json", buffer.getvalue())


class ProducedNoProgramIsABuildOutcome(unittest.TestCase):
    """A tree that produced no program is a build outcome, not a load failure.

    PFP-103: the runner records 'the rebuilt pristine tree holds no program'
    at the load stage, but no program was ever produced, so the failure class
    must be a build outcome.  The class is subject-specific because the failure
    is attributed to whichever OpenSSL distribution the tree was rebuilt
    against.
    """

    def test_subject_specific_build_outcome_class(self) -> None:
        self.assertEqual(dr._runtime_build_failure_class("candidate"),
                         "candidate-build-failure")
        self.assertEqual(dr._runtime_build_failure_class("authority"),
                         "authority-build-failure")
        for subject in ("candidate", "authority"):
            self.assertNotEqual(dr._runtime_build_failure_class(subject),
                                "load-failure")
            self.assertIn("build-failure", dr._runtime_build_failure_class(subject))


if __name__ == "__main__":
    unittest.main(verbosity=2)
