#!/usr/bin/env python3
"""Synthetic controls: an absent required input is UNAVAILABLE, never a pass.

Two subprocess-backed gates in ``docs_consistency.py`` failed on a clean CI
checkout because their inputs are gitignored/unbuilt: ``pair-contract-seam``
named the untracked ``artifacts/phase2`` pair, and ``generated-obj-table`` needs
an authority source tree CI deletes. Both now map the checker's exit 2 (absent
input or tool) to ``UNAVAILABLE``, distinct from a definite failure (exit 1) and
from a pass (exit 0).

The contract proven here:

* absent input  -> ``UNAVAILABLE``; default exit 0, ``--require-inputs`` exit 1;
* present-but-wrong input -> ``FAIL`` in both modes;
* present-and-correct input -> ``PASS`` in both modes.

``subprocess.run`` is patched so no real checker, artifact or authority source is
read; each case finishes in milliseconds.

Run by name:

    python3 -m unittest forensics.tools.tests.test_docs_consistency_unavailable -v
"""

from __future__ import annotations

import contextlib
import io
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import docs_consistency as dc  # noqa: E402


def _completed(rc: int, out: str = "", err: str = "") -> types.SimpleNamespace:
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


class _SeamContract:
    """Shared controls for the two subprocess-backed seams."""

    seam = None  # set by subclass

    def _run(self, rc: int, out: str = "", err: str = ""):
        with mock.patch.object(
            dc.subprocess, "run", return_value=_completed(rc, out, err)
        ):
            return self.seam()

    def test_absent_input_is_unavailable_not_a_problem(self) -> None:
        result = self._run(2, err="artifact is absent")
        self.assertEqual(result.problems, [])
        self.assertEqual(len(result.unavailable), 1)
        self.assertIn("artifact is absent", result.unavailable[0])

    def test_present_but_mismatched_input_is_a_problem(self) -> None:
        result = self._run(1, out="the committed source differs")
        self.assertEqual(result.unavailable, [])
        self.assertEqual(len(result.problems), 1)

    def test_present_and_correct_input_passes(self) -> None:
        result = self._run(0, out="PASS")
        self.assertEqual(result.problems, [])
        self.assertEqual(result.unavailable, [])

    def test_absence_exit_zero_by_default_and_fails_under_require_inputs(
        self,
    ) -> None:
        result = self._run(2, err="absent")
        hard_failure = bool(result.problems)
        # The exact mapping `main` uses to choose its exit code.
        self.assertEqual(dc._verdict(hard_failure, False, result.unavailable), 0)
        self.assertEqual(dc._verdict(hard_failure, True, result.unavailable), 1)

    def test_mismatch_exit_nonzero_in_both_modes(self) -> None:
        result = self._run(1, out="differs")
        hard_failure = bool(result.problems)
        self.assertEqual(dc._verdict(hard_failure, False, result.unavailable), 1)
        self.assertEqual(dc._verdict(hard_failure, True, result.unavailable), 1)


class PairContractSeam(_SeamContract, unittest.TestCase):
    seam = staticmethod(dc.pair_contract_seam)


class GeneratedObjTableSeam(_SeamContract, unittest.TestCase):
    seam = staticmethod(dc.generated_obj_table)


class VerdictSemantics(unittest.TestCase):
    def test_default_tolerates_unavailable(self) -> None:
        self.assertEqual(dc._verdict(False, False, ["absent"]), 0)

    def test_strict_fails_closed_on_unavailable(self) -> None:
        self.assertEqual(dc._verdict(False, True, ["absent"]), 1)

    def test_strict_with_nothing_unavailable_passes(self) -> None:
        self.assertEqual(dc._verdict(False, True, []), 0)

    def test_definite_failure_fails_in_both_modes(self) -> None:
        self.assertEqual(dc._verdict(True, False, []), 1)
        self.assertEqual(dc._verdict(True, True, []), 1)
        self.assertEqual(dc._verdict(True, False, ["absent"]), 1)

    def test_main_accepts_require_inputs(self) -> None:
        # `--list` returns before any subprocess, so this only proves the flag
        # parses and the early path is unaffected.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(dc.main(["--list", "--require-inputs"]), 0)


if __name__ == "__main__":
    unittest.main()
