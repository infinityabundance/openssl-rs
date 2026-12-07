#!/usr/bin/env python3
"""Synthetic suite for ``generated_obj_table_check.py``.

The gate exists because several committed sources carry authority data
(NID/OID tables, CLI tables, DH constants, NTT roots): a hand-edited generated
file is a data-integrity defect, not a formatting nuisance.  These cases use a
synthetic spec and a patched generator, so no real generator runs and no
``artifacts/`` input is read.

Run by name:

    python3 -m unittest forensics.tools.tests.test_generated_obj_table_check -v
"""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import generated_obj_table_check as goc  # noqa: E402


class GeneratedObjTableCheck(unittest.TestCase):
    def test_equal_bytes_have_no_difference(self) -> None:
        self.assertIsNone(goc.first_difference(b"a\nb\n", b"a\nb\n"))

    def test_hand_edit_is_reported(self) -> None:
        detail = goc.first_difference(b"a\nb\n", b"a\nc\n")
        self.assertIsNotNone(detail)
        self.assertIn("line 2", detail)

    def test_perturb_changes_a_visible_byte(self) -> None:
        original = b"abcdefghijklmnop\n"
        perturbed = goc._perturb(original)
        self.assertNotEqual(perturbed, original)
        self.assertIsNotNone(goc.first_difference(original, perturbed))

    def test_control_detects_a_perturbation(self) -> None:
        spec = goc.Spec("synthetic", "evidence/synthetic.rs", "synthetic")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            (root / "evidence" / "synthetic.rs").write_bytes(b"generated content\n")
            with mock.patch.object(goc, "REPO_ROOT", root), mock.patch.object(
                goc, "generate_bytes", lambda _spec: b"generated content\n"
            ), contextlib.redirect_stdout(io.StringIO()):
                code = goc._negative_control((spec,))
        self.assertEqual(code, 0)

    def test_control_fails_when_comparison_is_blind(self) -> None:
        # If generation returned exactly the perturbed bytes the control would
        # see no difference and must report failure, not success.
        spec = goc.Spec("synthetic", "evidence/synthetic.rs", "synthetic")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            committed = root / "evidence" / "synthetic.rs"
            committed.write_bytes(b"generated content\n")
            blind = goc._perturb(committed.read_bytes())
            with mock.patch.object(goc, "REPO_ROOT", root), mock.patch.object(
                goc, "generate_bytes", lambda _spec: blind
            ), contextlib.redirect_stdout(io.StringIO()):
                code = goc._negative_control((spec,))
        self.assertEqual(code, 1)

    def test_missing_candidate_is_not_run_exit_two(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = goc.main(
                ["--only", "obj_table", "--candidate", "/nonexistent/table.rs"]
            )
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", out.getvalue())

    def test_main_passes_on_identical_synthetic_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "table.rs"
            candidate.write_bytes(b"same\n")
            with mock.patch.object(
                goc, "generate_bytes", lambda _spec: b"same\n"
            ), contextlib.redirect_stdout(io.StringIO()):
                code = goc.main(["--only", "obj_table", "--candidate", str(candidate)])
        self.assertEqual(code, 0)

    def test_main_fails_on_a_stale_synthetic_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "table.rs"
            candidate.write_bytes(b"hand-edited\n")
            with mock.patch.object(
                goc, "generate_bytes", lambda _spec: b"generated\n"
            ), contextlib.redirect_stdout(io.StringIO()):
                code = goc.main(["--only", "obj_table", "--candidate", str(candidate)])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
