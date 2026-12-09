#!/usr/bin/env python3
"""Synthetic suite for ``frc_seam_scan.py``'s absent-tool handling.

The seam scan counts symbol/string tokens through ``nm``, ``readelf``,
``strings`` and ``objcopy``.  When one is not installed the scan cannot run:
that must be an explicit ``NOT_RUN`` (exit 2), not a traceback and not a clean
``SEAM_SCAN_ABSENT`` verdict.

Run by name:

    python3 -m unittest forensics.tools.tests.test_frc_seam_scan -v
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
import frc_seam_scan as fs  # noqa: E402


class FrcSeamScanAbsentTool(unittest.TestCase):
    def test_run_absent_tool_raises_tool_absent(self) -> None:
        with mock.patch.object(
            fs.subprocess, "run", side_effect=FileNotFoundError("nm")
        ):
            with self.assertRaises(fs.ToolAbsent) as caught:
                fs._run(["nm", "-a", "x"])
        self.assertEqual(caught.exception.tool, "nm")

    def test_scan_on_a_synthetic_dump(self) -> None:
        # Tool present: a synthetic nm/strings dump is counted through PATTERN.
        def fake_run(argv: list[str]) -> str:
            if argv[0] == "nm" and "-a" in argv:
                return "CTGRIND\nnot_a_seam\n"
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            subject = Path(tmp) / "obj"
            subject.write_bytes(b"plain bytes")
            with mock.patch.object(fs, "_run", side_effect=fake_run):
                result = fs.scan(subject)
        self.assertEqual(result["symtab"], 1)
        self.assertEqual(result["dynsym"], 0)
        self.assertEqual(result["strings"], 0)

    def test_main_absent_tool_is_not_run(self) -> None:
        # Artifacts present, ELF reader absent: NOT_RUN/exit 2, no exception.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            argv = [
                "--candidate-dir", str(root),
                "--archive", str(root / "libcrypto.a"),
                "--control", str(root / "control"),
                "--out", str(root / "scan.json"),
            ]
            with mock.patch.object(
                fs, "_run", side_effect=fs.ToolAbsent("nm")
            ):
                with contextlib.redirect_stdout(io.StringIO()) as captured:
                    code = fs.main(argv)
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", captured.getvalue())
        self.assertIn("nm", captured.getvalue())


if __name__ == "__main__":
    unittest.main()
