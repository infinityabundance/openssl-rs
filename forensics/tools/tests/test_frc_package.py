#!/usr/bin/env python3
"""Controls for `forensics/tools/frc_package.py` (FRC-7, partial).

The package is only useful if it refuses when evidence moves.  These controls use
a temporary tree, never the repository, and cover: a fresh package verifies, one
changed byte is drift, and a recorded-but-absent file is its own refusal.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import io
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import frc_package as pkg  # noqa: E402


def _fixture(root: Path) -> None:
    (root / "evidence" / "frc").mkdir(parents=True)
    (root / "evidence" / "frc" / "RECEIPT.md").write_text("one\n", encoding="utf-8")
    (root / "evidence" / "frc11").mkdir(parents=True)
    (root / "evidence" / "frc11" / "RECEIPT.md").write_text("two\n", encoding="utf-8")
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "FRC-TODO.md").write_text("queue\n", encoding="utf-8")
    (root / "forensics" / "frc").mkdir(parents=True)
    (root / "forensics" / "frc" / "TOOLS.json").write_text("{}\n", encoding="utf-8")


class Package(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        _fixture(self.root)

    def _run(self, *args: str) -> tuple[int, str]:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = pkg.main([*args, "--root", str(self.root)])
        return code, buffer.getvalue()

    def test_write_then_check_is_clean(self) -> None:
        self.assertEqual(self._run("--write")[0], 0)
        code, out = self._run("--check")
        self.assertEqual(code, 0, out)
        self.assertIn("ok", out)

    def test_one_changed_byte_is_drift(self) -> None:
        self.assertEqual(self._run("--write")[0], 0)
        target = self.root / "evidence" / "frc11" / "RECEIPT.md"
        target.write_text("two\nthree\n", encoding="utf-8")
        code, out = self._run("--check")
        self.assertEqual(code, 1)
        self.assertIn(pkg.PKG_DRIFT, out)
        self.assertIn("evidence/frc11/RECEIPT.md", out)

    def test_recorded_but_absent_file_is_refused(self) -> None:
        self.assertEqual(self._run("--write")[0], 0)
        (self.root / "evidence" / "frc11" / "RECEIPT.md").unlink()
        code, out = self._run("--check")
        self.assertEqual(code, 1)
        self.assertIn(pkg.PKG_ABSENT_FILE, out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
