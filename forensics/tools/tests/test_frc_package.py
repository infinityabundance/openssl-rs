#!/usr/bin/env python3
"""Controls for `forensics/tools/frc_package.py` (FRC-7, partial).

The package is only useful if it refuses when evidence moves.  These controls use
a temporary tree, never the repository, and cover: a fresh package verifies, one
changed byte is drift, a recorded-but-absent file is its own refusal, and a
transient bytecode/editor artefact is never bound.  The exclusion has a mutation
control: disabling the predicate makes the same artefact appear, so the
regression test is not a tautology.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import io
import json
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

    def _package_paths(self) -> set[str]:
        document = json.loads(
            (self.root / "evidence" / "frc" / "PACKAGE.json").read_text(encoding="utf-8")
        )
        return {entry["path"] for entry in document["files"]}

    def _write_transient(self) -> Path:
        transient = (
            self.root / "evidence" / "frc" / "__pycache__" / "helper.cpython-311.pyc"
        )
        transient.parent.mkdir(parents=True)
        transient.write_bytes(b"\x00bytecode")
        return transient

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

    def test_transient_bytecode_is_not_bound(self) -> None:
        self._write_transient()
        self.assertEqual(self._run("--write")[0], 0)
        paths = self._package_paths()
        self.assertNotIn(
            "evidence/frc/__pycache__/helper.cpython-311.pyc", paths,
            "a bytecode cache must never be content-addressed evidence",
        )
        # The exclusion is narrow: a legitimate sibling is still bound.
        self.assertIn("evidence/frc/RECEIPT.md", paths)
        self.assertEqual(self._run("--check")[0], 0)

    def test_transient_predicate_is_narrow(self) -> None:
        # Transcripts, man pages, split binary volumes and scripts are evidence.
        for kept in (
            "evidence/frc3/man.3",
            "evidence/frc4/part.A",
            "evidence/frc4/split_strip.py",
            "evidence/frc4/build.log",
        ):
            self.assertFalse(pkg.is_transient(Path(kept)), kept)
        for dropped in (
            "evidence/frc4/__pycache__/split_strip.cpython-311.pyc",
            "evidence/frc4/loose.pyc",
            "evidence/frc4/.DS_Store",
            "evidence/frc4/draft.md.swp",
        ):
            self.assertTrue(pkg.is_transient(Path(dropped)), dropped)

    def test_exclusion_is_load_bearing(self) -> None:
        """Mutation control: without the predicate the same artefact is bound.

        That is the defect this change removes, and it means
        ``test_transient_bytecode_is_not_bound`` fails under the mutation rather
        than passing for an unrelated reason.
        """
        transient_path = "evidence/frc/__pycache__/helper.cpython-311.pyc"
        self._write_transient()
        original = pkg.is_transient
        pkg.is_transient = lambda relative: False  # noqa: ARG005 - the mutation
        try:
            self.assertEqual(self._run("--write")[0], 0)
            self.assertIn(transient_path, self._package_paths())
        finally:
            pkg.is_transient = original


if __name__ == "__main__":
    unittest.main(verbosity=2)
