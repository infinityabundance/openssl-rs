#!/usr/bin/env python3
"""Controls for the callback-enumeration gate's source-drift verdict.

The gate used to collapse ``git diff --quiet <base> -- src`` into a single
boolean, so "the base commit is unavailable in this checkout" (``git`` exit
128) and "``src/`` differs" (exit 1) were indistinguishable: both became
``src_tree_unchanged(...) == False`` and failed the gate without naming a
cause. The gate now reports a four-valued verdict. These controls pin each
verdict with a temporary local git repository (no network):

* ``SOURCE_UNCHANGED`` -- resolvable base, ``src/`` identical;
* ``SOURCE_CHANGED`` -- resolvable base, a ``src/`` file modified;
* ``SOURCE_PREDATES_RECORD`` -- the record did not exist at the base it names;
* ``SOURCE_UNAVAILABLE`` -- unresolvable base SHA;
* ``SOURCE_COMPARISON_FAILED`` -- root is not a git repository.

Run inside the court:

    python3 forensics/tools/tests/test_callback_enumeration_gate.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import callback_enumeration_gate as gate  # noqa: E402


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True)


class SourceDriftVerdictControls(unittest.TestCase):
    """The four verdicts are disjoint and each names its own cause."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "repo"
        (self.root / "src").mkdir(parents=True)
        (self.root / "src" / "lib.rs").write_text(
            "pub fn f() {}\n", encoding="utf-8")
        # A record that exists at the base commit, so the change control below
        # exercises the genuine-drift path rather than the pre-work marker.
        (self.root / "evidence").mkdir()
        (self.root / "evidence" / "present.json").write_text(
            "{}\n", encoding="utf-8")
        _git(self.root, "init", "-q")
        _git(self.root, "config", "user.email", "court@example.com")
        _git(self.root, "config", "user.name", "court")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-q", "--no-gpg-sign", "-m", "initial")
        self.base = _git(self.root, "rev-parse", "HEAD").stdout.strip()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resolvable_base_without_change_is_source_unchanged(self) -> None:
        result = gate.src_tree_status(str(self.root), self.base)
        self.assertEqual(result.verdict, gate.SOURCE_UNCHANGED)
        self.assertEqual(result.base_commit, self.base)
        self.assertEqual(result.git_exit_code, 0)
        self.assertEqual(result.stderr, "")

    def test_resolvable_base_with_changed_src_is_source_changed(self) -> None:
        (self.root / "src" / "lib.rs").write_text(
            "pub fn f() {}\npub fn g() {}\n", encoding="utf-8")
        result = gate.src_tree_status(str(self.root), self.base)
        self.assertEqual(result.verdict, gate.SOURCE_CHANGED)
        self.assertEqual(result.base_commit, self.base)
        self.assertEqual(result.git_exit_code, 1)

    def test_record_absent_at_base_is_source_predates_record(self) -> None:
        # The record is added *after* the base it declares, the pre-work-marker
        # shape: src/ is unchanged, but no drift may be claimed.
        later = self.root / "evidence" / "later.json"
        later.write_text("{}\n", encoding="utf-8")
        _git(self.root, "add", "evidence/later.json")
        _git(self.root, "commit", "-q", "--no-gpg-sign", "-m", "record")
        added = _git(self.root, "rev-parse", "HEAD").stdout.strip()
        result = gate.src_tree_status(
            str(self.root), self.base, "evidence/later.json")
        self.assertEqual(result.verdict, gate.SOURCE_PREDATES_RECORD)
        self.assertEqual(result.base_commit, self.base)
        self.assertEqual(result.first_added, added)

    def test_record_present_at_base_with_moved_src_is_source_changed(self) -> None:
        # The record existed at the base and src/ has moved: a genuine change
        # must still be reported, not excused by the pre-work-marker clause.
        (self.root / "src" / "lib.rs").write_text(
            "pub fn f() {}\npub fn g() {}\n", encoding="utf-8")
        result = gate.src_tree_status(
            str(self.root), self.base, "evidence/present.json")
        self.assertEqual(result.verdict, gate.SOURCE_CHANGED)
        self.assertEqual(result.base_commit, self.base)
        self.assertEqual(result.git_exit_code, 1)

    def test_unresolvable_sha_is_source_unavailable(self) -> None:
        missing = "0" * 40
        result = gate.src_tree_status(str(self.root), missing)
        self.assertEqual(result.verdict, gate.SOURCE_UNAVAILABLE)
        self.assertEqual(result.base_commit, missing)
        self.assertNotEqual(result.git_exit_code, 0)
        self.assertNotEqual(result.stderr, "")

    def test_non_repo_directory_is_source_comparison_failed(self) -> None:
        nonrepo = Path(self._tmp.name) / "nonrepo"
        (nonrepo / "src").mkdir(parents=True)
        result = gate.src_tree_status(str(nonrepo), self.base)
        self.assertEqual(result.verdict, gate.SOURCE_COMPARISON_FAILED)
        self.assertEqual(result.base_commit, self.base)
        self.assertNotEqual(result.git_exit_code, 0)
        self.assertNotEqual(result.stderr, "")

    def test_absent_base_commit_is_source_unavailable(self) -> None:
        result = gate.src_tree_status(str(self.root), None)
        self.assertEqual(result.verdict, gate.SOURCE_UNAVAILABLE)
        self.assertIsNone(result.git_exit_code)
        self.assertNotEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
