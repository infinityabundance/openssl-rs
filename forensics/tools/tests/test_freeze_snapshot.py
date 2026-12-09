#!/usr/bin/env python3
"""Synthetic tests for the read-only snapshot reproduction in ``freeze_all.py``.

The mechanism exists so that a pinned generator is measured against the tree of
its *own* identity, not the working tree it happens to be started in.  These
tests use throwaway git repositories under a temporary directory; no record
generator of this project is executed and the real corpus is untouched.

Controls covered:

* the producer a reproduction executes is the snapshot's copy, and its
  ``--out`` is a writable directory outside the snapshot;
* a producer that tries to write an input in place fails against the read-only
  snapshot, and the failure is reported as ``NOT_RUN`` (never as a pass);
* a pin that does not resolve, or a producer absent at its pin, is ``NOT_RUN``
  with the exact blocker and no snapshot is left behind;
* snapshots are created as detached worktrees, are read-only, and are removed
  explicitly (registration included);
* two runs into fresh output directories are compared byte for byte, and the
  produced bytes are compared with the record committed at the pin;
* an unpinned generator is withheld and a DECISION generator is never run.

Run by name:

    python3 -m unittest forensics.tools.tests.test_freeze_snapshot -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import freeze_all as fa  # noqa: E402

GOOD_PRODUCER = """\
import argparse
import pathlib

parser = argparse.ArgumentParser()
parser.add_argument("--out")
arguments = parser.parse_args()
pathlib.Path(arguments.out, "OUT.json").write_text('{"v": 1}\\n', encoding="utf-8")
"""

#: Writes into its own directory: impossible against a read-only snapshot.
IN_PLACE_PRODUCER = """\
import pathlib

here = pathlib.Path(__file__).resolve().parent
here.joinpath("TOUCHED").write_text("x", encoding="utf-8")
"""


def _git(repo: Path, *arguments: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(repo), *arguments],
        capture_output=True,
        text=True,
        check=check,
    )


def _make_repo(root: Path) -> str:
    """Create a throwaway repository whose pinned tree carries two producers."""
    root.mkdir(parents=True)
    _git(root, "init", "-q")
    _git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    (root / "evidence" / "g").mkdir(parents=True)
    (root / "evidence" / "g" / "build_evidence.py").write_text(
        GOOD_PRODUCER, encoding="utf-8"
    )
    (root / "evidence" / "g" / "OUT.json").write_text('{"v": 1}\n', encoding="utf-8")
    (root / "evidence" / "h").mkdir(parents=True)
    (root / "evidence" / "h" / "build_evidence.py").write_text(
        IN_PLACE_PRODUCER, encoding="utf-8"
    )
    _git(root, "add", "-A")
    _git(
        root,
        "-c", "user.name=test",
        "-c", "user.email=test@example.invalid",
        "commit", "-q", "-m", "pin",
    )
    return _git(root, "rev-parse", "HEAD").stdout.strip()


def _generator(script: str, record: str = "evidence/g") -> fa.Generator:
    return fa.Generator(
        "G", record, (), fa.MECHANICAL,
        ("{python}", script, "--out", record),
    )


class ReproductionArgv(unittest.TestCase):
    def test_script_and_output_are_explicit_and_outside_the_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "snap"
            (snapshot / "evidence" / "g").mkdir(parents=True)
            (snapshot / "evidence" / "g" / "build_evidence.py").write_text(
                "", encoding="utf-8"
            )
            out = root / "out"
            argv = fa.reproduction_argv(
                _generator("evidence/g/build_evidence.py"), "a" * 40, snapshot, out
            )
        self.assertEqual(argv[0], sys.executable)
        self.assertEqual(
            argv[1], str((snapshot / "evidence/g/build_evidence.py").resolve())
        )
        self.assertEqual(argv[argv.index("--out") + 1], str(out))
        self.assertTrue(Path(argv[1]).resolve().is_relative_to(snapshot.resolve()))
        self.assertFalse(out.resolve().is_relative_to(snapshot.resolve()))

    def test_absent_producer_in_the_snapshot_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "snap").mkdir()
            with self.assertRaises(SystemExit):
                fa.reproduction_argv(
                    _generator("evidence/g/build_evidence.py"),
                    "a" * 40,
                    root / "snap",
                    root / "out",
                )

    def test_missing_out_is_refused_not_defaulted_into_the_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "snap"
            (snapshot / "evidence" / "g").mkdir(parents=True)
            (snapshot / "evidence" / "g" / "build_evidence.py").write_text(
                "", encoding="utf-8"
            )
            generator = fa.Generator(
                "G", "evidence/g", (), fa.MECHANICAL,
                ("{python}", "evidence/g/build_evidence.py"),
            )
            with self.assertRaises(SystemExit):
                fa.reproduction_argv(generator, "a" * 40, snapshot, root / "out")

    def test_out_equals_form_is_rewritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "snap"
            (snapshot / "evidence" / "g").mkdir(parents=True)
            (snapshot / "evidence" / "g" / "build_evidence.py").write_text(
                "", encoding="utf-8"
            )
            generator = fa.Generator(
                "G", "evidence/g", (), fa.MECHANICAL,
                ("{python}", "evidence/g/build_evidence.py", "--out=evidence/g"),
            )
            argv = fa.reproduction_argv(generator, "a" * 40, snapshot, root / "out")
        self.assertIn(f"--out={root / 'out'}", argv)


@unittest.skipIf(os.geteuid() == 0, "root bypasses the permission bits")
class ReadOnly(unittest.TestCase):
    def test_write_bits_are_removed_and_restored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            target = root / "evidence" / "input.json"
            target.write_text("{}", encoding="utf-8")
            fa._make_read_only(root)
            self.assertFalse(os.access(target, os.W_OK))
            with self.assertRaises(PermissionError):
                target.write_text("changed", encoding="utf-8")
            with self.assertRaises(PermissionError):
                (root / "evidence" / "new.json").write_text("{}", encoding="utf-8")
            fa._make_writable(root)
            target.write_text("changed", encoding="utf-8")
            self.assertEqual(target.read_text(encoding="utf-8"), "changed")

    def test_producer_that_writes_in_place_is_not_run_successfully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            commit = _make_repo(repo)
            row = fa.reproduce_generator(
                _generator("evidence/h/build_evidence.py", "evidence/h"),
                commit,
                snapshot_base=root / "snaps",
                output_base=root / "out",
                timeout=60,
                keep_snapshots=False,
                repo=repo,
            )
            self.assertEqual(row.status, "NOT_RUN")
            self.assertIn("exited", row.blocker)
            self.assertFalse((root / "snaps" / f"G-{commit[:9]}").exists())


class Snapshot(unittest.TestCase):
    def test_create_is_a_read_only_worktree_and_remove_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            commit = _make_repo(repo)
            snapshot = fa.snapshot_create(commit, root / "snaps", "s1", repo)
            self.assertTrue((snapshot / "evidence" / "g" / "OUT.json").is_file())
            self.assertIn(snapshot.name, _git(repo, "worktree", "list").stdout)
            if os.geteuid() != 0:
                self.assertFalse(
                    os.access(snapshot / "evidence" / "g" / "OUT.json", os.W_OK)
                )
            fa.snapshot_remove(snapshot, repo)
            self.assertFalse(snapshot.exists())
            self.assertNotIn(snapshot.name, _git(repo, "worktree", "list").stdout)

    def test_absent_identity_is_refused_and_creates_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _make_repo(repo)
            with self.assertRaises(SystemExit):
                fa.snapshot_create("0" * 40, root / "snaps", "s1", repo)
            self.assertFalse((root / "snaps" / "s1").exists())

    def test_snapshot_inside_the_working_tree_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            commit = _make_repo(repo)
            with self.assertRaises(SystemExit):
                fa.snapshot_create(commit, repo / "snaps", "s1", repo)
            self.assertFalse((repo / "snaps").exists())


class Comparison(unittest.TestCase):
    def test_two_identical_trees_are_equal(self) -> None:
        same, differences = fa.compare_trees({"a": b"1"}, {"a": b"1"})
        self.assertTrue(same)
        self.assertEqual(differences, [])

    def test_a_changed_byte_is_a_difference(self) -> None:
        same, differences = fa.compare_trees({"a": b"1"}, {"a": b"2"})
        self.assertFalse(same)
        self.assertIn("differs: a", differences)

    def test_record_only_files_do_not_fail_reproduction(self) -> None:
        same, differences, record_only = fa.compare_with_record(
            {"OUT.json": b"x"}, {"OUT.json": b"x", "RECEIPT.md": b"doc"}
        )
        self.assertTrue(same)
        self.assertEqual(differences, [])
        self.assertEqual(record_only, ["RECEIPT.md"])

    def test_a_produced_file_absent_at_the_pin_fails_reproduction(self) -> None:
        same, differences, _ = fa.compare_with_record(
            {"OUT.json": b"x", "NEW.json": b"y"}, {"OUT.json": b"x"}
        )
        self.assertFalse(same)
        self.assertIn("produced but absent at pin: NEW.json", differences)


class ReproduceGenerator(unittest.TestCase):
    def test_two_runs_are_deterministic_and_match_the_pinned_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            commit = _make_repo(repo)
            row = fa.reproduce_generator(
                _generator("evidence/g/build_evidence.py"),
                commit,
                snapshot_base=root / "snaps",
                output_base=root / "out",
                timeout=60,
                keep_snapshots=False,
                repo=repo,
            )
            self.assertEqual(row.runs, [0, 0])
            self.assertTrue(row.deterministic)
            self.assertTrue(row.reproduced, row.differences)
            self.assertEqual(row.status, "REPRODUCED")
            self.assertIsNone(row.snapshot)
            self.assertFalse((root / "snaps" / f"G-{commit[:9]}").exists())

    def test_absent_pin_is_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _make_repo(repo)
            row = fa.reproduce_generator(
                _generator("evidence/g/build_evidence.py"),
                "0" * 40,
                snapshot_base=root / "snaps",
                output_base=root / "out",
                timeout=60,
                keep_snapshots=False,
                repo=repo,
            )
            self.assertEqual(row.status, "NOT_RUN")
            self.assertIn("not in this object database", row.blocker)
            self.assertIsNone(row.snapshot)

    def test_producer_absent_at_the_pin_is_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            commit = _make_repo(repo)
            row = fa.reproduce_generator(
                _generator("evidence/g/missing.py"),
                commit,
                snapshot_base=root / "snaps",
                output_base=root / "out",
                timeout=60,
                keep_snapshots=False,
                repo=repo,
            )
            self.assertEqual(row.status, "NOT_RUN")
            self.assertFalse(row.producer_present)
            self.assertIn("absent at", row.blocker)

    def test_withheld_generator_never_runs(self) -> None:
        row = fa.reproduce_generator(
            _generator("evidence/g/build_evidence.py"),
            None,
            snapshot_base=Path("/nonexistent"),
            output_base=Path("/nonexistent"),
            timeout=1,
            keep_snapshots=False,
        )
        self.assertEqual(row.status, "WITHHELD")


class Matrix(unittest.TestCase):
    def test_decisions_are_not_run_and_the_matrix_is_written(self) -> None:
        matched = fa.Generator(
            "M", "evidence/g", (), fa.MECHANICAL,
            ("{python}", "evidence/g/build_evidence.py", "--out", "evidence/g"),
        )
        decision = fa.Generator(
            "D", "evidence/dec", (), fa.DECISION,
            ("{python}", "evidence/dec/build_evidence.py", "--out", "evidence/dec"),
            decision="D-1",
        )
        rows = [
            fa.PinRow(matched, "a" * 40, "constant", "match", "a" * 40),
            fa.PinRow(decision, None, "none declared", "SKIP-DECISION", None),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            matrix = Path(tmp) / "matrix.json"
            with mock.patch.object(
                fa,
                "reproduce_generator",
                lambda generator, identity, **kwargs: fa.ReproRow(
                    generator.id, identity, "REPRODUCED", deterministic=True
                ),
            ), contextlib.redirect_stdout(io.StringIO()):
                code = fa._reproduce(
                    rows,
                    snapshot_base=Path(tmp) / "snaps",
                    output_base=Path(tmp) / "out",
                    timeout=1,
                    only=None,
                    keep_snapshots=False,
                    matrix_out=matrix,
                )
            document = json.loads(matrix.read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        statuses = {row["generator"]: row["status"] for row in document}
        self.assertEqual(statuses, {"M": "REPRODUCED", "D": "NOT_RUN"})


if __name__ == "__main__":
    unittest.main()
