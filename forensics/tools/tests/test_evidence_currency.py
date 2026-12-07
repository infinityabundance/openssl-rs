#!/usr/bin/env python3
"""Synthetic suite for ``evidence_currency.py``.

The tool exists because a record's declared base is only a usable identity if
the record existed there.  A record added after its pre-work base must be
``base-predates-record`` (and must not fail ``--check``); a record that *did*
exist at its base with a disagreeing digest must be ``inconsistent-at-base``
(and must fail).  Each fixture is a throwaway git repository in a temp
directory; the real corpus and the real repository are never inspected.

Run by name:

    python3 -m unittest forensics.tools.tests.test_evidence_currency -v
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import evidence_currency as ec  # noqa: E402

GOOD = hashlib.sha256(b"original\n").hexdigest()
WRONG = hashlib.sha256(b"not the base content").hexdigest()


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(root), capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


def _repo(root: Path) -> None:
    (root / "evidence" / "demo").mkdir(parents=True)
    (root / "data.txt").write_bytes(b"original\n")
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "test")


def _record(root: Path, name: str, base: str, digest: str) -> None:
    path = root / "evidence" / "demo" / name
    path.write_text(
        json.dumps(
            {
                "sourceIdentity": {"baseCommit": base},
                "files": [{"path": "data.txt", "sha256": digest}],
            }
        ),
        encoding="utf-8",
    )


def _candidate_record(root: Path, name: str, commit: str, digest: str) -> None:
    path = root / "evidence" / "demo" / name
    path.write_text(
        json.dumps(
            {
                "candidate": {"commit": commit},
                "files": [{"path": "data.txt", "sha256": digest}],
            }
        ),
        encoding="utf-8",
    )


def _commit(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", message)
    return _git(root, "rev-parse", "HEAD")


class EvidenceCurrency(unittest.TestCase):
    def test_regression_and_pass_across_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            placeholder = "0" * 40
            _record(root, "existing.json", placeholder, WRONG)
            _record(root, "clean.json", placeholder, GOOD)
            base = _commit(root, "base")

            _record(root, "existing.json", base, WRONG)
            _record(root, "clean.json", base, GOOD)
            _record(root, "late.json", base, GOOD)  # added after `base`
            _commit(root, "records")

            _repo_obj, results, _meta = ec.classify(str(root))
            by_path = {r.path: r.classification for r in results}
            self.assertEqual(
                by_path["evidence/demo/existing.json"], "inconsistent-at-base"
            )
            self.assertEqual(
                by_path["evidence/demo/clean.json"], "current-at-base"
            )
            self.assertEqual(
                by_path["evidence/demo/late.json"], "base-predates-record"
            )

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ec.main(["--root", str(root), "--check"]), 1)

            # The tool's control, asserted in the suite: the existed-at-base
            # defect stays inconsistent; the post-base record stays predated.
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ec.negative_control(str(root)), 0)

            # Drop the genuine defect; the predates record alone must pass.
            _git(root, "rm", "-q", "evidence/demo/existing.json")
            _commit(root, "drop the defective record")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ec.main(["--root", str(root), "--check"]), 0)

    def test_unresolvable_base_is_not_run_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            _record(root, "bogus.json", "f" * 40, GOOD)
            _commit(root, "bogus base")
            _repo_obj, results, _meta = ec.classify(str(root))
            self.assertEqual(
                results[0].classification, "unresolvable-base"
            )
            with contextlib.redirect_stdout(io.StringIO()):
                # An inability to resolve the identity is exit 2, never a pass.
                self.assertEqual(ec.main(["--root", str(root), "--check"]), 2)

    def test_missing_evidence_directory_is_not_run_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dummy.txt").write_text("x\n", encoding="utf-8")
            _git(root, "init", "-q")
            _git(root, "config", "user.email", "test@example.invalid")
            _git(root, "config", "user.name", "test")
            _commit(root, "no evidence")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = ec.main(["--root", str(root), "--check"])
        self.assertEqual(code, 2)
        self.assertIn("cannot run", err.getvalue())

    def test_candidate_commit_is_recognised_as_the_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            placeholder = "0" * 40
            _candidate_record(root, "cand.json", placeholder, WRONG)
            base = _commit(root, "base")
            _candidate_record(root, "cand.json", base, GOOD)
            _commit(root, "record")

            _repo_obj, results, _meta = ec.classify(str(root))
            result = {r.path: r for r in results}["evidence/demo/cand.json"]
            self.assertEqual(result.identity_field, "candidate.commit")
            self.assertEqual(result.classification, "current-at-base")

    def test_unknown_candidate_field_is_not_a_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            base = _commit(root, "base")
            (root / "evidence" / "demo" / "unknown.json").write_text(
                json.dumps(
                    {
                        "candidate": {"sha": base},
                        "files": [{"path": "data.txt", "sha256": GOOD}],
                    }
                ),
                encoding="utf-8",
            )
            _commit(root, "record")

            _repo_obj, results, _meta = ec.classify(str(root))
            self.assertNotIn(
                "evidence/demo/unknown.json", {r.path for r in results}
            )


if __name__ == "__main__":
    unittest.main()
