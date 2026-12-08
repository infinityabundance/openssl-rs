#!/usr/bin/env python3
"""Synthetic tests for the snapshot re-emission mode (``--reemit``).

The mode exists so a production re-emission cannot bind uncommitted bytes or an
unverified identity: it runs each selected producer from a read-only worktree of
the declared commit, twice, and installs only deterministic output.  These tests
use a throwaway git repository and tiny fake producers; no real record generator
runs and the real corpus is untouched.

Controls covered:

* the producer that runs is the snapshot's own copy, not the working tree's
  (a two-commit fixture whose producer text differs);
* a tracked working tree dirty outside the declared output paths is refused,
  naming the dirty path, before a snapshot is created;
* an identity that does not resolve, or does not descend to HEAD, is refused;
* non-deterministic output installs nothing and is reported;
* deterministic output installs (``added``/``changed``/``unchanged``) and the
  worktree is removed;
* a selection whose order violates ``requires`` is refused, and the same
  generators in dependency order install.

Run by name:

    python3 -m unittest forensics.tools.tests.test_freeze_reemit -v
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import freeze_all as fa  # noqa: E402

STABLE = '{"stable": 1}\n'

#: A producer that records where it ran.  ``VERSION`` distinguishes the two
#: commits: a snapshot at the first must produce the first version even though
#: the working tree carries the second.
VERSION_PRODUCER = """\
import argparse, json, os, pathlib, subprocess
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
here = pathlib.Path(__file__).resolve()
head = subprocess.run(
    ["git", "-C", str(here.parent), "rev-parse", "HEAD"],
    capture_output=True, text=True,
).stdout.strip()
payload = {
    "version": __VERSION__,
    "sourceCommit": arguments.source_commit,
    "head": head,
    "cwd": os.getcwd(),
    "producer": str(here),
}
(out / "OUT.json").write_text(
    json.dumps(payload, indent=2, sort_keys=True) + "\\n", encoding="utf-8"
)
"""

FIXED_PRODUCER = """\
import argparse, pathlib
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
(out / "STABLE.json").write_text('{"stable": 1}\\n', encoding="utf-8")
(out / "NEW.json").write_text('{"new": 1}\\n', encoding="utf-8")
"""

RANDOM_PRODUCER = """\
import argparse, pathlib, secrets
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
(out / "OUT.json").write_text(
    '{"nonce": "%s"}\\n' % secrets.token_hex(8), encoding="utf-8"
)
"""

ORDER_PRODUCER = """\
import argparse, pathlib
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
(out / __NAME__).write_text(__PAYLOAD__, encoding="utf-8")
"""


def _git(repo: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(repo), *arguments],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(
        repo,
        "-c", "user.name=test",
        "-c", "user.email=test@example.invalid",
        "commit", "-q", "-m", message,
    )
    return _git(repo, "rev-parse", "HEAD").strip()


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _generator(generator_id: str, record: str, *, requires=()) -> fa.Generator:
    return fa.Generator(
        generator_id,
        record,
        requires,
        fa.MECHANICAL,
        ("{python}", f"{record}/build_evidence.py", "--out", record,
         "--source-commit", "{commit}"),
    )


def _make_repo(root: Path) -> tuple[Path, str, str, str]:
    """Create a two-commit repository plus one side commit.

    ``c1`` carries the first producer text and the committed records; ``c2`` is
    HEAD and carries the second producer text; ``side`` is a child of ``c1``
    on another branch (not an ancestor of HEAD).
    """
    repo = root / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    _write(repo / "README", "fixture\n")
    _write(repo / "evidence/g/build_evidence.py",
           VERSION_PRODUCER.replace("__VERSION__", repr("snapshot-v1")))
    _write(repo / "evidence/g/OUT.json", '{"version": "old"}\n')
    _write(repo / "evidence/f/build_evidence.py", FIXED_PRODUCER)
    _write(repo / "evidence/f/STABLE.json", STABLE)
    _write(repo / "evidence/r/build_evidence.py", RANDOM_PRODUCER)
    _write(repo / "evidence/r/OUT.json", STABLE)
    _write(repo / "evidence/p/build_evidence.py",
           ORDER_PRODUCER.replace("__NAME__", repr("P.json"))
           .replace("__PAYLOAD__", repr('{"p": 1}\n')))
    _write(repo / "evidence/p/P.json", '{"p": 1}\n')
    _write(repo / "evidence/c/build_evidence.py",
           ORDER_PRODUCER.replace("__NAME__", repr("C.json"))
           .replace("__PAYLOAD__", repr('{"c": 1}\n')))
    _write(repo / "evidence/c/C.json", '{"c": 1}\n')
    c1 = _commit(repo, "first")

    _write(repo / "evidence/g/build_evidence.py",
           VERSION_PRODUCER.replace("__VERSION__", repr("worktree-v2")))
    c2 = _commit(repo, "second")

    _git(repo, "checkout", "-q", "-b", "side", c1)
    _write(repo / "SIDE", "side\n")
    side = _commit(repo, "side")
    _git(repo, "checkout", "-q", "main")
    return repo, c1, c2, side


class Reemit(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name)
        self.repo, self.c1, self.c2, self.side = _make_repo(self.root)
        self.snaps = self.root / "snaps"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _invoke(
        self, generators: tuple[fa.Generator, ...], *arguments: str
    ) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(fa, "GENERATORS", generators):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = fa.main(
                    ["--reemit", "--repo", str(self.repo),
                     "--snapshot-base", str(self.snaps), *arguments]
                )
        return code, stdout.getvalue(), stderr.getvalue()

    def _assert_no_snapshot(self) -> None:
        if self.snaps.exists():
            self.assertEqual(sorted(self.snaps.iterdir()), [])
        self.assertNotIn("reemit-", _git(self.repo, "worktree", "list"))

    def test_producer_executes_inside_the_snapshot_not_the_working_tree(self) -> None:
        code, stdout, stderr = self._invoke(
            (_generator("G", "evidence/g"),),
            "--identity", self.c1, "--only", "G",
        )
        self.assertEqual(code, 0, stderr + stdout)
        payload = json.loads((self.repo / "evidence/g/OUT.json").read_text())
        # The snapshot at c1 carries producer v1; the working tree at c2 carries
        # v2.  The observed v1 proves the snapshot's own file ran.
        self.assertEqual(payload["version"], "snapshot-v1")
        self.assertEqual(payload["head"], self.c1)
        self.assertEqual(payload["sourceCommit"], self.c1)
        self.assertTrue(payload["cwd"].startswith(str(self.snaps)))
        self.assertFalse(payload["cwd"].startswith(str(self.repo)))
        self.assertNotEqual(
            payload["producer"], str(self.repo / "evidence/g/build_evidence.py")
        )
        self._assert_no_snapshot()

    def test_dirty_tracked_tree_is_refused_by_path(self) -> None:
        before = (self.repo / "evidence/g/OUT.json").read_bytes()
        _write(self.repo / "README", "uncommitted\n")
        code, stdout, stderr = self._invoke(
            (_generator("G", "evidence/g"),),
            "--identity", self.c1, "--only", "G",
        )
        self.assertEqual(code, 2)
        self.assertIn("dirty: README", stderr)
        self.assertIn("REFUSED", stderr)
        self.assertEqual((self.repo / "evidence/g/OUT.json").read_bytes(), before)
        self._assert_no_snapshot()

    def test_dirt_under_the_declared_output_path_is_allowed(self) -> None:
        _write(self.repo / "evidence/g/OUT.json", "stale\n")
        code, stdout, stderr = self._invoke(
            (_generator("G", "evidence/g"),),
            "--identity", self.c1, "--only", "G",
        )
        self.assertEqual(code, 0, stderr + stdout)
        payload = json.loads((self.repo / "evidence/g/OUT.json").read_text())
        self.assertEqual(payload["version"], "snapshot-v1")

    def test_unresolvable_identity_is_refused(self) -> None:
        code, stdout, stderr = self._invoke(
            (_generator("G", "evidence/g"),),
            "--identity", "f" * 40, "--only", "G",
        )
        self.assertEqual(code, 2)
        self.assertIn("not in this object database", stderr)
        self._assert_no_snapshot()

    def test_identity_not_an_ancestor_of_head_is_refused(self) -> None:
        code, stdout, stderr = self._invoke(
            (_generator("G", "evidence/g"),),
            "--identity", self.side, "--only", "G",
        )
        self.assertEqual(code, 2)
        self.assertIn("not an ancestor of HEAD", stderr)
        self._assert_no_snapshot()

    def test_non_deterministic_output_installs_nothing(self) -> None:
        before = (self.repo / "evidence/r/OUT.json").read_bytes()
        code, stdout, stderr = self._invoke(
            (_generator("R", "evidence/r"),),
            "--identity", self.c2, "--only", "R",
        )
        self.assertEqual(code, 1)
        self.assertIn("NONDETERMINISTIC", stdout)
        self.assertEqual((self.repo / "evidence/r/OUT.json").read_bytes(), before)
        self._assert_no_snapshot()

    def test_deterministic_output_installs_and_cleans_up(self) -> None:
        code, stdout, stderr = self._invoke(
            (_generator("F", "evidence/f"),),
            "--identity", self.c2, "--only", "F",
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertIn("unchanged", stdout)
        self.assertIn("STABLE.json", stdout)
        self.assertIn("added", stdout)
        self.assertIn("NEW.json", stdout)
        self.assertEqual((self.repo / "evidence/f/STABLE.json").read_text(), STABLE)
        self.assertEqual(
            (self.repo / "evidence/f/NEW.json").read_text(), '{"new": 1}\n'
        )
        self._assert_no_snapshot()

    def test_out_of_order_invocation_is_refused(self) -> None:
        producer = _generator("P", "evidence/p")
        consumer = _generator("C", "evidence/c", requires=("P",))
        code, stdout, stderr = self._invoke(
            (producer, consumer),
            "--identity", self.c2, "--only", "C,P",
        )
        self.assertEqual(code, 2)
        self.assertIn("out-of-order invocation", stderr)
        self.assertIn("C requires P", stderr)
        self._assert_no_snapshot()

        code, stdout, stderr = self._invoke(
            (producer, consumer),
            "--identity", self.c2, "--only", "P,C",
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertEqual((self.repo / "evidence/p/P.json").read_text(), '{"p": 1}\n')
        self.assertEqual((self.repo / "evidence/c/C.json").read_text(), '{"c": 1}\n')

    def test_producer_without_source_commit_is_refused(self) -> None:
        generator = fa.Generator(
            "X", "evidence/g", (), fa.MECHANICAL,
            ("{python}", "evidence/g/build_evidence.py", "--out", "evidence/g"),
        )
        code, stdout, stderr = self._invoke(
            (generator,), "--identity", self.c1, "--only", "X",
        )
        self.assertEqual(code, 2)
        self.assertIn("does not take --source-commit", stderr)
        self._assert_no_snapshot()


if __name__ == "__main__":
    unittest.main()
