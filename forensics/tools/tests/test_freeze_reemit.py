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
  generators in dependency order are refused as a same-pass dependency pair;
* a generator and anything it transitively requires are refused together when
  the downstream generator is ``clean``, while an ``overlay`` generator may
  share a pass with its dependency (``A20,A21`` is allowed) and independent
  generators and a single generator remain allowed;
* the two determinism runs read two independently created snapshots (a sentinel
  injected into the first tree is not visible to the second);
* a producer cannot write into its snapshot, and inherited git/Python overrides
  are absent from the stable minimal environment it receives;
* the overlay identity is content-addressed (commit plus sorted path/digest
  entries), is stable when the bytes are, and is reported for each generator;
* each selected generator's transitive dependency closure is digest-bound: a
  clean dependency is resolved from the identity's committed record files, an
  overlay dependency from the staged bytes, a missing record and an overlay
  dependency without staged entries are refused, a cycle terminates and is
  reported, and the transaction manifest records the closure.

Run by name:

    python3 -m unittest forensics.tools.tests.test_freeze_reemit -v
"""

from __future__ import annotations

import contextlib
import errno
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

STABLE = '{"stable": 1}\n'

#: A producer that records where it ran.  ``VERSION`` distinguishes the two
#: commits: a snapshot at the first must produce the first version even though
#: the working tree carries the second.
VERSION_PRODUCER = """\
import argparse, json, pathlib, subprocess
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

#: An overlay consumer: it reads a sibling record from the snapshot working tree
#: (relative to the producer's cwd) and copies it into its own output.  When the
#: dependency was overlaid earlier in the same pass, the new bytes are visible.
OVERLAY_READER_PRODUCER = """\
import argparse, pathlib
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
source = pathlib.Path("evidence/o/O.json").read_text(encoding="utf-8")
(out / "N.json").write_text(source, encoding="utf-8")
"""

#: A producer that reports whether a sentinel exists in its working tree.  A
#: fresh snapshot does not carry one; only a reused tree would still see the
#: sentinel a test injected into the first run's snapshot.
SEEDED_PRODUCER = """\
import argparse, json, pathlib
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
seeded = (pathlib.Path.cwd() / "SENTINEL").exists()
(out / "SEEDED.json").write_text(
    json.dumps({"seeded": seeded}, sort_keys=True) + "\\n", encoding="utf-8"
)
"""

#: A producer that tries to mutate its own snapshot.  The driver must have made
#: the tree read-only; a successful write means the isolation claim is false.
WRITE_PRODUCER = """\
import argparse, json, pathlib
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
try:
    (pathlib.Path.cwd() / "MUTATION").write_text("mutated", encoding="utf-8")
except OSError as error:
    payload = {"denied": True, "errno": error.errno}
else:
    payload = {"denied": False, "errno": None}
(out / "WRITE.json").write_text(
    json.dumps(payload, sort_keys=True) + "\\n", encoding="utf-8"
)
"""

#: A producer that asserts the environment has been sanitised: it reports the
#: inherited overrides that survived, plus the stable values the driver sets.
ENV_PRODUCER = """\
import argparse, json, os, pathlib
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
hostile = sorted(
    name for name in (
        "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
        "GIT_COMMON_DIR", "GIT_NAMESPACE", "PYTHONPATH", "PYTHONHOME",
        "PYTHONSTARTUP", "PYTHONUSERBASE", "VIRTUAL_ENV", "CONDA_PREFIX",
    )
    if name in os.environ
)
home = os.environ.get("HOME")
payload = {
    "hostile": hostile,
    "path": os.environ.get("PATH"),
    "homeSanitized": home not in (None, "", "/hostile-home"),
    "tmpUnderHome": bool(home) and (os.environ.get("TMPDIR") or "").startswith(
        home + "/"
    ),
    "gitConfigNoSystem": os.environ.get("GIT_CONFIG_NOSYSTEM") == "1",
    "pythonHashSeed": os.environ.get("PYTHONHASHSEED") == "0",
    "pythonNoUserSite": os.environ.get("PYTHONNOUSERSITE") == "1",
}
(out / "ENV.json").write_text(
    json.dumps(payload, indent=2, sort_keys=True) + "\\n", encoding="utf-8"
)
"""


#: Three files in one target directory: ``A`` and ``C`` are new, ``B`` exists
#: and changes.  Sorted promotion order is A, B, C, so failing the third
#: ``os.replace`` exercises both a restore and the removal of a new file.
X_PRODUCER = """\
import argparse, pathlib
parser = argparse.ArgumentParser()
parser.add_argument("--out")
parser.add_argument("--source-commit")
arguments = parser.parse_args()
out = pathlib.Path(arguments.out)
out.mkdir(parents=True, exist_ok=True)
(out / "A.json").write_text('{"a": 2}\\n', encoding="utf-8")
(out / "B.json").write_text('{"b": 2}\\n', encoding="utf-8")
(out / "C.json").write_text('{"c": 1}\\n', encoding="utf-8")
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


def _generator(
    generator_id: str, record: str, *, requires=(), read_mode: str = "clean"
) -> fa.Generator:
    return fa.Generator(
        generator_id,
        record,
        requires,
        fa.MECHANICAL,
        ("{python}", f"{record}/build_evidence.py", "--out", record,
         "--source-commit", "{commit}"),
        read_mode=read_mode,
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
    for name in ("b", "m", "t"):
        _write(repo / f"evidence/{name}/build_evidence.py",
               ORDER_PRODUCER.replace("__NAME__", repr(f"{name.upper()}.json"))
               .replace("__PAYLOAD__", repr(f'{{"{name}": 1}}\n')))
        _write(repo / f"evidence/{name}/{name.upper()}.json",
               f'{{"{name}": 1}}\n')

    # Overlay fixture: ``O`` re-emits different bytes than the committed record,
    # ``N`` (overlay) copies whatever O.json the snapshot working tree carries,
    # and ``Q`` (clean) only writes a constant.  The stale committed outputs let
    # the tests distinguish overlay bytes from committed bytes.
    _write(repo / "evidence/o/build_evidence.py",
           ORDER_PRODUCER.replace("__NAME__", repr("O.json"))
           .replace("__PAYLOAD__", repr('{"o": 2}\n')))
    _write(repo / "evidence/o/O.json", '{"o": 1}\n')
    _write(repo / "evidence/n/build_evidence.py", OVERLAY_READER_PRODUCER)
    _write(repo / "evidence/n/N.json", '{"o": 1}\n')
    _write(repo / "evidence/q/build_evidence.py",
           ORDER_PRODUCER.replace("__NAME__", repr("Q.json"))
           .replace("__PAYLOAD__", repr('{"q": 1}\n')))
    _write(repo / "evidence/q/Q.json", '{"q": 1}\n')
    # Transaction fixture: A and C are new targets, B exists and changes.
    _write(repo / "evidence/x/build_evidence.py", X_PRODUCER)
    _write(repo / "evidence/x/B.json", '{"b": 1}\n')
    # Isolation fixtures: S reports a sentinel in its tree, W tries to mutate it,
    # E reports the environment it was given.
    _write(repo / "evidence/s/build_evidence.py", SEEDED_PRODUCER)
    _write(repo / "evidence/s/SEEDED.json", '{"seeded": false}\n')
    _write(repo / "evidence/w/build_evidence.py", WRITE_PRODUCER)
    _write(repo / "evidence/w/WRITE.json", '{"denied": false, "errno": null}\n')
    _write(repo / "evidence/e/build_evidence.py", ENV_PRODUCER)
    _write(repo / "evidence/e/ENV.json", '{}\n')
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

    def _invoke_real(self, *arguments: str) -> tuple[int, str, str]:
        """Invoke the CLI against the *real* registry (``GENERATORS`` unpatched)."""
        stdout = io.StringIO()
        stderr = io.StringIO()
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
        # The executed producer and cwd are the snapshot's, not the worktree's.
        self.assertIn(str(self.snaps), stdout)
        self.assertNotIn(
            str(self.repo / "evidence/g/build_evidence.py"), stdout
        )
        self.assertIn("run1", stdout)
        self.assertIn("run2", stdout)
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

    def test_rename_is_refused_at_both_endpoints(self) -> None:
        _git(self.repo, "mv", "README", "README moved")
        code, stdout, stderr = self._invoke(
            (_generator("G", "evidence/g"),),
            "--identity", self.c1, "--only", "G",
        )
        self.assertEqual(code, 2)
        self.assertIn("REFUSED", stderr)
        dirty = {
            line.strip()[len("dirty: "):]
            for line in stderr.splitlines()
            if line.strip().startswith("dirty: ")
        }
        self.assertEqual(dirty, {"README", "README moved"})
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

    def test_each_determinism_run_uses_a_fresh_snapshot(self) -> None:
        # Inject a sentinel into the *first* snapshot only.  An implementation
        # that reused one tree would let the second run see it too, produce the
        # same bytes twice and install them.  Fresh trees make run 1 report
        # ``seeded`` and run 2 ``not seeded``: the difference is observed and
        # nothing is installed.
        real_apply = fa._apply_overlays
        calls = {"count": 0}

        def seed_first(snapshot, overlays):
            calls["count"] += 1
            if calls["count"] == 1:
                (Path(snapshot) / "SENTINEL").write_text(
                    "seeded\n", encoding="utf-8"
                )
            real_apply(snapshot, overlays)

        created = []
        real_create = fa.snapshot_create

        def counting_create(*arguments, **keywords):
            path = real_create(*arguments, **keywords)
            created.append(path)
            return path

        before = (self.repo / "evidence/s/SEEDED.json").read_bytes()
        with mock.patch.object(fa, "_apply_overlays", side_effect=seed_first), \
                mock.patch.object(fa, "snapshot_create", side_effect=counting_create):
            code, stdout, stderr = self._invoke(
                (_generator("S", "evidence/s"),),
                "--identity", self.c2, "--only", "S",
            )
        self.assertEqual(calls["count"], 2)
        self.assertEqual(len(created), 2)
        self.assertEqual(code, 1, stderr + stdout)
        self.assertIn("NONDETERMINISTIC", stdout)
        self.assertEqual((self.repo / "evidence/s/SEEDED.json").read_bytes(), before)
        self._assert_no_snapshot()

    def test_producer_cannot_write_into_the_snapshot(self) -> None:
        code, stdout, stderr = self._invoke(
            (_generator("W", "evidence/w"),),
            "--identity", self.c2, "--only", "W",
        )
        self.assertEqual(code, 0, stderr + stdout)
        payload = json.loads((self.repo / "evidence/w/WRITE.json").read_text())
        self.assertTrue(payload["denied"], payload)
        self.assertIn(payload["errno"], (errno.EACCES, errno.EROFS))
        self.assertFalse((self.repo / "evidence/w/MUTATION").exists())
        self._assert_no_snapshot()

    def test_producer_environment_is_sanitized(self) -> None:
        hostile = {
            "PYTHONPATH": "/hostile/py",
            "PYTHONHOME": "/hostile/pyhome",
            "PYTHONSTARTUP": "/hostile/startup.py",
            "PYTHONUSERBASE": "/hostile/userbase",
            "VIRTUAL_ENV": "/hostile/venv",
            "CONDA_PREFIX": "/hostile/conda",
            "HOME": "/hostile-home",
        }
        with mock.patch.dict(os.environ, hostile, clear=False):
            code, stdout, stderr = self._invoke(
                (_generator("E", "evidence/e"),),
                "--identity", self.c2, "--only", "E",
            )
        self.assertEqual(code, 0, stderr + stdout)
        payload = json.loads((self.repo / "evidence/e/ENV.json").read_text())
        self.assertEqual(payload["hostile"], [], payload)
        self.assertEqual(payload["path"], fa.PRODUCER_PATH)
        self.assertTrue(payload["homeSanitized"], payload)
        self.assertTrue(payload["tmpUnderHome"], payload)
        self.assertTrue(payload["gitConfigNoSystem"], payload)
        self.assertTrue(payload["pythonHashSeed"], payload)
        self.assertTrue(payload["pythonNoUserSite"], payload)
        self._assert_no_snapshot()

    def test_producer_environment_drops_every_git_override(self) -> None:
        # A live git override in the parent would also break the driver's own
        # pre-flight, so this exercises the constructor directly: the same
        # hostile values cannot appear in the environment a producer receives.
        with mock.patch.dict(
            os.environ,
            {"GIT_DIR": "/hostile/.git", "GIT_WORK_TREE": "/hostile"},
            clear=False,
        ):
            environment = fa._producer_environment(self.root / "home")
        for name in fa.INHERITED_OVERRIDES:
            self.assertNotIn(name, environment)
        self.assertEqual(environment["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(environment["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(environment["PATH"], fa.PRODUCER_PATH)

    def test_overlay_identity_is_content_addressed(self) -> None:
        empty = fa._overlay_identity(self.c2, {})
        one = fa._overlay_identity(self.c2, {"evidence/o/O.json": b'{"o": 1}\n'})
        two = fa._overlay_identity(self.c2, {"evidence/o/O.json": b'{"o": 2}\n'})
        other_path = fa._overlay_identity(
            self.c2, {"evidence/o/P.json": b'{"o": 1}\n'}
        )
        other_commit = fa._overlay_identity(
            self.c1, {"evidence/o/O.json": b'{"o": 1}\n'}
        )
        self.assertEqual(one, fa._overlay_identity(
            self.c2, {"evidence/o/O.json": b'{"o": 1}\n'}
        ))
        self.assertEqual(len({empty, one, two, other_path, other_commit}), 5)

    def test_overlay_identity_is_reported_for_the_effective_input(self) -> None:
        code, stdout, stderr = self._invoke(
            (_generator("O", "evidence/o"),
             _generator("N", "evidence/n", requires=("O",),
                       read_mode="overlay")),
            "--identity", self.c2, "--only", "O,N",
        )
        self.assertEqual(code, 0, stderr + stdout)
        input_identity = fa._overlay_identity(
            self.c2, {"evidence/o/O.json": b'{"o": 2}\n'}
        )
        state_identity = fa._overlay_identity(
            self.c2,
            {
                "evidence/o/O.json": b'{"o": 2}\n',
                "evidence/n/N.json": b'{"o": 2}\n',
            },
        )
        self.assertIn(f"overlay identity {state_identity}", stdout)
        self.assertIn("entries=2", stdout)
        # N's runs read O.json's overlaid bytes, so its row names that input.
        self.assertIn(input_identity[:12], stdout)
        self._assert_no_snapshot()

    def test_out_of_order_and_same_pass_dependency_selections_are_refused(self) -> None:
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

        before_p = (self.repo / "evidence/p/P.json").read_bytes()
        before_c = (self.repo / "evidence/c/C.json").read_bytes()
        code, stdout, stderr = self._invoke(
            (producer, consumer),
            "--identity", self.c2, "--only", "P,C",
        )
        self.assertEqual(code, 2)
        self.assertIn("refusing a same-pass re-emission", stderr)
        self.assertIn("C depends on P", stderr)
        self.assertIn("C -> P", stderr)
        self.assertIn("Commit the P re-emission first", stderr)
        self.assertIn("--only C", stderr)
        self.assertEqual((self.repo / "evidence/p/P.json").read_bytes(), before_p)
        self.assertEqual((self.repo / "evidence/c/C.json").read_bytes(), before_c)
        self._assert_no_snapshot()

    def test_transitive_dependency_in_one_selection_is_refused(self) -> None:
        base = _generator("B", "evidence/b")
        middle = _generator("M", "evidence/m", requires=("B",))
        top = _generator("T", "evidence/t", requires=("M",))
        code, stdout, stderr = self._invoke(
            (base, middle, top),
            "--identity", self.c2, "--only", "B,T",
        )
        self.assertEqual(code, 2)
        self.assertIn("refusing a same-pass re-emission", stderr)
        self.assertIn("T depends on B (via M)", stderr)
        self.assertIn("T -> M -> B", stderr)
        self.assertIn("Commit the B re-emission first", stderr)
        self.assertIn("--only T", stderr)
        self.assertEqual((self.repo / "evidence/b/B.json").read_text(), '{"b": 1}\n')
        self.assertEqual((self.repo / "evidence/t/T.json").read_text(), '{"t": 1}\n')
        self._assert_no_snapshot()

    def test_independent_generators_are_allowed_in_one_selection(self) -> None:
        producer = _generator("P", "evidence/p")
        fixed = _generator("F", "evidence/f")
        code, stdout, stderr = self._invoke(
            (producer, fixed),
            "--identity", self.c2, "--only", "P,F",
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertEqual(stdout.count("INSTALLED"), 2)
        self.assertEqual((self.repo / "evidence/p/P.json").read_text(), '{"p": 1}\n')
        self.assertEqual(
            (self.repo / "evidence/f/NEW.json").read_text(), '{"new": 1}\n'
        )
        self._assert_no_snapshot()

    def test_single_generator_selection_is_allowed(self) -> None:
        code, stdout, stderr = self._invoke(
            (_generator("P", "evidence/p"),),
            "--identity", self.c2, "--only", "P",
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertIn("INSTALLED", stdout)
        self.assertEqual((self.repo / "evidence/p/P.json").read_text(), '{"p": 1}\n')
        self._assert_no_snapshot()

    def test_real_registry_edges_are_enforced(self) -> None:
        self.assertEqual(fa._reemit_selection("B8"), ["B8"])
        self.assertEqual(fa._reemit_selection("A16"), ["A16"])
        self.assertEqual(fa._reemit_selection("B8,A19"), ["B8", "A19"])
        # A20 is clean w.r.t. A19, so the pair is refused.
        for selection, dependent, dependency in (
            ("B8,A16", "A16", "B8"),
            ("A16,A11", "A11", "A16"),
            ("A19,A20", "A20", "A19"),
            ("A19,A20,A21", "A20", "A19"),
            ("B8,A16,A11", "A16", "B8"),
        ):
            with self.assertRaises(SystemExit) as raised:
                fa._reemit_selection(selection)
            message = str(raised.exception)
            self.assertIn("refusing a same-pass re-emission", message)
            self.assertIn(f"{dependent} depends on {dependency}", message)
            self.assertIn(f"Commit the {dependency} re-emission first", message)
            self.assertIn(f"--only {dependent}", message)

    def test_freeze_time_records_are_skipped_without_release_candidate(self) -> None:
        # The development pass drops the freeze-time records (A16/A11) *before*
        # the same-pass dependency check, so a mixed request selects the rest.
        self.assertEqual(fa._reemit_selection("A16", release_candidate=False), [])
        self.assertEqual(fa._reemit_selection("A16,A11", release_candidate=False), [])
        self.assertEqual(
            fa._reemit_selection("B8,A16", release_candidate=False), ["B8"]
        )
        # The Python default stays release-candidate, so an existing caller that
        # asks for A16 still gets it (and "A16,A11" still trips the pair check).
        self.assertEqual(fa._reemit_selection("A16"), ["A16"])
        self.assertEqual(fa.freeze_time_generators(), ("A16", "A11"))
        # Release admission keeps them.  Alone, A16 is selected; paired with
        # B8 it is no longer filtered, so the same-pass dependency check now
        # refuses the pair (B8 is one of A16's declared inputs).
        self.assertEqual(
            fa._reemit_selection("A16", release_candidate=True), ["A16"]
        )
        with self.assertRaises(SystemExit) as raised:
            fa._reemit_selection("B8,A16", release_candidate=True)
        self.assertIn("refusing a same-pass re-emission", str(raised.exception))
        with self.assertRaises(SystemExit) as raised:
            fa._reemit_selection("A16,A11", release_candidate=True)
        self.assertIn("refusing a same-pass re-emission", str(raised.exception))

    def test_freeze_time_only_selection_exits_zero_with_a_note(self) -> None:
        code, stdout, stderr = self._invoke_real(
            "--identity", self.c2, "--only", "A16"
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertIn("freeze-time records skipped", stdout)
        self.assertIn("--release-candidate", stdout)
        self.assertIn("A16/A11", stdout)
        self._assert_no_snapshot()

    def test_release_candidate_does_not_skip_a_freeze_time_record(self) -> None:
        code, stdout, stderr = self._invoke_real(
            "--identity", self.c2, "--only", "A16", "--release-candidate"
        )
        # The selection is no longer empty, so the driver proceeds to its
        # preconditions and refuses: the fixture carries no A16 producer.
        self.assertNotIn("freeze-time records skipped", stdout)
        self.assertEqual(code, 2, stderr + stdout)
        self.assertIn("producer absent at the identity", stderr)
        self._assert_no_snapshot()

    def test_real_registry_allows_overlay_dependency_pair(self) -> None:
        # A21 reads the overlaid A20 DECISION and corroborates --source-commit,
        # so it may share the pass with A20.  A19 is a transitive dependency
        # rather than A21's direct input, but A21's overlay mode does not force
        # a refusal for it either.
        self.assertEqual(fa._reemit_selection("A20,A21"), ["A20", "A21"])
        self.assertEqual(fa._reemit_selection("A19,A21"), ["A19", "A21"])
        self.assertEqual(fa._reemit_selection("A21"), ["A21"])

    def test_overlay_generator_consumes_overlaid_dependency_bytes(self) -> None:
        base = _generator("O", "evidence/o")
        consumer = _generator("N", "evidence/n", requires=("O",),
                              read_mode="overlay")
        code, stdout, stderr = self._invoke(
            (base, consumer), "--identity", self.c2, "--only", "O,N",
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertEqual(stdout.count("INSTALLED"), 2)
        # O re-emitted {"o": 2}; N copied the overlaid bytes, not the committed
        # {"o": 1}.  That is the property the read mode claims.
        self.assertEqual((self.repo / "evidence/o/O.json").read_text(), '{"o": 2}\n')
        self.assertEqual((self.repo / "evidence/n/N.json").read_text(), '{"o": 2}\n')
        self._assert_no_snapshot()

    def test_clean_generator_alone_with_dependency_is_refused(self) -> None:
        base = _generator("O", "evidence/o")
        consumer = _generator("Q", "evidence/q", requires=("O",))
        code, stdout, stderr = self._invoke(
            (base, consumer), "--identity", self.c2, "--only", "O,Q",
        )
        self.assertEqual(code, 2)
        self.assertIn("refusing a same-pass re-emission", stderr)
        self.assertIn("Q depends on O", stderr)
        self.assertIn("Commit the O re-emission first", stderr)
        self.assertEqual((self.repo / "evidence/o/O.json").read_text(), '{"o": 1}\n')
        self.assertEqual((self.repo / "evidence/q/Q.json").read_text(), '{"q": 1}\n')
        self._assert_no_snapshot()

    def test_dependency_closure_binds_committed_record_files(self) -> None:
        producer = _generator("P", "evidence/p")
        consumer = _generator("C", "evidence/c", requires=("P",))
        with mock.patch.object(fa, "GENERATORS", (producer, consumer)):
            closure = fa._dependency_closure(["C"], self.c2, self.repo, {})
        row = closure["C"]
        self.assertEqual(row["cycles"], [])
        self.assertEqual(
            [dependency["dependency"] for dependency in row["dependencies"]],
            ["P"],
        )
        dependency = row["dependencies"][0]
        self.assertEqual(dependency["source"], fa.CLOSURE_COMMITTED)
        expected = {
            path: fa._sha256((self.repo / path).read_bytes())
            for path in (
                "evidence/p/P.json",
                "evidence/p/build_evidence.py",
            )
        }
        self.assertEqual(
            {entry["path"]: entry["sha256"] for entry in dependency["entries"]},
            expected,
        )

    def test_dependency_closure_binds_overlay_dependency_to_staged_bytes(self) -> None:
        base = _generator("O", "evidence/o")
        consumer = _generator("N", "evidence/n", requires=("O",),
                              read_mode="overlay")
        overlays = {"evidence/o/O.json": b'{"o": 2}\n'}
        with mock.patch.object(fa, "GENERATORS", (base, consumer)):
            closure = fa._dependency_closure(["O", "N"], self.c2, self.repo, overlays)
            changed = fa._dependency_closure(
                ["O", "N"], self.c2, self.repo,
                {"evidence/o/O.json": b'{"o": 3}\n'},
            )
        dependency = closure["N"]["dependencies"][0]
        self.assertEqual(dependency["dependency"], "O")
        self.assertEqual(dependency["source"], fa.CLOSURE_OVERLAY)
        self.assertEqual(
            dependency["entries"],
            [{"path": "evidence/o/O.json",
              "sha256": fa._sha256(b'{"o": 2}\n')}],
        )
        # A changed staged byte changes both the recorded digest and the
        # derived overlay identity; the bytes, not the path, are bound.
        self.assertNotEqual(
            dependency["entries"],
            changed["N"]["dependencies"][0]["entries"],
        )
        self.assertNotEqual(
            fa._overlay_identity(self.c2, overlays),
            fa._overlay_identity(self.c2, {"evidence/o/O.json": b'{"o": 3}\n'}),
        )

    def test_dependency_closure_refuses_a_missing_committed_record(self) -> None:
        missing = fa.Generator(
            "MISSING", "evidence/missing", (), fa.MECHANICAL,
            ("{python}", "evidence/missing/build_evidence.py",
             "--out", "evidence/missing", "--source-commit", "{commit}"),
        )
        consumer = _generator("C", "evidence/c", requires=("MISSING",))
        code, stdout, stderr = self._invoke(
            (missing, consumer), "--identity", self.c2, "--only", "C",
        )
        self.assertEqual(code, 2, stderr + stdout)
        self.assertIn("requires MISSING", stderr)
        self.assertIn("missing or unreadable", stderr)
        self.assertIn("evidence/missing", stderr)
        self._assert_no_snapshot()

    def test_dependency_closure_refuses_overlay_dependency_without_staged_entries(
        self,
    ) -> None:
        base = _generator("O", "evidence/o")
        consumer = _generator("N", "evidence/n", requires=("O",),
                              read_mode="overlay")
        by_id = {"O": base, "N": consumer}
        self.assertIn(
            "no staged overlay entries",
            fa._overlay_dependency_refusal(
                consumer, by_id, {"O", "N"}, {}, self.repo
            ),
        )
        with mock.patch.object(fa, "GENERATORS", (base, consumer)):
            with self.assertRaises(SystemExit) as raised:
                fa._dependency_closure(["O", "N"], self.c2, self.repo, {})
        self.assertIn("no staged overlay entries", str(raised.exception))

    def test_dependency_cycle_terminates_and_is_reported(self) -> None:
        # A synthetic cycle: P requires C and C requires P.  The BFS closure
        # terminates (visited set) and incremental's SCC search names it.
        first = _generator("P", "evidence/p", requires=("C",))
        second = _generator("C", "evidence/c", requires=("P",))
        overlays = {
            "evidence/p/P.json": b'{"p": 1}\n',
            "evidence/c/C.json": b'{"c": 1}\n',
        }
        with mock.patch.object(fa, "GENERATORS", (first, second)):
            closure = fa._dependency_closure(
                ["P", "C"], self.c2, self.repo, overlays
            )
        self.assertEqual(closure["P"]["cycles"], [["C", "P"]])
        self.assertEqual(closure["C"]["cycles"], [["C", "P"]])
        # Both members of the cycle are selected, so their staged bytes are the
        # closure source (not the committed blobs).
        self.assertEqual(
            {dependency["source"] for dependency in closure["P"]["dependencies"]},
            {fa.CLOSURE_STAGED},
        )

    def test_manifest_records_the_digest_bound_closure(self) -> None:
        def fail(source: Path, destination: Path) -> None:
            raise OSError("injected promotion failure")

        # C is clean and requires P (not selected).  The promotion fails after
        # the closure was digest-bound, so the retained journal carries it.
        with mock.patch.object(fa, "_promote_replace", side_effect=fail):
            code, stdout, stderr = self._invoke(
                (_generator("P", "evidence/p"),
                 _generator("C", "evidence/c", requires=("P",))),
                "--identity", self.c2, "--only", "C",
            )
        self.assertEqual(code, 1, stderr + stdout)
        self.assertIn(
            "reemit dependency closure: generators=1 dependencies=1 entries=2 "
            "committed=1 overlay=0",
            stdout,
        )
        journals = list((self.repo / ".git/freeze-transactions").iterdir())
        self.assertEqual(len(journals), 1)
        manifest = json.loads((journals[0] / "manifest.json").read_text())
        self.assertEqual(manifest["state"], "ROLLED_BACK")
        row = manifest["closure"]["C"]
        self.assertEqual(row["cycles"], [])
        dependency = row["dependencies"][0]
        self.assertEqual(dependency["dependency"], "P")
        self.assertEqual(dependency["source"], fa.CLOSURE_COMMITTED)
        expected = {
            path: fa._sha256((self.repo / path).read_bytes())
            for path in (
                "evidence/p/P.json",
                "evidence/p/build_evidence.py",
            )
        }
        self.assertEqual(
            {entry["path"]: entry["sha256"] for entry in dependency["entries"]},
            expected,
        )
        self._assert_no_snapshot()

    def test_success_commits_all_files_and_cleans_the_journal(self) -> None:
        code, stdout, stderr = self._invoke(
            (_generator("F", "evidence/f"),),
            "--identity", self.c2, "--only", "F",
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertIn("INSTALLED", stdout)
        self.assertEqual((self.repo / "evidence/f/STABLE.json").read_text(), STABLE)
        self.assertEqual(
            (self.repo / "evidence/f/NEW.json").read_text(), '{"new": 1}\n'
        )
        journal_root = self.repo / ".git/freeze-transactions"
        self.assertTrue(journal_root.is_dir())
        self.assertEqual(list(journal_root.iterdir()), [])
        self._assert_no_snapshot()

    def test_later_generator_failure_leaves_earlier_outputs_uninstalled(self) -> None:
        self.assertFalse((self.repo / "evidence/f/NEW.json").exists())
        before = (self.repo / "evidence/f/STABLE.json").read_bytes()
        # F prepares deterministically, R is non-deterministic: the invocation
        # must not install F before R has been validated.
        code, stdout, stderr = self._invoke(
            (_generator("F", "evidence/f"), _generator("R", "evidence/r")),
            "--identity", self.c2, "--only", "F,R",
        )
        self.assertEqual(code, 1, stderr + stdout)
        self.assertIn("NONDETERMINISTIC", stdout)
        self.assertFalse((self.repo / "evidence/f/NEW.json").exists())
        self.assertEqual((self.repo / "evidence/f/STABLE.json").read_bytes(), before)
        journal_root = self.repo / ".git/freeze-transactions"
        if journal_root.is_dir():
            self.assertEqual(list(journal_root.iterdir()), [])
        self._assert_no_snapshot()

    def test_promotion_failure_rolls_back_originals_and_removes_new_files(self) -> None:
        calls = {"count": 0}

        def flaky(source: Path, destination: Path) -> None:
            calls["count"] += 1
            if calls["count"] == 3:
                raise OSError("injected promotion failure")
            os.replace(source, destination)

        # A (new) and B (changed) are promoted; the third replace fails.  The
        # transaction must restore B and remove the freshly written A.
        with mock.patch.object(fa, "_promote_replace", side_effect=flaky):
            code, stdout, stderr = self._invoke(
                (_generator("X", "evidence/x"),),
                "--identity", self.c2, "--only", "X",
            )
        self.assertEqual(code, 1, stderr + stdout)
        self.assertIn("publication failed and was rolled back", stderr)
        self.assertEqual(calls["count"], 3)
        self.assertFalse((self.repo / "evidence/x/A.json").exists())
        self.assertEqual(
            (self.repo / "evidence/x/B.json").read_text(), '{"b": 1}\n'
        )
        self.assertFalse((self.repo / "evidence/x/C.json").exists())
        journals = list((self.repo / ".git/freeze-transactions").iterdir())
        self.assertEqual(len(journals), 1)
        manifest = json.loads((journals[0] / "manifest.json").read_text())
        self.assertEqual(manifest["state"], "ROLLED_BACK")
        # The manifest identifies the effective input state as well as the
        # targets: every overlaid entry with its digest, and the derived id.
        self.assertEqual(
            sorted(entry["path"] for entry in manifest["overlay"]),
            ["evidence/x/A.json", "evidence/x/B.json", "evidence/x/C.json"],
        )
        self.assertEqual(
            manifest["overlayIdentity"],
            fa._overlay_identity(
                self.c2,
                {
                    "evidence/x/A.json": b'{"a": 2}\n',
                    "evidence/x/B.json": b'{"b": 2}\n',
                    "evidence/x/C.json": b'{"c": 1}\n',
                },
            ),
        )
        self.assertFalse((journals[0] / "staged").exists())
        self.assertFalse((journals[0] / "backup").exists())
        self._assert_no_snapshot()

    def test_interrupted_transaction_is_recovered_before_new_work(self) -> None:
        journal = self.repo / ".git/freeze-transactions" / "synthetic-interrupted"
        (journal / "backup" / "0001").mkdir(parents=True)
        (journal / "staged").mkdir()
        original = '{"b": 1}\n'
        # Simulate a crash mid-promotion: A (new) is already in place and B was
        # replaced with its backup retained.
        _write(self.repo / "evidence/x/A.json", '{"a": 2}\n')
        _write(self.repo / "evidence/x/B.json", '{"b": 2}\n')
        _write(journal / "backup" / "0001" / "B.json", original)
        manifest = {
            "schema": fa.TRANSACTION_SCHEMA,
            "run_id": "synthetic-interrupted",
            "kind": "reemit",
            "identity": self.c2,
            "state": "PROMOTING",
            "created_at": "2026-12-08T00:00:00Z",
            "created_directories": [],
            "entries": [
                {"generator": "X", "target": "evidence/x/A.json",
                 "staged": "staged/0000/A.json", "backup": None,
                 "existed": False, "prior_sha256": None,
                 "sha256": fa._sha256(b'{"a": 2}\n')},
                {"generator": "X", "target": "evidence/x/B.json",
                 "staged": "staged/0001/B.json",
                 "backup": "backup/0001/B.json", "existed": True,
                 "prior_sha256": fa._sha256(original.encode()),
                 "sha256": fa._sha256(b'{"b": 2}\n')},
            ],
        }
        _write(journal / "manifest.json", json.dumps(manifest, indent=2) + "\n")

        # The synthetic damage is outside the allowed output paths: recovery must
        # happen before the dirty-tree check or this invocation would be refused.
        code, stdout, stderr = self._invoke(
            (_generator("F", "evidence/f"),),
            "--identity", self.c2, "--only", "F",
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertIn("recovering interrupted freeze transaction", stdout)
        self.assertFalse((self.repo / "evidence/x/A.json").exists())
        self.assertEqual(
            (self.repo / "evidence/x/B.json").read_text(), original
        )
        recovered = json.loads((journal / "manifest.json").read_text())
        self.assertEqual(recovered["state"], "ROLLED_BACK")
        self.assertFalse((journal / "staged").exists())
        self.assertFalse((journal / "backup").exists())
        self._assert_no_snapshot()

    def test_clean_tree_remains_clean_after_success(self) -> None:
        self.assertEqual(_git(self.repo, "status", "--porcelain").strip(), "")
        code, stdout, stderr = self._invoke(
            (_generator("P", "evidence/p"),),
            "--identity", self.c2, "--only", "P",
        )
        self.assertEqual(code, 0, stderr + stdout)
        self.assertIn("unchanged", stdout)
        # Nothing staged or backed up may leak into the working tree.
        self.assertEqual(_git(self.repo, "status", "--porcelain").strip(), "")
        self._assert_no_snapshot()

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
