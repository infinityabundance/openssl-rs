#!/usr/bin/env python3
"""Controls for the fail-closed measured-identity guard.

The defect this pins down is ``describe-no-single-commit``: a record that
declares a fixed or pre-work identity does not name the bytes its run hashed.
Each repaired producer must derive identity from the tree it measured, and must
refuse -- never emit a placeholder -- when that identity cannot be established.

The git fixtures here are synthetic temporary repositories. Nothing reads or
writes a committed evidence record, and the module runs in well under two
seconds.

SPDX-License-Identifier: Apache-2.0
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

import adversarial_lab as lab  # noqa: E402
import adversarial_qualification as aq  # noqa: E402
import identity_guard as ig  # noqa: E402
import ms_census as ms  # noqa: E402
import verifier_formalisation as vf  # noqa: E402
import vertical_slice as vs  # noqa: E402

_GIT_ID = (
    "-c", "user.email=guard@example.invalid",
    "-c", "user.name=guard",
    "-c", "commit.gpgsign=false",
)


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(root), capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _init(root: Path) -> str:
    _git(root, "init", "-q")
    _git(root, *_GIT_ID, "commit", "-q", "--allow-empty", "-m", "root")
    return _git(root, "rev-parse", "HEAD").strip()


def _commit(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, *_GIT_ID, "commit", "-q", "-m", message)
    return _git(root, "rev-parse", "HEAD").strip()


def _tracked_repo(root: Path, paths: tuple[str, ...]) -> str:
    """Initialise a synthetic checkout that tracks every measured path."""
    _init(root)
    for path in paths:
        target = root / path
        if target.suffix:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("{}\n", encoding="utf-8")
        else:
            target.mkdir(parents=True, exist_ok=True)
            (target / "placeholder.txt").write_text("measured\n", encoding="utf-8")
    return _commit(root, "measured paths")


class GuardTests(unittest.TestCase):
    """The guard resolves a clean measured tree and refuses everything else."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_refuses_a_directory_that_is_not_a_checkout(self) -> None:
        with self.assertRaises(ig.IdentityRefusal) as raised:
            ig.resolve_identity(self.root)
        self.assertEqual(raised.exception.code, ig.IDENTITY_UNAVAILABLE)

    def test_refuses_a_checkout_with_no_resolvable_head(self) -> None:
        _git(self.root, "init", "-q")
        with self.assertRaises(ig.IdentityRefusal) as raised:
            ig.resolve_identity(self.root)
        self.assertEqual(raised.exception.code, ig.IDENTITY_UNAVAILABLE)

    def test_control_a_clean_tracked_path_resolves_to_head(self) -> None:
        _init(self.root)
        (self.root / "measured.txt").write_text("one\n", encoding="utf-8")
        commit = _commit(self.root, "measured")
        identity = ig.resolve_identity(self.root, paths=("measured.txt",))
        self.assertEqual(identity["commit"], commit)
        self.assertEqual(identity["short"], commit[:9])
        self.assertRegex(identity["generatedAt"], r"^\d{4}-\d{2}-\d{2}$")

    def test_control_the_guard_fires_on_a_dirty_measured_path(self) -> None:
        _init(self.root)
        measured = self.root / "measured.txt"
        measured.write_text("one\n", encoding="utf-8")
        _commit(self.root, "measured")
        measured.write_text("two\n", encoding="utf-8")
        with self.assertRaises(ig.IdentityRefusal) as raised:
            ig.resolve_identity(self.root, paths=("measured.txt",))
        self.assertEqual(raised.exception.code, ig.IDENTITY_TREE_DIRTY)
        self.assertIn("measured.txt", raised.exception.message)

    def test_a_dirty_path_outside_the_measured_scope_does_not_refuse(self) -> None:
        _init(self.root)
        (self.root / "measured.txt").write_text("one\n", encoding="utf-8")
        (self.root / "other.txt").write_text("one\n", encoding="utf-8")
        commit = _commit(self.root, "two files")
        (self.root / "other.txt").write_text("two\n", encoding="utf-8")
        identity = ig.resolve_identity(self.root, paths=("measured.txt",))
        self.assertEqual(identity["commit"], commit)

    def test_refuses_an_untracked_measured_path(self) -> None:
        _init(self.root)
        (self.root / "measured.txt").write_text("one\n", encoding="utf-8")
        _commit(self.root, "measured")
        (self.root / "uncommitted.txt").write_text("one\n", encoding="utf-8")
        with self.assertRaises(ig.IdentityRefusal) as raised:
            ig.resolve_identity(self.root, paths=("uncommitted.txt",))
        self.assertEqual(raised.exception.code, ig.IDENTITY_UNAVAILABLE)

    def test_generated_at_can_be_pinned_for_a_deterministic_caller(self) -> None:
        _init(self.root)
        (self.root / "measured.txt").write_text("one\n", encoding="utf-8")
        _commit(self.root, "measured")
        identity = ig.resolve_identity(
            self.root, paths=("measured.txt",), generated_at="2000-01-01"
        )
        self.assertEqual(identity["generatedAt"], "2000-01-01")


class RepairedSitesTests(unittest.TestCase):
    """Each repaired producer derives its identity, or refuses; none stamps a constant."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.not_a_repo = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_vertical_slice_derives_the_measured_identity_or_refuses(self) -> None:
        with self.assertRaises(ig.IdentityRefusal):
            vs.candidate_identity(self.not_a_repo)
        commit = _tracked_repo(self.not_a_repo, vs.MEASURED_PATHS)
        self.assertEqual(vs.candidate_identity(self.not_a_repo)["commit"], commit)

    def test_verifier_formalisation_derives_the_measured_identity_or_refuses(self) -> None:
        with self.assertRaises(ig.IdentityRefusal):
            vf._base_commit(self.not_a_repo)
        commit = _tracked_repo(self.not_a_repo, vf.MEASURED_PATHS)
        self.assertEqual(vf._base_commit(self.not_a_repo), commit)

    def test_ms_census_derives_the_measured_identity_or_refuses(self) -> None:
        with self.assertRaises(ig.IdentityRefusal):
            ms._resolve_commit(self.not_a_repo)
        commit = _tracked_repo(self.not_a_repo, ms.MEASURED_PATHS)
        self.assertEqual(ms._resolve_commit(self.not_a_repo), commit)

    def test_ms_census_records_no_placeholder_identity(self) -> None:
        saved = ms._CANDIDATE_COMMIT
        try:
            ms._CANDIDATE_COMMIT = None
            with self.assertRaises(ig.IdentityRefusal) as raised:
                ms._commit_placeholder()
            self.assertEqual(raised.exception.code, ig.IDENTITY_UNAVAILABLE)
            ms._CANDIDATE_COMMIT = "a" * 40
            self.assertEqual(ms._commit_placeholder(), "a" * 40)
        finally:
            ms._CANDIDATE_COMMIT = saved

    def test_adversarial_lab_derives_the_measured_identity_or_refuses(self) -> None:
        with self.assertRaises(ig.IdentityRefusal):
            lab._candidate_identity(self.not_a_repo)
        commit = _tracked_repo(self.not_a_repo, lab.MEASURED_PATHS)
        identity = lab._candidate_identity(self.not_a_repo)
        self.assertEqual(identity["commit"], commit)
        self.assertEqual(identity["short"], commit[:9])
        # The lab's own source is a measured instrument; its output is not.
        self.assertIn("forensics/tools/adversarial_lab.py", lab.MEASURED_PATHS)
        self.assertNotIn(lab.RESULTS_PATH, lab.MEASURED_PATHS)

    def test_adversarial_qualification_derives_the_measured_identity_or_refuses(self) -> None:
        with self.assertRaises(ig.IdentityRefusal):
            aq._measured_identity(self.not_a_repo)
        commit = _tracked_repo(self.not_a_repo, aq.MEASURED_PATHS)
        self.assertEqual(aq._measured_identity(self.not_a_repo)["commit"], commit)
        self.assertEqual(aq._base_commit(self.not_a_repo), commit[:9])
        # Only measured inputs are named; the producer's own output is excluded.
        self.assertFalse(any(path.startswith("evidence/a22") for path in aq.MEASURED_PATHS))

    def test_an_explicit_historical_base_is_used_verbatim(self) -> None:
        # The a22 producer reproduces a frozen record by passing its candidate
        # explicitly; that path must not re-derive or consult a checkout.
        base = "a" * 40
        document = aq.results_document([], runs=1, base=base)
        self.assertEqual(document["baseCommit"], base[:9])
        self.assertEqual(document["baseCommitLong"], base)

    def test_no_fixed_identity_literals_remain_in_the_repaired_producers(self) -> None:
        literals = {
            "vertical_slice.py": "8354cf34626292474b3d28203b8478f69ee1f634",
            "verifier_formalisation.py": "7c2b5f25fe55e6302b942ed124f4fbec5aff8888",
            "adversarial_lab.py": "7622549773b5ad5bbcd1500d54a7b0a58ee5d856",
            "adversarial_qualification.py":
                "97bde6560af86248114a116c8a355609e69f30b3",
        }
        for name, literal in literals.items():
            source = (TOOLS / name).read_text(encoding="utf-8")
            self.assertNotIn(literal, source, f"{name} still stamps the fixed identity")
        for name in ("adversarial_lab.py", "adversarial_qualification.py"):
            source = (TOOLS / name).read_text(encoding="utf-8")
            self.assertNotIn("BASE_COMMIT = ", source,
                             f"{name} still carries a fixed base as its default")
        census = (TOOLS / "ms_census.py").read_text(encoding="utf-8")
        self.assertNotIn('_CANDIDATE_COMMIT = "unknown"', census)
        self.assertNotIn("return res.stdout.strip() if res.returncode == 0 else \"unknown\"", census)

    def test_the_sites_use_the_guard_not_the_clock_alone(self) -> None:
        # A guard refusal must reach each site; a producer that bypassed it would
        # still return an identity when resolution is impossible.
        original = ig.resolve_identity

        def refuse(*_args, **_kwargs):
            raise ig.IdentityRefusal(ig.IDENTITY_UNAVAILABLE, "synthetic refusal")

        try:
            ig.resolve_identity = refuse
            for site in (vs.candidate_identity, vf._base_commit, ms._resolve_commit,
                         lab._candidate_identity, aq._measured_identity):
                with self.subTest(site=site.__qualname__):
                    with self.assertRaises(ig.IdentityRefusal):
                        site()
        finally:
            ig.resolve_identity = original


if __name__ == "__main__":
    unittest.main()
