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
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import evidence_currency as ec  # noqa: E402
import git_status as gs  # noqa: E402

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


class StatusZParser(unittest.TestCase):
    """``git status --porcelain=v1 -z`` keeps every path byte-exact."""

    def test_ordinary_entry(self) -> None:
        self.assertEqual(
            gs.parse_porcelain_v1_z(b"M  data.txt\0"), ["data.txt"]
        )

    def test_ignore_status_is_just_a_path(self) -> None:
        self.assertEqual(gs.parse_porcelain_v1_z(b"!! build/\0"), ["build/"])

    def test_rename_reports_both_endpoints(self) -> None:
        self.assertEqual(
            gs.parse_porcelain_v1_z(b"R  new name.txt\0old name.txt\0"),
            ["new name.txt", "old name.txt"],
        )

    def test_copy_reports_both_endpoints(self) -> None:
        self.assertEqual(
            gs.parse_porcelain_v1_z(b"C  copy.txt\0src.txt\0"),
            ["copy.txt", "src.txt"],
        )

    def test_newline_and_unicode_bytes_survive(self) -> None:
        self.assertEqual(
            gs.parse_porcelain_v1_z(b"?? line\nbreak\0M  caf\xc3\xa9.txt\0"),
            ["line\nbreak", "caf\u00e9.txt"],
        )

    def test_old_text_slice_control_loses_a_rename_source(self) -> None:
        # The defect control: slicing every NUL field at offset 3 truncates the
        # second field of a rename, so the source endpoint disappears.
        data = b"R  renamed.txt\0a.txt\0"
        old = {
            field.decode("utf-8", "surrogateescape")[3:]
            for field in data.split(b"\0")
            if len(field.decode("utf-8", "surrogateescape")) > 3
        }
        self.assertNotIn("a.txt", old)
        self.assertIn("a.txt", gs.parse_porcelain_v1_z(data))

    def test_malformed_stream_raises(self) -> None:
        with self.assertRaises(gs.GitStatusError):
            gs.parse_porcelain_v1_z(b"M data.txt\0")
        with self.assertRaises(gs.GitStatusError):
            gs.parse_porcelain_v1_z(b"R  only-one.txt\0")


class DirtyPaths(unittest.TestCase):
    """The repository's ``dirty_paths`` reports every affected path."""

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name)
        _repo(self.root)
        _commit(self.root, "baseline")
        self.repo = ec.Repo(str(self.root))

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_clean_tree_is_empty(self) -> None:
        self.assertEqual(self.repo.dirty_paths(), set())

    def test_modified_staged_and_deleted_are_named(self) -> None:
        (self.root / "gone.txt").write_text("gone\n", encoding="utf-8")
        _git(self.root, "add", "gone.txt")
        _git(self.root, "commit", "-q", "-m", "add gone")
        (self.root / "data.txt").write_text("modified\n", encoding="utf-8")
        (self.root / "staged.txt").write_text("staged\n", encoding="utf-8")
        _git(self.root, "add", "staged.txt")
        (self.root / "gone.txt").unlink()
        self.assertEqual(
            self.repo.dirty_paths(), {"data.txt", "staged.txt", "gone.txt"}
        )

    def test_untracked_is_not_reported_as_configured(self) -> None:
        (self.root / "untracked.txt").write_text("new\n", encoding="utf-8")
        self.assertEqual(self.repo.dirty_paths(), set())

    def test_rename_reports_source_and_destination(self) -> None:
        _git(self.root, "mv", "data.txt", "renamed.txt")
        paths = self.repo.dirty_paths()
        self.assertIn("data.txt", paths)
        self.assertIn("renamed.txt", paths)

        # Control: the retired ``text[3:]`` parse loses the source endpoint.
        raw = subprocess.run(
            ["git", "status", "--porcelain", "-z"],
            cwd=str(self.root), capture_output=True, check=True,
        ).stdout
        old = {
            field.decode("utf-8", "surrogateescape")[3:]
            for field in raw.split(b"\0")
            if len(field.decode("utf-8", "surrogateescape")) > 3
        }
        self.assertNotIn("data.txt", old)

    def test_spaces_newlines_and_unicode_are_exact(self) -> None:
        _git(self.root, "mv", "data.txt", "a b.txt")
        (self.root / "a b.txt").write_text("changed\n", encoding="utf-8")
        (self.root / "line\nbreak.txt").write_text("new\n", encoding="utf-8")
        (self.root / "caf\u00e9.txt").write_text("new\n", encoding="utf-8")
        _git(self.root, "add", "line\nbreak.txt", "caf\u00e9.txt")
        paths = self.repo.dirty_paths()
        self.assertIn("a b.txt", paths)
        self.assertIn("line\nbreak.txt", paths)
        self.assertIn("caf\u00e9.txt", paths)

    def test_copy_reports_both_endpoints_when_git_detects_it(self) -> None:
        (self.root / "src.txt").write_text("source\n", encoding="utf-8")
        _commit(self.root, "add source")
        _git(self.root, "config", "status.renames", "copies")
        (self.root / "copy.txt").write_text("source\n", encoding="utf-8")
        (self.root / "src.txt").write_text("source changed\n", encoding="utf-8")
        _git(self.root, "add", "copy.txt", "src.txt")
        raw = subprocess.run(
            ["git", "status", "--porcelain", "-z"],
            cwd=str(self.root), capture_output=True, check=True,
        ).stdout
        if b"C " not in raw:
            self.skipTest("this git does not report copies in status")
        paths = self.repo.dirty_paths()
        self.assertIn("copy.txt", paths)
        self.assertIn("src.txt", paths)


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


class FreshnessCandidate(unittest.TestCase):
    """CURRENT is bound to the candidate, not merely to an ancestor commit.

    A record is current when no build-relevant input changed between its
    declared observation ``S`` and HEAD -- that is, when
    ``candidate(S) == candidate(HEAD)``.  An evidence-only commit after the
    candidate therefore does not make an observation stale.  The observation
    record schema is owned by ``record_identity``; these tests pin the
    ``freshness_report`` classification rule with a test double so the
    identity of a declared observation is controlled exactly.  Each fixture is
    a throwaway git repository, as above.
    """

    def _observe(self, root: Path, name: str, commit: str) -> None:
        path = root / "evidence" / "demo" / name
        path.write_text(json.dumps({"observed_at": commit}), encoding="utf-8")

    def _freshness(self, root: Path, observed_at: str, digest: str):
        identity = types.SimpleNamespace(
            observed_at=observed_at,
            observed_source_field="observed_at",
            has_observation=True,
            generated_at=None,
            legacy=False,
            input_digests={"data.txt": digest},
            subject_source=None,
        )
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(ec._record_identity, "read_identity", return_value=identity)
            )
            stack.enter_context(
                mock.patch.object(ec._record_identity, "validate", return_value=[])
            )
            stack.enter_context(
                mock.patch.object(
                    ec._record_identity, "canonical_record_digest", return_value=""
                )
            )
            return ec.freshness_report(str(root))

    def _write_build_input(self, root: Path) -> None:
        (root / "src").mkdir(exist_ok=True)
        (root / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")

    def test_evidence_only_observation_after_candidate_stays_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            self._write_build_input(root)
            candidate = _commit(root, "C: build input")
            notes = root / "evidence" / "demo" / "notes.txt"
            notes.write_text("e1\n", encoding="utf-8")
            observation = _commit(root, "E1: evidence only")
            self._observe(root, "rec.json", observation)
            notes.write_text("e2\n", encoding="utf-8")
            _commit(root, "E2: evidence only")
            results, metadata = self._freshness(root, observation, GOOD)
            # S is an evidence-only commit later than the candidate, yet no
            # build-relevant input changed between S and HEAD: CURRENT.
            self.assertEqual(metadata["candidate"], candidate)
            self.assertEqual(results[0].candidate_commit, candidate)
            self.assertEqual(results[0].classification, "CURRENT")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                ec._print_freshness(results, metadata, listing=True)
            self.assertIn(candidate, out.getvalue())
            self.assertIn(observation[:9], out.getvalue())

    def test_build_relevant_change_after_observation_is_not_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            self._write_build_input(root)
            s = _commit(root, "S: build input")
            self._observe(root, "rec.json", s)
            (root / "Cargo.toml").write_text(
                "[package]\nname='x'\n", encoding="utf-8"
            )
            _commit(root, "build-relevant change after S")
            results, metadata = self._freshness(root, s, GOOD)
            self.assertNotEqual(metadata["candidate"], s)
            self.assertEqual(results[0].classification, "DRIFTED")

    def test_src_change_after_candidate_makes_record_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            self._write_build_input(root)
            s = _commit(root, "S: build input")
            self._observe(root, "rec.json", s)
            _commit(root, "E: evidence only")
            (root / "src" / "lib.rs").write_text("pub fn f() { 1 }\n", encoding="utf-8")
            _commit(root, "build-relevant change")
            results, metadata = self._freshness(root, s, GOOD)
            self.assertNotEqual(metadata["candidate"], s)
            self.assertEqual(results[0].classification, "DRIFTED")

    def test_producer_change_after_candidate_makes_record_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            self._write_build_input(root)
            s = _commit(root, "S: build input")
            self._observe(root, "rec.json", s)
            _commit(root, "E: evidence only")
            (root / "evidence" / "demo" / "build_evidence.py").write_text(
                "print('produce')\n", encoding="utf-8"
            )
            _commit(root, "producer change")
            results, metadata = self._freshness(root, s, GOOD)
            self.assertNotEqual(metadata["candidate"], s)
            self.assertEqual(results[0].classification, "DRIFTED")

    def test_head_equal_to_candidate_stays_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            self._write_build_input(root)
            self._observe(root, "rec.json", "0" * 40)
            s = _commit(root, "S: build input plus record")
            results, metadata = self._freshness(root, s, GOOD)
            self.assertEqual(metadata["candidate"], s)
            self.assertEqual(results[0].classification, "CURRENT")

    def test_non_ancestor_observation_is_not_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            self._write_build_input(root)
            s = _commit(root, "S: build input")
            branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
            _git(root, "checkout", "-q", "-b", "other")
            (root / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
            other = _commit(root, "other lineage build input")
            _git(root, "checkout", "-q", branch)
            self._observe(root, "rec.json", other)
            _commit(root, "E: evidence only")
            results, _metadata = self._freshness(root, other, GOOD)
            self.assertEqual(results[0].classification, "OBSERVED_ON_OTHER_LINEAGE")
            self.assertNotEqual(results[0].classification, "CURRENT")


class FreezeTimeClassification(unittest.TestCase):
    """A declared freeze-time generator is FREEZE_TIME, never DRIFTED.

    The declaration is read from ``forensics/tools/pin_manifest.json`` in the
    fixture repository, exactly as production reads it.  A verification failure
    must still be INCONSISTENT: the policy may excuse a moved candidate, never a
    wrong digest.
    """

    def _declare(self, root: Path, record: str = "evidence/a16") -> None:
        path = root / "forensics" / "tools" / "pin_manifest.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "identities": [
                        {"generator": "A16", "record": record, "freezeTime": True}
                    ]
                }
            ),
            encoding="utf-8",
        )

    def _observe(self, root: Path, name: str, commit: str) -> None:
        path = root / "evidence" / "a16" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"observed_at": commit}), encoding="utf-8")

    def _freshness(self, root: Path, observed_at: str, digest: str):
        identity = types.SimpleNamespace(
            observed_at=observed_at,
            observed_source_field="observed_at",
            has_observation=True,
            generated_at=None,
            legacy=False,
            input_digests={"data.txt": digest},
            subject_source=None,
        )
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(ec._record_identity, "read_identity", return_value=identity)
            )
            stack.enter_context(
                mock.patch.object(ec._record_identity, "validate", return_value=[])
            )
            stack.enter_context(
                mock.patch.object(
                    ec._record_identity, "canonical_record_digest", return_value=""
                )
            )
            return ec.freshness_report(str(root))

    def _prepare(self, root: Path, *, declare: bool) -> str:
        _repo(root)
        (root / "src").mkdir(exist_ok=True)
        (root / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
        s = _commit(root, "S: build input")
        self._observe(root, "INVENTORY.json", s)
        if declare:
            self._declare(root)
        _commit(root, "E: freeze-time record")
        (root / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
        _commit(root, "build-relevant change after S")
        return s

    def test_declared_freeze_time_is_not_drifted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s = self._prepare(root, declare=True)
            results, metadata = self._freshness(root, s, GOOD)
            self.assertEqual(results[0].classification, "FREEZE_TIME")
            self.assertEqual(metadata["freeze_time"]["records"], 1)
            self.assertEqual(
                metadata["freeze_time"]["paths"], ["evidence/a16/INVENTORY.json"]
            )
            self.assertEqual(
                metadata["freeze_time"]["not_current"],
                ["evidence/a16/INVENTORY.json"],
            )
            with contextlib.redirect_stdout(io.StringIO()) as out:
                ec._print_freshness(results, metadata, listing=True)
            self.assertIn("FREEZE_TIME", out.getvalue())
            self.assertIn("evidence/a16/INVENTORY.json", out.getvalue())

    def test_digest_mismatch_is_inconsistent_not_freeze_time(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s = self._prepare(root, declare=True)
            results, metadata = self._freshness(root, s, WRONG)
            self.assertEqual(results[0].classification, "INCONSISTENT")
            self.assertTrue(results[0].differing_inputs)
            # The record is still declared freeze-time, and the state names it
            # as not current so the release gate will refuse it.
            self.assertEqual(metadata["freeze_time"]["records"], 1)

    def test_undeclared_record_still_drifts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s = self._prepare(root, declare=False)
            results, metadata = self._freshness(root, s, GOOD)
            self.assertEqual(results[0].classification, "DRIFTED")
            self.assertEqual(metadata["freeze_time"]["records"], 0)

    def test_prefix_declaration_is_path_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            self._declare(root, record="evidence/a16")
            self.assertEqual(
                ec.freeze_time_record_prefixes(str(root)), ("evidence/a16",)
            )
            self.assertTrue(ec.is_freeze_time_path("evidence/a16/INVENTORY.json", ("evidence/a16",)))
            self.assertFalse(ec.is_freeze_time_path("evidence/a160/X.json", ("evidence/a16",)))


class IncrementalIndexWiring(unittest.TestCase):
    """The opt-in fact index changes cost, never classification."""

    def _fixture(self, root: Path) -> str:
        _repo(root)
        (root / "src").mkdir()
        (root / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
        s = _commit(root, "S: build input")
        _record(root, "rec.json", s, GOOD)
        _commit(root, "E: record only")
        return s

    def test_cold_populates_and_warm_hashes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            index_path = str(Path(tmp) / "facts.sqlite")
            cold, cold_meta = ec.freshness_report(str(root), index_path=index_path)
            warm, warm_meta = ec.freshness_report(str(root), index_path=index_path)
            self.assertEqual(
                [r.classification for r in cold],
                [r.classification for r in warm],
            )
            self.assertEqual([r.classification for r in cold], ["CURRENT"])
            self.assertGreater(cold_meta["incremental_index"]["blobs_hashed"], 0)
            self.assertEqual(warm_meta["incremental_index"]["blobs_hashed"], 0)
            self.assertGreater(warm_meta["incremental_index"]["index_hits"], 0)
            self.assertEqual(
                cold_meta["classifications"], warm_meta["classifications"]
            )

    def test_plan_reports_reuse_and_skips_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            index_path = str(Path(tmp) / "facts.sqlite")
            cold, cold_meta = ec.freshness_report(str(root), index_path=index_path)
            warm, warm_meta = ec.freshness_report(str(root), index_path=index_path)
            self.assertEqual(
                [r.classification for r in cold],
                [r.classification for r in warm],
            )
            cold_plan = cold_meta["incremental_plan"]
            warm_plan = warm_meta["incremental_plan"]
            self.assertEqual(cold_plan["skipped_records"], 0)
            self.assertEqual(cold_plan["mode"], "report-only")
            self.assertGreater(cold_plan["changed_objects"], 0)
            self.assertEqual(cold_plan["unaffected_records"], 0)
            self.assertEqual(warm_plan["changed_objects"], 0)
            self.assertEqual(warm_plan["affected_records"], 0)
            self.assertEqual(
                warm_plan["unaffected_records"], warm_plan["records_with_inputs"]
            )
            # The root is persisted for the run's fact set and is identical
            # once warm (the facts did not change).
            self.assertTrue(cold_meta["incremental_index"]["merkle_root"])
            self.assertEqual(
                cold_meta["incremental_index"]["merkle_root"],
                warm_meta["incremental_index"]["merkle_root"],
            )

    def test_absent_index_metadata_is_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            plain, plain_meta = ec.freshness_report(str(root))
            indexed, indexed_meta = ec.freshness_report(
                str(root), index_path=str(Path(tmp) / "facts.sqlite")
            )
            self.assertNotIn("incremental_index", plain_meta)
            self.assertIn("incremental_index", indexed_meta)
            self.assertEqual(
                [r.classification for r in plain],
                [r.classification for r in indexed],
            )

    def test_index_flag_requires_freshness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            with contextlib.redirect_stderr(io.StringIO()):
                code = ec.main(
                    ["--root", str(root), "--incremental-index", "x.sqlite"]
                )
            self.assertEqual(code, 2)


class RecordStateReuse(unittest.TestCase):
    """A freshness classification is reused only when its whole state matches.

    The state key covers the record bytes, the resolved observation, the
    candidate at HEAD, the observation's ancestry and every declared input's
    verified fact at both commits.  Each test below moves exactly one of those
    inputs and pins that the cached row is then refused.
    """

    def _fixture(self, root: Path) -> str:
        _repo(root)
        (root / "src").mkdir()
        (root / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
        s = _commit(root, "S: build input")
        _record(root, "rec.json", s, GOOD)
        _commit(root, "E: record only")
        return s

    def _run(self, root: Path, index: str | Path):
        return ec.freshness_report(str(root), index_path=str(index))

    def test_identical_state_reuses_without_hashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            index = root / "facts.sqlite"
            cold, cold_meta = self._run(root, index)
            warm, warm_meta = self._run(root, index)
            self.assertEqual(
                [r.to_json() for r in cold], [r.to_json() for r in warm]
            )
            self.assertEqual([r.classification for r in cold], ["CURRENT"])
            self.assertEqual(
                cold_meta["incremental_index"]["records_reused"], 0
            )
            self.assertEqual(
                cold_meta["incremental_index"]["records_recomputed"], 1
            )
            self.assertEqual(
                warm_meta["incremental_index"]["records_reused"], 1
            )
            self.assertEqual(
                warm_meta["incremental_index"]["records_recomputed"], 0
            )
            self.assertEqual(warm_meta["incremental_index"]["blobs_hashed"], 0)

    def test_evidence_only_head_move_keeps_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            index = root / "facts.sqlite"
            self._run(root, index)
            # An evidence-only commit moves HEAD but not candidate(HEAD), the
            # record bytes, the observation ancestry or any input fact.
            (root / "evidence" / "demo" / "notes.txt").write_text(
                "e2\n", encoding="utf-8"
            )
            _commit(root, "E2: evidence only")
            warm, warm_meta = self._run(root, index)
            self.assertEqual(warm_meta["incremental_index"]["records_reused"], 1)
            self.assertEqual(warm_meta["incremental_index"]["records_recomputed"], 0)
            self.assertEqual([r.classification for r in warm], ["CURRENT"])

    def test_changed_record_bytes_recompute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            index = root / "facts.sqlite"
            self._run(root, index)
            record = root / "evidence" / "demo" / "rec.json"
            payload = json.loads(record.read_text(encoding="utf-8"))
            payload["note"] = "changed bytes, same observation"
            record.write_text(json.dumps(payload), encoding="utf-8")
            warm, warm_meta = self._run(root, index)
            self.assertEqual(warm_meta["incremental_index"]["records_reused"], 0)
            self.assertEqual(warm_meta["incremental_index"]["records_recomputed"], 1)
            reference, _ = self._run(root, root / "reference.sqlite")
            self.assertEqual([r.to_json() for r in warm], [r.to_json() for r in reference])

    def test_changed_input_fact_recompute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            index = root / "facts.sqlite"
            self._run(root, index)
            # ``data.txt`` is not build-relevant, so candidate(HEAD) does not
            # move; only the input fact at HEAD changes.
            (root / "data.txt").write_bytes(b"changed\n")
            _commit(root, "data change")
            warm, warm_meta = self._run(root, index)
            self.assertEqual(warm_meta["incremental_index"]["records_reused"], 0)
            self.assertEqual(warm_meta["incremental_index"]["records_recomputed"], 1)
            self.assertEqual(warm[0].changed_inputs, ["data.txt"])
            reference, _ = self._run(root, root / "reference.sqlite")
            self.assertEqual([r.to_json() for r in warm], [r.to_json() for r in reference])

    def test_changed_candidate_recompute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s = self._fixture(root)
            index = root / "facts.sqlite"
            self._run(root, index)
            (root / "src" / "lib.rs").write_text(
                "pub fn f() { 1 }\n", encoding="utf-8"
            )
            _commit(root, "build-relevant change")
            warm, warm_meta = self._run(root, index)
            self.assertNotEqual(warm_meta["candidate"], s)
            self.assertEqual(warm_meta["incremental_index"]["records_reused"], 0)
            self.assertEqual(warm_meta["incremental_index"]["records_recomputed"], 1)
            self.assertEqual([r.classification for r in warm], ["DRIFTED"])

    def test_drifted_state_reuses_identically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            (root / "src" / "lib.rs").write_text(
                "pub fn f() { 1 }\n", encoding="utf-8"
            )
            _commit(root, "build-relevant change")
            index = root / "facts.sqlite"
            cold, cold_meta = self._run(root, index)
            warm, warm_meta = self._run(root, index)
            self.assertEqual([r.classification for r in cold], ["DRIFTED"])
            self.assertEqual(
                [r.to_json() for r in cold], [r.to_json() for r in warm]
            )
            self.assertEqual(
                cold_meta["incremental_index"]["records_recomputed"], 1
            )
            self.assertEqual(warm_meta["incremental_index"]["records_reused"], 1)

    def test_no_observation_state_reuses_identically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            (root / "evidence" / "demo" / "noobs.json").write_text(
                json.dumps({"generated_at": "2026-01-01T00:00:00Z"}),
                encoding="utf-8",
            )
            _commit(root, "E2: record only")
            index = root / "facts.sqlite"
            cold, cold_meta = self._run(root, index)
            warm, warm_meta = self._run(root, index)
            self.assertEqual(
                sorted(r.classification for r in cold),
                ["CURRENT", "NO_OBSERVATION"],
            )
            self.assertEqual(
                [r.to_json() for r in cold], [r.to_json() for r in warm]
            )
            self.assertEqual(
                cold_meta["incremental_index"]["records_recomputed"], 2
            )
            self.assertEqual(warm_meta["incremental_index"]["records_reused"], 2)
            self.assertEqual(warm_meta["incremental_index"]["records_recomputed"], 0)

    def test_unresolved_input_never_reuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            record = root / "evidence" / "demo" / "rec.json"
            payload = json.loads(record.read_text(encoding="utf-8"))
            payload["files"] = [{"path": "missing.txt", "sha256": GOOD}]
            record.write_text(json.dumps(payload), encoding="utf-8")
            index = root / "facts.sqlite"
            cold, _ = self._run(root, index)
            warm, warm_meta = self._run(root, index)
            self.assertEqual(
                [r.to_json() for r in cold], [r.to_json() for r in warm]
            )
            self.assertEqual(warm_meta["incremental_index"]["records_reused"], 0)
            self.assertEqual(
                warm_meta["incremental_index"]["records_unreusable"], 1
            )

    def test_record_state_schema_bump_forces_recompute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._fixture(root)
            index = root / "facts.sqlite"
            self._run(root, index)
            connection = sqlite3.connect(str(index))
            connection.execute(
                "UPDATE meta SET value = 'record-state/0' "
                "WHERE key = 'record_state_schema'"
            )
            connection.commit()
            connection.close()
            warm, warm_meta = self._run(root, index)
            self.assertEqual(warm_meta["incremental_index"]["records_reused"], 0)
            self.assertEqual(warm_meta["incremental_index"]["records_recomputed"], 1)
            self.assertEqual([r.classification for r in warm], ["CURRENT"])


if __name__ == "__main__":
    unittest.main()
