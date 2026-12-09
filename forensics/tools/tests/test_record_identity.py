#!/usr/bin/env python3
"""Synthetic suite for the canonical record identity and freshness query.

This suite covers ``forensics/tools/record_identity.py`` and the read-only
``evidence_currency.py --freshness`` query that consumes it.  Every fixture is a
throwaway git repository in a temp directory; the real corpus and the real
repository are never inspected.

The negative controls required by the conversion brief are:

(a) ``generated_at`` substituted for ``observed_at`` is rejected;
(b) a self- or forward-referencing ``supersedes`` is rejected;
(c) a record that claims HEAD but whose measured input differs is
    ``INCONSISTENT``, not ``CURRENT``;
(d) a legacy record with no ``observed_at`` is ``NO_OBSERVATION``, not current.

Run by name:

    python3 -m unittest forensics.tools.tests.test_record_identity -v
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import evidence_currency as ec  # noqa: E402
import record_identity as ri  # noqa: E402

GOOD = hashlib.sha256(b"original\n").hexdigest()
WRONG = hashlib.sha256(b"not the measured content").hexdigest()
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40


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


def _write(root: Path, name: str, payload: dict) -> None:
    (root / "evidence" / "demo" / name).write_text(
        json.dumps(payload), encoding="utf-8"
    )


def _commit(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", message)
    return _git(root, "rev-parse", "HEAD")


def _write_build_input(root: Path) -> None:
    """Give the fixture a build-relevant input (AGENTS.md section 22).

    ``freshness_report`` classifies ``CURRENT`` only when
    ``candidate(observed_at) == candidate(HEAD)`` and the candidate is not
    ``None``.  A fixture that commits only ``data.txt`` never touches
    ``BUILD_RELEVANT_PATHS``, so ``candidate`` is ``None`` and ``CURRENT`` is
    unreachable by design.  Tests that assert the positive classification must
    commit a build input first, as ``test_evidence_currency`` does.
    """
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")


def _registry(root: Path, records: list[str], *, declared: str) -> None:
    """Write a minimal explicit pre-work-marker registry under ``root``."""
    (root / "forensics").mkdir(parents=True, exist_ok=True)
    (root / "forensics" / "PRE-WORK-MARKERS.json").write_text(
        json.dumps(
            {
                "schema": "openssl-rs/pre-work-markers/1",
                "markers": [
                    {
                        "generator": "DEMO",
                        "declared": declared,
                        "records": records,
                        "verdict": "pre-work-marker",
                        "observation": "NO_OBSERVATION",
                        "generatedAt": None,
                        "generatedAtStatus": "NOT_RUN",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


def _classify(root: Path, name: str) -> ec.FreshnessResult:
    results, _metadata = ec.freshness_report(str(root))
    for result in results:
        if result.path == f"evidence/demo/{name}":
            return result
    raise AssertionError(f"record {name!r} not classified: {[r.path for r in results]}")


class RecordIdentity(unittest.TestCase):
    def test_identity_key_excludes_generated_at(self) -> None:
        observation = {
            "observed_at": COMMIT_A,
            "input_digests": {"data.txt": GOOD},
        }
        first = dict(observation, generated_at="2026-01-01T00:00:00Z")
        second = dict(observation, generated_at="2026-09-09T00:00:00Z")
        self.assertEqual(ri.identity_key(first), ri.identity_key(second))

        third = dict(observation, observed_at=COMMIT_B,
                     generated_at="2026-01-01T00:00:00Z")
        self.assertNotEqual(ri.identity_key(first), ri.identity_key(third))

    def test_reader_maps_legacy_commit_fields(self) -> None:
        for legacy in (
            {"sourceIdentity": {"baseCommit": "abcdef1"}},
            {"identity": {"baseCommit": "abcdef1"}},
            {"baseCommit": "abcdef1"},
        ):
            record = dict(legacy)
            record["files"] = [{"path": "data.txt", "sha256": GOOD}]
            identity = ri.read_identity(record)
            self.assertEqual(identity.observed_at, "abcdef1")
            self.assertTrue(identity.legacy)
            self.assertEqual(identity.input_digests, {"data.txt": GOOD})

    def test_no_commit_is_no_observation(self) -> None:
        identity = ri.read_identity({"files": [{"path": "data.txt", "sha256": GOOD}]})
        self.assertIsNone(identity.observed_at)
        self.assertEqual(identity.status, ri.NO_OBSERVATION)
        self.assertTrue(identity.has_observation is False)

    def test_reader_recognises_candidate_commit(self) -> None:
        record = {
            "candidate": {"commit": COMMIT_A},
            "input_digests": {"data.txt": GOOD},
        }
        identity = ri.read_identity(record)
        self.assertEqual(identity.observed_at, COMMIT_A)
        self.assertEqual(identity.observed_source_field, "candidate.commit")
        self.assertTrue(identity.legacy)

    def test_unknown_candidate_field_is_not_an_observation(self) -> None:
        # Only the exact ``candidate.commit`` path is an identity.  An absent or
        # differently-named field must not be silently accepted as one.
        for key in ("commitDigest", "sha256", "sourceCommit"):
            record = {
                "candidate": {key: COMMIT_A},
                "input_digests": {"data.txt": GOOD},
            }
            identity = ri.read_identity(record)
            self.assertIsNone(identity.observed_at, key)
            self.assertEqual(identity.status, ri.NO_OBSERVATION, key)

    def test_pre_work_marker_registry_forces_no_observation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            observed = _commit(root, "measured content")
            _write(root, "marker.json", {
                "observed_at": observed,
                "input_digests": {"data.txt": GOOD},
            })
            _commit(root, "record the observation")
            self.assertEqual(
                _classify(root, "marker.json").classification, "DRIFTED"
            )
            _registry(root, ["evidence/demo/marker.json"], declared=observed)
            result = _classify(root, "marker.json")
            self.assertEqual(result.classification, "NO_OBSERVATION")
            self.assertIsNone(result.observed_at)
            self.assertIn("pre-work-marker", result.reasons)
            self.assertEqual(result.observed_source_field, "observed_at")

    def test_malformed_pre_work_marker_registry_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            _commit(root, "content")
            (root / "forensics").mkdir()
            (root / "forensics" / "PRE-WORK-MARKERS.json").write_text(
                "{", encoding="utf-8"
            )
            with self.assertRaises(ec.ToolError):
                ec.freshness_report(str(root))

    def test_freshness_recognises_candidate_commit_and_not_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            observed = _commit(root, "measured content")
            _write(root, "candidate.json", {
                "candidate": {"commit": observed},
                "input_digests": {"data.txt": GOOD},
            })
            _write(root, "unknown.json", {
                "candidate": {"sha": observed},
                "input_digests": {"data.txt": GOOD},
            })
            _commit(root, "records")
            self.assertEqual(
                _classify(root, "candidate.json").classification, "DRIFTED"
            )
            self.assertEqual(
                _classify(root, "unknown.json").classification, "NO_OBSERVATION"
            )

    def test_control_a_generated_at_cannot_stand_for_observed_at(self) -> None:
        record = {
            "generated_at": "2026-01-01T00:00:00Z",
            "input_digests": {"data.txt": GOOD},
        }
        reasons = ri.validate(record)
        self.assertIn(ri.REJECT_GENERATED_AS_OBSERVED, reasons)
        self.assertFalse(ri.is_valid(record))
        self.assertIsNone(ri.read_identity(record).observed_at)

        # The freshness query must treat it as unobserved, never current.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            _commit(root, "content")
            _write(root, "generated-only.json", record)
            self.assertEqual(
                _classify(root, "generated-only.json").classification,
                "NO_OBSERVATION",
            )

    def test_subject_source_equal_generated_requires_matching_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            head = _commit(root, "measured content")
            good = {
                "observed_at": head,
                "subject_source": head,
                "generated_at": head,
                "input_digests": {"data.txt": GOOD},
            }
            bad = dict(good, input_digests={"data.txt": WRONG})
            self.assertEqual(ri.validate(good, root=root), [])
            self.assertIn(
                ri.REJECT_SUBJECT_SOURCE_GENERATED, ri.validate(bad, root=root)
            )

    def test_control_b_self_and_forward_supersedes_rejected(self) -> None:
        own = "d" * 64
        self_record = {
            "observed_at": COMMIT_A,
            "input_digests": {"data.txt": GOOD},
            "supersedes": own,
        }
        self.assertIn(
            ri.REJECT_SUPERSEDES_SELF, ri.validate(self_record, own_digest=own)
        )

        forward = {
            "observed_at": COMMIT_A,
            "generated_at": "2026-01-01T00:00:00Z",
            "input_digests": {"data.txt": GOOD},
            "supersedes": {
                "sha256": "e" * 64,
                "generated_at": "2026-06-01T00:00:00Z",
            },
        }
        self.assertIn(ri.REJECT_SUPERSEDES_FORWARD, ri.validate(forward))

        backward = {
            "observed_at": COMMIT_A,
            "generated_at": "2026-06-01T00:00:00Z",
            "input_digests": {"data.txt": GOOD},
            "supersedes": {
                "sha256": "e" * 64,
                "generated_at": "2026-01-01T00:00:00Z",
            },
        }
        reasons = ri.validate(backward)
        self.assertNotIn(ri.REJECT_SUPERSEDES_FORWARD, reasons)
        self.assertNotIn(ri.REJECT_SUPERSEDES_SELF, reasons)

    def test_control_c_claimed_head_with_wrong_input_is_inconsistent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            _write_build_input(root)
            head = _commit(root, "measured content")
            _write(root, "current.json", {
                "observed_at": head,
                "input_digests": {"data.txt": GOOD},
            })
            _write(root, "wrong.json", {
                "observed_at": head,
                "input_digests": {"data.txt": WRONG},
            })
            self.assertEqual(_classify(root, "current.json").classification, "CURRENT")
            self.assertEqual(
                _classify(root, "wrong.json").classification, "INCONSISTENT"
            )

    def test_control_d_legacy_without_observation_is_not_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            _commit(root, "content")
            _write(root, "legacy.json", {
                "files": [{"path": "data.txt", "sha256": GOOD}],
            })
            result = _classify(root, "legacy.json")
            self.assertEqual(result.classification, "NO_OBSERVATION")
            self.assertIsNone(result.observed_at)

    def test_drifted_reports_changed_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            observed = _commit(root, "original")
            _write(root, "drifted.json", {
                "observed_at": observed,
                "input_digests": {"data.txt": GOOD},
            })
            _commit(root, "record the observation")
            (root / "data.txt").write_bytes(b"changed since observation\n")
            _commit(root, "change the measured input")

            result = _classify(root, "drifted.json")
            self.assertEqual(result.classification, "DRIFTED")
            self.assertEqual(result.changed_inputs, ["data.txt"])

    def test_sibling_lineage_observation_is_not_inconsistent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            base = _commit(root, "base")
            _git(root, "checkout", "-q", "-b", "sibling")
            (root / "sibling-only.txt").write_bytes(b"sibling\n")
            sibling = _commit(root, "sibling observation")
            # Return to the base, detached: `sibling` is now a non-ancestor.
            _git(root, "checkout", "-q", base)
            _write(root, "other-lineage.json", {
                "observed_at": sibling,
                "input_digests": {"data.txt": GOOD},
            })
            _commit(root, "record an observation on the sibling line")

            result = _classify(root, "other-lineage.json")
            self.assertEqual(result.classification, "OBSERVED_ON_OTHER_LINEAGE")
            self.assertEqual(result.observed_commit, sibling)
            self.assertNotIn("INCONSISTENT", result.reasons)

    def test_sibling_lineage_with_wrong_input_is_still_inconsistent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            base = _commit(root, "base")
            _git(root, "checkout", "-q", "-b", "sibling")
            (root / "sibling-only.txt").write_bytes(b"sibling\n")
            sibling = _commit(root, "sibling observation")
            _git(root, "checkout", "-q", base)
            _write(root, "other-lineage-bad.json", {
                "observed_at": sibling,
                "input_digests": {"data.txt": WRONG},
            })
            _commit(root, "record a contradictory observation")

            result = _classify(root, "other-lineage-bad.json")
            self.assertEqual(result.classification, "INCONSISTENT")
            self.assertTrue(result.differing_inputs)

    def test_freshness_query_is_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root)
            head = _commit(root, "content")
            _write(root, "current.json", {
                "observed_at": head,
                "input_digests": {"data.txt": GOOD},
            })
            before = _git(root, "status", "--porcelain")
            bytes_before = (root / "evidence/demo/current.json").read_bytes()
            ec.freshness_report(str(root))
            after = _git(root, "status", "--porcelain")
            self.assertEqual(before, after)
            self.assertEqual(
                bytes_before, (root / "evidence/demo/current.json").read_bytes()
            )


if __name__ == "__main__":
    unittest.main()
