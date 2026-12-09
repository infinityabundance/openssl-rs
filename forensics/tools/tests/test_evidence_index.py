#!/usr/bin/env python3
"""Synthetic suite for ``evidence_index.py``.

The index is a cache of compact object facts, never of bytes.  These tests pin
the two properties that make it usable as evidence infrastructure: a read is
served only when the row is internally valid (and, when supplied, agrees with
the content-free git check), and an interrupted write leaves no fact at all.

Run by name: ``python3 -m unittest forensics.tools.tests.test_evidence_index -v``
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

import evidence_index as ei  # noqa: E402

COMMIT = "a" * 40
OTHER = "b" * 40
OID = "1" * 40
OID2 = "2" * 40
SHA = "c" * 64
SHA2 = "d" * 64


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(root), capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


class IndexFacts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = str(Path(self._tmp.name) / "index.sqlite")
        self.index = ei.EvidenceIndex(self.path)

    def tearDown(self) -> None:
        self.index.close()

    def test_fact_roundtrip_and_counters(self) -> None:
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        fact = self.index.facts_for(f"{COMMIT}:data.txt")
        self.assertIsNotNone(fact)
        assert fact is not None
        self.assertEqual((fact.oid, fact.sha256, fact.size), (OID, SHA, 7))
        self.assertEqual(fact.media_type, ei.DEFAULT_MEDIA_TYPE)
        stats = self.index.stats()
        self.assertEqual(stats["lookups"], 1)
        self.assertEqual(stats["hits"], 1)
        self.assertEqual(stats["object_facts"], 1)
        self.assertEqual(stats["commit_paths"], 1)
        self.assertEqual(stats["writes"], 1)

    def test_expected_oid_and_size_must_agree(self) -> None:
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self.assertIsNotNone(
            self.index.facts_for(f"{COMMIT}:data.txt", expected_oid=OID, expected_size=7)
        )
        # A size disagreement means the object row is corrupt: discard it.
        self.assertIsNone(
            self.index.facts_for(f"{COMMIT}:data.txt", expected_oid=OID, expected_size=8)
        )
        self.assertEqual(self.index.stats()["invalid"], 1)
        self.assertEqual(self.index.stats()["object_facts"], 0)
        self.assertIsNone(self.index.facts_for(f"{COMMIT}:data.txt"))

    def test_oid_mismatch_discards_only_the_link(self) -> None:
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self.assertIsNone(
            self.index.facts_for(f"{COMMIT}:data.txt", expected_oid=OID2)
        )
        self.assertEqual(self.index.stats()["commit_paths"], 0)
        self.assertEqual(self.index.stats()["object_facts"], 1)

    def test_missing_and_duplicate_tuples(self) -> None:
        self.assertIsNone(self.index.facts_for((COMMIT, "absent")))
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self.assertEqual(self.index.stats()["commit_paths"], 1)
        # A second, same-oid link is one object fact.
        self.index.put(COMMIT, "copy.txt", OID, SHA, 7)
        self.assertEqual(self.index.stats()["object_facts"], 1)
        self.assertEqual(self.index.stats()["commit_paths"], 2)

    def test_contradictory_object_fact_is_repaired(self) -> None:
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self.index.put(COMMIT, "data.txt", OID, SHA2, 9)
        self.assertEqual(self.index.stats()["conflicts"], 1)
        fact = self.index.facts_for(f"{COMMIT}:data.txt", expected_oid=OID, expected_size=9)
        assert fact is not None
        self.assertEqual(fact.sha256, SHA2)

    def test_persistence_across_reopen(self) -> None:
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self.index.close()
        self.index = ei.EvidenceIndex(self.path)
        self.assertIsNotNone(self.index.facts_for((COMMIT, "data.txt")))

    def test_invalidate_and_rebuild(self) -> None:
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self.index.invalidate()
        self.assertIsNone(self.index.facts_for((COMMIT, "data.txt")))
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self.index.rebuild()
        self.assertIsNone(self.index.facts_for((COMMIT, "data.txt")))
        self.assertGreaterEqual(self.index.stats()["rebuilds"], 1)

    def test_schema_is_facts_only(self) -> None:
        columns = {
            row[1]
            for row in self.index._conn.execute("PRAGMA table_info(object_facts)")
        }
        link_columns = {
            row[1]
            for row in self.index._conn.execute("PRAGMA table_info(commit_paths)")
        }
        self.assertEqual(columns, {"oid", "sha256", "size", "media_type"})
        self.assertEqual(link_columns, {"commit_id", "path", "oid"})
        self.assertFalse(columns & {"content", "data", "blob", "bytes"})

    def test_interrupted_transaction_leaves_no_fact(self) -> None:
        code = (
            "import os, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from evidence_index import EvidenceIndex\n"
            "index = EvidenceIndex(sys.argv[2])\n"
            "index._conn.execute('BEGIN IMMEDIATE')\n"
            "index._conn.execute('INSERT INTO object_facts VALUES (?, ?, ?, ?)',"
            " (sys.argv[3], sys.argv[4], 3, 'application/octet-stream'))\n"
            "index._conn.execute('INSERT INTO commit_paths VALUES (?, ?, ?)',"
            " (sys.argv[5], 'p', sys.argv[3]))\n"
            "sys.stdout.write('ready\\n')\n"
            "sys.stdout.flush()\n"
            "os._exit(1)\n"
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                code,
                str(TOOLS),
                self.path,
                OID,
                SHA,
                COMMIT,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "ready")
        reopened = ei.EvidenceIndex(self.path)
        self.addCleanup(reopened.close)
        self.assertIsNone(reopened.facts_for((COMMIT, "p")))
        self.assertEqual(reopened.stats()["object_facts"], 0)

    def test_rejects_malformed_arguments(self) -> None:
        with self.assertRaises(ei.EvidenceIndexError):
            self.index.put("short", "p", OID, SHA, 1)
        with self.assertRaises(ei.EvidenceIndexError):
            self.index.put(COMMIT, "p", OID, "nothex", 1)
        with self.assertRaises(ei.EvidenceIndexError):
            self.index.put(COMMIT, "p", OID, SHA, -1)


class MerkleRoot(unittest.TestCase):
    """The persisted root binds the object-facts multiset to the leaf definition."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = str(Path(self._tmp.name) / "index.sqlite")
        self.index = ei.EvidenceIndex(self.path)

    def tearDown(self) -> None:
        self.index.close()

    def test_empty_index_root_is_defined(self) -> None:
        root = self.index.persist_root()
        self.assertEqual(root, ei._merkle.EMPTY_ROOT)
        check = self.index.verify_root()
        self.assertTrue(check.matches)
        self.assertEqual(check.leaves, 0)

    def test_root_stable_across_reopen_and_insertion_order(self) -> None:
        self.index.put(COMMIT, "a.txt", OID, SHA, 1)
        self.index.put(OTHER, "b.txt", OID2, SHA2, 2)
        first = self.index.current_root()
        self.index.close()  # close persists the root
        self.index = ei.EvidenceIndex(self.path)
        check = self.index.verify_root()
        self.assertTrue(check.matches)
        self.assertEqual(check.leaves, 2)
        self.assertEqual(check.root, first)

        other_path = str(Path(self._tmp.name) / "other.sqlite")
        with ei.EvidenceIndex(other_path) as other:
            other.put(OTHER, "b.txt", OID2, SHA2, 2)  # reverse order
            other.put(COMMIT, "a.txt", OID, SHA, 1)
            self.assertEqual(other.current_root(), first)

    def test_proof_verifies_for_every_object(self) -> None:
        self.index.put(COMMIT, "a.txt", OID, SHA, 1)
        self.index.put(COMMIT, "b.txt", OID2, SHA2, 2)
        root = self.index.persist_root()
        for oid in (OID, OID2):
            proof = self.index.proof(oid)
            self.assertIsNotNone(proof)
            assert proof is not None
            self.assertEqual(proof.root, root)
            self.assertTrue(proof.verify())
        self.assertIsNone(self.index.proof("3" * 40))

    def test_tampering_a_row_is_detected(self) -> None:
        self.index.put(COMMIT, "a.txt", OID, SHA, 1)
        self.index.put(COMMIT, "b.txt", OID2, SHA2, 2)
        self.index.persist_root()
        self.index._conn.execute(
            "UPDATE object_facts SET sha256 = ? WHERE oid = ?", (SHA, OID2)
        )
        with self.assertRaises(ei.EvidenceIndexError):
            self.index.verify_root()

    def test_new_fact_invalidates_the_stored_root(self) -> None:
        self.index.put(COMMIT, "a.txt", OID, SHA, 1)
        self.index.persist_root()
        self.index.put(COMMIT, "b.txt", OID2, SHA2, 2)
        check = self.index.verify_root()
        self.assertFalse(check.matches)
        self.assertIsNone(check.stored)
        self.assertEqual(check.leaves, 2)

    def test_leaf_is_a_domain_separated_digest(self) -> None:
        # The leaf set is exactly one tag-bound digest per (oid, sha256) row.
        leaf = ei._leaf_digest(OID, SHA)
        self.assertEqual(len(leaf), 32)
        self.index.put(COMMIT, "a.txt", OID, SHA, 1)
        self.assertEqual(self.index.current_root(), ei._merkle.compute_root([leaf]))


class Specs(unittest.TestCase):
    def test_parse_and_indexability(self) -> None:
        self.assertEqual(ei.parse_spec(f"{COMMIT}:a/b.txt"), (COMMIT, "a/b.txt"))
        self.assertEqual(ei.parse_spec(f"{COMMIT}:a:b"), (COMMIT, "a:b"))
        self.assertEqual(ei.parse_spec((COMMIT, "p")), (COMMIT, "p"))
        self.assertTrue(ei.is_indexable(f"{COMMIT}:p"))
        self.assertFalse(ei.is_indexable("HEAD:p"))
        self.assertFalse(ei.is_indexable("abc1234:p"))
        with self.assertRaises(ValueError):
            ei.parse_spec("abc1234:p")


class RecordStates(unittest.TestCase):
    """The derived record-state cache is versioned and rebuilt on doubt."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = str(Path(self._tmp.name) / "index.sqlite")
        self.index = ei.EvidenceIndex(self.path)

    def tearDown(self) -> None:
        self.index.close()

    def _state(self, key: str = SHA, digest: str = SHA2) -> None:
        self.index.put_record_state(
            record_id="evidence/demo/rec.json",
            state_key=key,
            record_digest=digest,
            observed_commit=COMMIT,
            candidate=OTHER,
            inputs_digest=SHA,
            classification="CURRENT",
            result_json='{"path":"evidence/demo/rec.json"}',
        )

    def test_roundtrip_columns_and_counters(self) -> None:
        self._state()
        state = self.index.record_state("evidence/demo/rec.json")
        assert state is not None
        self.assertEqual(state.state_key, SHA)
        self.assertEqual(state.record_digest, SHA2)
        self.assertEqual(state.observed_commit, COMMIT)
        self.assertEqual(state.candidate, OTHER)
        self.assertEqual(state.classification, "CURRENT")
        stats = self.index.stats()
        self.assertEqual(stats["record_states"], 1)
        self.assertEqual(stats["state_writes"], 1)
        self.assertEqual(stats["state_hits"], 1)
        columns = {
            row[1]
            for row in self.index._conn.execute("PRAGMA table_info(record_states)")
        }
        self.assertEqual(
            columns,
            {
                "record_id",
                "state_key",
                "record_digest",
                "observed_commit",
                "candidate",
                "inputs_digest",
                "classification",
                "result_json",
            },
        )

    def test_malformed_row_is_discarded_not_served(self) -> None:
        self._state()
        self.index._conn.execute(
            "UPDATE record_states SET state_key = 'nothex' WHERE record_id = ?",
            ("evidence/demo/rec.json",),
        )
        self.assertIsNone(self.index.record_state("evidence/demo/rec.json"))
        stats = self.index.stats()
        self.assertEqual(stats["state_invalid"], 1)
        self.assertEqual(stats["record_states"], 0)

    def test_state_survives_reopen(self) -> None:
        self._state()
        self.index.close()
        self.index = ei.EvidenceIndex(self.path)
        self.assertIsNotNone(self.index.record_state("evidence/demo/rec.json"))

    def test_record_state_schema_bump_rebuilds_states_only(self) -> None:
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self._state()
        self.index._conn.execute(
            "UPDATE meta SET value = 'record-state/0' "
            "WHERE key = 'record_state_schema'"
        )
        self.index.close()
        self.index = ei.EvidenceIndex(self.path)
        self.assertIsNone(self.index.record_state("evidence/demo/rec.json"))
        self.assertEqual(self.index.stats()["record_states"], 0)
        # The immutable object facts are not derived from the state definition.
        self.assertEqual(self.index.stats()["object_facts"], 1)
        self.assertGreaterEqual(self.index.stats()["state_rebuilds"], 1)

    def test_index_schema_bump_clears_record_states(self) -> None:
        self.index.put(COMMIT, "data.txt", OID, SHA, 7)
        self._state()
        self.index._conn.execute(
            "UPDATE meta SET value = 'evidence-index/0' WHERE key = 'schema_version'"
        )
        self.index.close()
        self.index = ei.EvidenceIndex(self.path)
        self.assertEqual(self.index.stats()["record_states"], 0)
        self.assertEqual(self.index.stats()["object_facts"], 0)
        self.assertGreaterEqual(self.index.stats()["rebuilds"], 1)

    def test_rejects_malformed_state_arguments(self) -> None:
        with self.assertRaises(ei.EvidenceIndexError):
            self.index.put_record_state(
                record_id="",
                state_key=SHA,
                record_digest=SHA2,
                observed_commit=None,
                candidate=None,
                inputs_digest=SHA,
                classification="CURRENT",
                result_json="{}",
            )
        with self.assertRaises(ei.EvidenceIndexError):
            self.index.put_record_state(
                record_id="r",
                state_key="short",
                record_digest=SHA2,
                observed_commit=None,
                candidate=None,
                inputs_digest=SHA,
                classification="CURRENT",
                result_json="{}",
            )


class GitChecks(unittest.TestCase):
    def test_batch_check_reports_oid_size_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data.txt").write_bytes(b"hello\n")
            _git(root, "init", "-q")
            _git(root, "config", "user.email", "test@example.invalid")
            _git(root, "config", "user.name", "test")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "c")
            commit = _git(root, "rev-parse", "HEAD")
            oid = _git(root, "rev-parse", "HEAD:data.txt")
            present = f"{commit}:data.txt"
            absent = f"{commit}:missing.txt"
            checks = ei.batch_object_checks(
                str(root), [present, absent, present]
            )
            self.assertEqual(set(checks), {present, absent})
            check = checks[present]
            assert check is not None
            self.assertEqual(check.oid, oid)
            self.assertEqual(check.object_type, "blob")
            self.assertEqual(check.size, 6)
            self.assertIsNone(checks[absent])

    def test_batch_check_maps_git_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ei.GitCheckError):
                ei.batch_object_checks(tmp, [f"{COMMIT}:data.txt"])


if __name__ == "__main__":
    unittest.main()
