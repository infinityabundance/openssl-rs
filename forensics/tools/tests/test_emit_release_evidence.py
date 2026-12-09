#!/usr/bin/env python3
"""Tests for `forensics/tools/emit_release_evidence.py`.

The emitter's only job is to replace measured fields in two tracked records
without ever asserting a value it did not observe. The properties pinned here
are the ones that make that trustworthy:

* the test-log parser takes the LAST summary, because a full log carries several
  runs and the first is not the measured one;
* the source-tree digest reproduces the canonicalisation independently;
* a ref mismatch, a template-version mismatch and a dirty tree are refusals, not
  silent relabelling;
* a red test run still writes both records (so CI can upload them) and exits 1;
* untouched keys survive, and `status` is never promoted to `RELEASED`.

Run directly or with
`python3 -m unittest forensics.tools.tests.test_emit_release_evidence`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import emit_release_evidence as emit_mod  # noqa: E402

REF = "0123456789abcdef0123456789abcdef01234567"
OTHER_REF = "fedcba9876543210fedcba9876543210fedcba98"

BUILD_TEMPLATE = {
    "receipt": "build-0.0.65",
    "version": "0.0.65",
    "status": "PREPARED",
    "purpose": "marker-purpose",
    "source_identity": {
        "measured_source_commit": "b" * 40,
        "measured_source_tree_digest": "old-tree",
        "build_source_tree_digest": "old-tree",
        "build_source_tree_digest_rule": "RULE TEXT IS A CONTRACT",
        "working_tree_at_build": "old working tree prose",
    },
    "artefacts": {
        "libcrypto.so.3": {"path": "p", "sha256": "old", "size": 1, "note": "n"},
        "libssl.so.3": {"path": "q", "sha256": "old", "size": 2, "note": "m"},
    },
    "measured_candidate": {
        "build_id": "old",
        "source_commit": "b" * 40,
        "source_tree": "old",
        "receipt": "r",
    },
    "non_claims": ["build receipt only"],
}

BASELINE_TEMPLATE = {
    "command": "old command",
    "source_commit": "4d93c937d5f153a1560e9a7d2a3fec9215143508",
    "source_commit_note": "old commit note",
    "measured_utc": "2026-11-28T16:38:44Z",
    "passed": 1,
    "failed": 0,
    "ignored": 0,
    "total": 1,
    "kind": "old-kind",
    "source_tree_unchanged": False,
    "source_tree_unchanged_note": "old tree note",
    "note": "old note",
    "custom_marker": {"keep": True},
    "superseded": {"source_commit": "a" * 40},
}

MULTI_RUN_LOG = """\
running 3 tests
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

running 12 tests
test result: ok. 10 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.02s

running 5 tests
test result: FAILED. 3 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
"""


class FakeCheckout:
    def __init__(self, root: Path, *, version: str = "0.0.65",
                 log_text: str = MULTI_RUN_LOG) -> None:
        self.root = root
        self.repo = root / "repo"
        (self.repo / "src").mkdir(parents=True)
        (self.repo / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
        (self.repo / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        (self.repo / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
        (self.repo / "build.rs").write_text("fn main() {}\n", encoding="utf-8")

        self.release = root / "release"
        self.release.mkdir()
        (self.release / "libcrypto.so.3").write_bytes(b"crypto-bytes")
        (self.release / "libssl.so.3").write_bytes(b"ssl-bytes")

        self.test_log = root / "test.log"
        self.test_log.write_text(log_text, encoding="utf-8")

        self.build_log = root / "build.log"
        self.build_log.write_text("build log\n", encoding="utf-8")

        template_build = dict(BUILD_TEMPLATE)
        template_build["version"] = version
        self.template_build = root / "build-template.json"
        self.template_build.write_text(json.dumps(template_build), encoding="utf-8")
        self.template_baseline = root / "baseline-template.json"
        self.template_baseline.write_text(
            json.dumps(dict(BASELINE_TEMPLATE)), encoding="utf-8")

        self.out = root / "out"

    def args(self, *, ref: str = REF, version: str = "0.0.65",
             allow_dirty: bool = False) -> argparse.Namespace:
        return argparse.Namespace(
            repo_root=str(self.repo),
            ref=ref,
            version=version,
            template_build=str(self.template_build),
            template_baseline=str(self.template_baseline),
            release_dir=str(self.release),
            test_log=str(self.test_log),
            build_log=str(self.build_log),
            libcrypto_path="artifacts/phase2/libcrypto.so.3",
            libssl_path="court/split/libssl.so.3",
            out_dir=str(self.out),
            allow_dirty=allow_dirty,
            force=False,
        )


class EmitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="emit-release-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _patched(self, *, head: str = REF, full_status: str = ""):
        def fake_status(repo_root, pathspec=()):
            return "" if pathspec else full_status

        return mock.patch.multiple(
            emit_mod,
            git_head=mock.Mock(return_value=head),
            git_status=mock.Mock(side_effect=fake_status),
        )

    # (a) parser ---------------------------------------------------------
    def test_parse_test_summary_takes_last_summary(self) -> None:
        self.assertEqual(emit_mod.parse_test_summary(MULTI_RUN_LOG), (3, 2, 0))

    def test_parse_test_summary_refuses_without_a_summary(self) -> None:
        with self.assertRaises(emit_mod.EvidenceError):
            emit_mod.parse_test_summary("running 1 test\nno result line here\n")

    # (b) digest fixture -------------------------------------------------
    def test_source_tree_digest_matches_hand_computed_fixture(self) -> None:
        checkout = FakeCheckout(self.tmp)
        files = ["Cargo.lock", "Cargo.toml", "build.rs", "src/lib.rs"]
        entries = []
        for rel in files:
            p = checkout.repo / rel
            entries.append([rel, p.stat().st_size,
                            hashlib.sha256(p.read_bytes()).hexdigest()])
        entries.sort()
        expected = hashlib.sha256(
            json.dumps(entries, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8")
        ).hexdigest()

        got = emit_mod.source_tree_digest(checkout.repo)
        self.assertEqual(got, {"count": 4, "sha256": expected})

    # (c) ref mismatch ---------------------------------------------------
    def test_ref_mismatch_refuses(self) -> None:
        checkout = FakeCheckout(self.tmp)
        with self._patched(head=OTHER_REF):
            with self.assertRaises(emit_mod.EvidenceError):
                emit_mod.emit(checkout.args(ref=REF))
        self.assertFalse(checkout.out.exists())

    # (d) template version mismatch --------------------------------------
    def test_template_version_mismatch_refuses(self) -> None:
        checkout = FakeCheckout(self.tmp, version="0.0.64")
        with self._patched():
            with self.assertRaises(emit_mod.EvidenceError):
                emit_mod.emit(checkout.args(version="0.0.65"))
        self.assertFalse(checkout.out.exists())

    # dirty tree ---------------------------------------------------------
    def test_dirty_tree_refuses_without_allow_dirty(self) -> None:
        checkout = FakeCheckout(self.tmp)
        with self._patched(full_status=" M unrelated.txt\n"):
            with self.assertRaises(emit_mod.EvidenceError):
                emit_mod.emit(checkout.args())

    def test_dirty_source_tree_refuses_even_with_allow_dirty(self) -> None:
        checkout = FakeCheckout(self.tmp)

        def fake_status(repo_root, pathspec=()):
            return " M src/lib.rs\n" if pathspec else ""

        with mock.patch.multiple(
                emit_mod,
                git_head=mock.Mock(return_value=REF),
                git_status=mock.Mock(side_effect=fake_status)):
            with self.assertRaises(emit_mod.EvidenceError):
                emit_mod.emit(checkout.args(allow_dirty=True))

    # (e) red run still writes -------------------------------------------
    def test_failed_tests_still_write_and_exit_1(self) -> None:
        checkout = FakeCheckout(self.tmp)
        with self._patched():
            rc = emit_mod.emit(checkout.args())
        self.assertEqual(rc, 1)
        self.assertTrue((checkout.out / "build-0.0.65.json").is_file())
        self.assertTrue((checkout.out / "test-baseline.json").is_file())
        baseline = json.loads(
            (checkout.out / "test-baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline["failed"], 2)
        self.assertEqual(baseline["passed"], 3)

    # (f) success preserves untouched keys -------------------------------
    def test_successful_emit_preserves_untouched_keys(self) -> None:
        checkout = FakeCheckout(self.tmp, log_text=(
            "test result: ok. 7 passed; 0 failed; 2 ignored; "
            "0 measured; 0 filtered out; finished in 0.01s\n"))
        with self._patched():
            rc = emit_mod.emit(checkout.args())
        self.assertEqual(rc, 0)

        build = json.loads(
            (checkout.out / "build-0.0.65.json").read_text(encoding="utf-8"))
        baseline = json.loads(
            (checkout.out / "test-baseline.json").read_text(encoding="utf-8"))
        manifest = json.loads(
            (checkout.out / "emit-manifest.json").read_text(encoding="utf-8"))

        # measured fields replaced
        self.assertEqual(build["source_identity"]["measured_source_commit"], REF)
        self.assertEqual(build["source_identity"]["build_head"], REF)
        self.assertTrue(build["source_identity"]["build_ran_at_head"])
        self.assertEqual(build["measured_candidate"]["source_commit"], REF)
        crypto_sha = hashlib.sha256(b"crypto-bytes").hexdigest()
        self.assertEqual(build["measured_candidate"]["build_id"], crypto_sha)
        self.assertRegex(build["measured_candidate"]["build_id"],
                         r"^[0-9a-f]{64}$")
        self.assertEqual(build["measured_candidate"]["receipt"],
                         "emit-manifest.json")
        self.assertEqual(build["artefacts"]["libcrypto.so.3"]["size"], 12)

        # narrative provenance is regenerated from the real inputs
        self.assertIn("regenerated", build["purpose"])

        rule = build["source_identity"]["build_source_tree_digest_rule"]
        self.assertIn(REF[:9], rule)
        self.assertIn("4 files", rule)  # fixture has 4 build-relevant files
        self.assertNotIn("b36977a6", rule)

        derived = "\n".join(build["derived_from"])
        self.assertIn("emit_release_evidence.py", derived)
        self.assertIn(checkout.test_log.name, derived)
        self.assertNotIn("court/build65", derived)
        self.assertNotIn("b36977a6", derived)

        # artefact paths/notes describe the split pair, not the canonical build
        self.assertEqual(build["artefacts"]["libcrypto.so.3"]["path"],
                         "artifacts/phase2/libcrypto.so.3")
        self.assertEqual(build["artefacts"]["libssl.so.3"]["path"],
                         "court/split/libssl.so.3")
        for name in ("libcrypto.so.3", "libssl.so.3"):
            note = build["artefacts"][name]["note"]
            self.assertIn("split pair", note)
            self.assertNotIn("canonical builds", note)

        # untouched values survive; status is not promoted
        self.assertEqual(build["status"], "PREPARED")
        self.assertEqual(build["non_claims"][0], "build receipt only")
        self.assertTrue(any("CANONICAL-SPLIT-LINK" in clause
                            for clause in build["non_claims"]))
        self.assertNotIn("release_commit", build)

        self.assertEqual(baseline["source_commit"], REF)
        self.assertEqual(baseline["custom_marker"], {"keep": True})
        self.assertEqual(baseline["passed"], 7)
        self.assertEqual(baseline["ignored"], 2)
        self.assertEqual(baseline["total"], 9)
        self.assertTrue(baseline["source_tree_unchanged"])
        self.assertEqual(baseline["command"], emit_mod.TEST_COMMAND)
        self.assertEqual(baseline["thread_count"], 4)
        self.assertEqual(
            baseline["superseded"]["source_commit"],
            BASELINE_TEMPLATE["source_commit"])

        # manifest hashes match the files on disk
        self.assertEqual(manifest["artefacts"]["libcrypto.so.3"]["sha256"],
                         crypto_sha)
        for name in ("build-0.0.65.json", "test-baseline.json"):
            actual = hashlib.sha256(
                (checkout.out / name).read_bytes()).hexdigest()
            self.assertEqual(manifest["outputs"][name]["sha256"], actual)


if __name__ == "__main__":
    unittest.main()
