#!/usr/bin/env python3
"""Downstream-corpus identity: default reproduces, explicit measures, missing fails closed.

The Phase-17 driver used to stamp `candidate` from `Cargo.toml` while linking
whatever prefix the build scripts defaulted to. These controls pin the
replacement contract:

* the no-flag (legacy) run is byte-identical apart from the explicitly
  Cargo-derived `candidate`, which is asserted against the current version;
* an explicit `--candidate-prefix` stamps the measured libcrypto SHA-256 and the
  identity-manifest commit (or the labelled git-HEAD fallback);
* a requested-but-missing prefix fails closed instead of silently using the
  frozen prefix.

The real downstream builds need the court container; they are not run here.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
LIB = ROOT / "courts" / "phase17" / "downstream" / "lib"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "downstream_legacy"
SCRIPT = ROOT / "courts" / "phase17" / "downstream" / "run_all.sh"
sys.path.insert(0, str(LIB))

import build_corpus  # noqa: E402
import record  # noqa: E402

PROGRAMS = ["curl", "git", "haproxy", "nginx", "openssh", "python"]


def _dumps(obj: dict) -> str:
    return json.dumps(obj, indent=2, sort_keys=True)


def _run_record(out: Path, logs: Path, *extra: str) -> None:
    with redirect_stdout(StringIO()):
        record.main(["--all", "--logs", str(logs), "--out", str(out), *extra])


def _scratch(prefix: str) -> Path:
    return Path(tempfile.mkdtemp(dir="/var/tmp", prefix=prefix))


class LegacyReproduction(unittest.TestCase):
    """A no-flag run must not change the historical record body."""

    def setUp(self) -> None:
        self.tmp = _scratch("downstream-record-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.out = self.tmp / "out"
        shutil.copytree(FIXTURES / "inputs", self.out)
        self.logs = self.tmp / "logs"
        self.logs.mkdir()

    def test_default_reproduces_record_identity(self) -> None:
        _run_record(self.out, self.logs)
        current = record.candidate_version()
        for p in PROGRAMS:
            path = self.out / p / "result.json"
            actual = json.loads(path.read_text(encoding="utf-8"))
            expected = json.loads(
                (FIXTURES / "expected" / p / "result.json").read_text(encoding="utf-8"))

            self.assertEqual(actual["candidate"], current)
            self.assertNotIn("candidate_libcrypto_sha256", actual)
            self.assertNotIn("candidate_prefix", actual)

            actual.pop("candidate", None)
            expected.pop("candidate", None)
            self.assertEqual(_dumps(actual), _dumps(expected),
                             f"{p}: legacy output drifted from the frozen golden")

            # At the candidate the golden was captured under, the whole file is
            # byte-identical; after a version bump only `candidate` may differ.
            golden_candidate = json.loads(
                (FIXTURES / "expected" / p / "result.json").read_text(encoding="utf-8"))["candidate"]
            if golden_candidate == current:
                self.assertEqual(
                    path.read_bytes(),
                    (FIXTURES / "expected" / p / "result.json").read_bytes(),
                    f"{p}: not byte-identical at the same candidate")

    def test_corpus_default_is_byte_identical(self) -> None:
        committed = ROOT / "forensics" / "atlas" / "downstream-corpus.json"
        scratch = self.tmp / "corpus.json"
        with redirect_stdout(StringIO()):
            build_corpus.main(["--out", str(scratch)])
        self.assertEqual(scratch.read_bytes(), committed.read_bytes())


class MeasuredIdentity(unittest.TestCase):
    """An explicit prefix stamps the measured pair, never Cargo.toml."""

    def setUp(self) -> None:
        self.tmp = _scratch("downstream-measured-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.out = self.tmp / "out"
        shutil.copytree(FIXTURES / "inputs", self.out)
        self.logs = self.tmp / "logs"
        self.logs.mkdir()
        self.prefix = self.tmp / "prefix"
        (self.prefix / "lib").mkdir(parents=True)
        self.libcrypto = self.prefix / "lib" / "libcrypto.so.3"
        self.libcrypto.write_bytes(b"fixture libcrypto pair\n")
        self.digest = hashlib.sha256(self.libcrypto.read_bytes()).hexdigest()

    def _rec(self, program: str = "curl") -> dict:
        return json.loads((self.out / program / "result.json").read_text(encoding="utf-8"))

    def test_explicit_prefix_stamps_digest_and_git_head(self) -> None:
        _run_record(self.out, self.logs, "--candidate-prefix", str(self.prefix))
        rec = self._rec()
        self.assertEqual(rec["candidate"], f"sha256:{self.digest}")
        self.assertEqual(rec["candidate_libcrypto_sha256"], self.digest)
        self.assertEqual(rec["candidate_source_commit"], record.git_head())
        self.assertEqual(rec["candidate_identity_source"], "git-head")
        self.assertEqual(rec["candidate_prefix"], str(self.prefix))
        self.assertNotEqual(rec["candidate"], record.candidate_version())

    def test_identity_manifest_commit_is_used(self) -> None:
        commit = "d6b0c395" + "0" * 32
        (self.prefix / "INSTALL-IDENTITY.json").write_text(
            json.dumps({"frozen_pair": {"source_commit": commit}}), encoding="utf-8")
        _run_record(self.out, self.logs, "--candidate-prefix", str(self.prefix))
        rec = self._rec()
        self.assertEqual(rec["candidate_source_commit"], commit)
        self.assertEqual(rec["candidate_identity_source"], "install-identity")

    def test_missing_prefix_fails_closed(self) -> None:
        missing = self.tmp / "absent"
        with self.assertRaises(SystemExit) as cm:
            _run_record(self.out, self.logs, "--candidate-prefix", str(missing))
        self.assertIn("does not hold lib/libcrypto.so.3", str(cm.exception.code))
        self.assertIn(str(missing), str(cm.exception.code))

    def test_prefix_without_libcrypto_fails_closed(self) -> None:
        empty = self.tmp / "empty"
        empty.mkdir()
        with self.assertRaises(SystemExit) as cm:
            _run_record(self.out, self.logs, "--candidate-prefix", str(empty))
        self.assertIn("does not hold lib/libcrypto.so.3", str(cm.exception.code))


class CorpusIdentity(unittest.TestCase):
    """The aggregate corpus names the pair it measured."""

    def setUp(self) -> None:
        self.tmp = _scratch("downstream-corpus-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.prefix = self.tmp / "prefix"
        (self.prefix / "lib").mkdir(parents=True)
        self.libcrypto = self.prefix / "lib" / "libcrypto.so.3"
        self.libcrypto.write_bytes(b"corpus pair\n")
        self.digest = hashlib.sha256(self.libcrypto.read_bytes()).hexdigest()
        self.repo = self.tmp / "repo"
        down = self.repo / "courts" / "phase17" / "downstream"
        down.mkdir(parents=True)
        for p in PROGRAMS:
            (down / p).mkdir()
            shutil.copyfile(
                ROOT / "courts" / "phase17" / "downstream" / p / "result.json",
                down / p / "result.json")

    def _main(self, out: Path, *extra: str) -> None:
        with mock.patch.object(build_corpus, "repo_root", return_value=self.repo), \
                redirect_stdout(StringIO()):
            build_corpus.main(["--out", str(out), *extra])

    def _record(self, program: str) -> Path:
        return self.repo / "courts" / "phase17" / "downstream" / program / "result.json"

    def test_corpus_records_measured_identity(self) -> None:
        out = self.tmp / "corpus.json"
        self._main(out, "--candidate-prefix", str(self.prefix))
        ident = json.loads(out.read_text(encoding="utf-8"))["candidate_identity"]
        self.assertEqual(ident["prefix"], str(self.prefix))
        self.assertEqual(ident["libcrypto_sha256"], self.digest)
        self.assertEqual(ident["source"], "git-head")
        self.assertEqual(ident["source_commit"], record.git_head())

    def test_corpus_rejects_digest_mismatch(self) -> None:
        rec = json.loads(self._record("curl").read_text(encoding="utf-8"))
        rec["candidate_libcrypto_sha256"] = "0" * 64
        self._record("curl").write_text(json.dumps(rec), encoding="utf-8")
        with self.assertRaises(SystemExit) as cm:
            self._main(self.tmp / "corpus.json", "--candidate-prefix", str(self.prefix))
        self.assertIn("records libcrypto", str(cm.exception.code))

    def test_corpus_rejects_measured_records_without_prefix(self) -> None:
        rec = json.loads(self._record("curl").read_text(encoding="utf-8"))
        rec["candidate_libcrypto_sha256"] = self.digest
        self._record("curl").write_text(json.dumps(rec), encoding="utf-8")
        with self.assertRaises(SystemExit) as cm:
            self._main(self.tmp / "corpus.json")
        self.assertIn("measured candidate identity", str(cm.exception.code))


class DriverArgument(unittest.TestCase):
    """`run_all.sh` refuses a requested prefix that is not an install."""

    def test_missing_explicit_prefix_fails_closed(self) -> None:
        tmp = _scratch("downstream-driver-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        missing = tmp / "absent"
        proc = subprocess.run(
            ["sh", str(SCRIPT), "--candidate-prefix", str(missing)],
            env=dict(os.environ, ROOT=str(tmp)),
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("does not hold lib/libcrypto.so.3", proc.stderr)
        self.assertIn(str(missing), proc.stderr)


if __name__ == "__main__":
    unittest.main()
