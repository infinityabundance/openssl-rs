#!/usr/bin/env python3
"""Synthetic controls for the independent read-set trace comparison.

These tests exercise ``read_set_trace.py`` with hand-built traces and a
hand-built receipt/read set.  No real ``strace`` runs; the point is to show
that each detection is load-bearing:

* an exact trace matches;
* a file opened under a declared root but absent from the read set is
  ``TRACE_UNDECLARED_ROOT`` (the uninstrumented channel);
* a declared input never opened is ``TRACE_NOT_OPENED``;
* a declared dependency the read set lacks, when opened, is
  ``TRACE_MISSING_INPUT``;
* an interpreter/system path is listed as out of scope and does not fail;
* an empty trace is ``TRACE_UNREADABLE``, never a pass;
* write-only opens (the edge-record output) are not mistaken for inputs.

Run by name:

    python3 -m unittest forensics.tools.tests.test_read_set_trace -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import read_set_trace as rst  # noqa: E402

FAKE_ROOT = "0" * 64


class Fixture:
    """A tiny declared-input tree plus a matching receipt/read set."""

    def __init__(self, base: Path):
        self.base = base
        self.paths = {}
        for rel in (
            "artifacts/phase2/install/lib/libcrypto.so.3",
            "consumer/bin/ssh",
            "court/closure/v1-candidate-freeze.json",
            "court/closure/split/libcrypto.so.3.debug",
            "forensics/memory-safety/campaign/safe-c33/state.json",
            "forensics/memory-safety/campaign/safe-c33/CAMPAIGN-STATUS.json",
            "court/tmp/v4-consumer-closure/edge-records.abc.jsonl",
        ):
            path = base / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(rel.encode())
            self.paths[rel] = path
        self.inputs = [
            self.paths["artifacts/phase2/install/lib/libcrypto.so.3"],
            self.paths["consumer/bin/ssh"],
            self.paths["court/closure/v1-candidate-freeze.json"],
            self.paths["court/closure/split/libcrypto.so.3.debug"],
            self.paths["forensics/memory-safety/campaign/safe-c33/state.json"],
            self.paths[
                "forensics/memory-safety/campaign/safe-c33/CAMPAIGN-STATUS.json"],
        ]
        self.read_set = {
            "schema": "openssl-rs/campaign/safe-c33/"
                      "analysis-read-set-files/v1",
            "root": FAKE_ROOT,
            "inputs": [
                {"path": str(p), "size": p.stat().st_size, "sha256": "a" * 64}
                for p in self.inputs
            ],
            "expected": [str(p) for p in self.inputs],
            "missing": [],
            "extra": [],
            "read_set_complete": True,
        }
        self.receipt = {
            "schema": "openssl-rs/campaign/safe-c33/consumer-closure/v2",
            "artifact_identity": {"path": "consumer/bin/ssh"},
            "candidate_identity": {
                "install_prefix": "artifacts/phase2/install",
                "debug_file": {
                    "path": "court/closure/split/libcrypto.so.3.debug"},
            },
            "source_identity": {
                "inventory_path": "court/closure/v1-candidate-freeze.json"},
            "edge_provenance": {
                "records_path":
                    "court/tmp/v4-consumer-closure/edge-records.abc.jsonl"},
            "precision": {"analysis_read_set": {"read_set": self.read_set}},
        }
        self.receipt_path = base / "closure.json"
        self.receipt_path.write_text(json.dumps(self.receipt, indent=2))
        self.trace_path = base / "trace.log"

    def write_trace(self, lines):
        self.trace_path.write_text("\n".join(lines) + "\n")

    def trace_lines(self):
        return [str(p) for p in self.inputs]

    def main(self, *extra):
        return rst.main([
            "--receipt", str(self.receipt_path),
            "--trace", str(self.trace_path),
            "--repo", str(self.base),
            *extra,
        ])

    def run(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.main(*extra)
        try:
            report = json.loads(out.getvalue())
        except json.JSONDecodeError:
            report = None
        return code, report, out.getvalue(), err.getvalue()


class ReadSetTraceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fx = Fixture(Path(self.tmp).resolve())

    # -- controls -------------------------------------------------------- #
    def test_exact_match(self):
        self.fx.write_trace(self.fx.trace_lines())
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertTrue(report["traced"])
        self.assertEqual(report["counts"]["declared_inputs"],
                         len(self.fx.inputs))
        self.assertEqual(report["counts"]["matched"], len(self.fx.inputs))
        self.assertEqual(report["undeclared_root"], [])

    def test_undeclared_file_under_input_root_fails(self):
        extra = self.fx.base / "artifacts/phase2/install/lib/libextra.so"
        extra.write_bytes(b"not in the read set")
        self.fx.write_trace(self.fx.trace_lines() + [str(extra)])
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNDECLARED_ROOT])
        self.assertEqual(report["status"], rst.STATUS_UNDECLARED_ROOT)
        self.assertTrue(report["traced"])
        self.assertEqual([row["path"] for row in report["undeclared_root"]],
                         [str(extra)])
        self.assertEqual(report["undeclared_root"][0]["root"],
                         "candidate_prefix")

    def test_declared_input_never_opened_fails(self):
        lines = self.fx.trace_lines()
        omitted = str(self.fx.paths[
            "forensics/memory-safety/campaign/safe-c33/state.json"])
        self.fx.write_trace([line for line in lines if line != omitted])
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_NOT_OPENED])
        self.assertEqual(report["status"], rst.STATUS_NOT_OPENED)
        self.assertEqual([row["path"] for row in report["not_opened"]],
                         [omitted])

    def test_declared_dependency_missing_from_read_set_fails(self):
        # ``expected`` declares a dependency the recorded ``inputs`` lacks.
        expected_only = self.fx.base / "artifacts/phase2/install/lib/libssl.so.3"
        expected_only.write_bytes(b"expected but never recorded")
        self.fx.read_set["expected"].append(str(expected_only))
        self.fx.receipt_path.write_text(json.dumps(self.fx.receipt, indent=2))
        self.fx.write_trace(self.fx.trace_lines() + [str(expected_only)])
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_MISSING_INPUT])
        self.assertEqual(report["status"], rst.STATUS_MISSING_INPUT)
        self.assertEqual([row["path"] for row in report["missing_input"]],
                         [str(expected_only)])
        self.assertEqual(report["missing_input"][0]["source"], "expected")

    def test_system_path_is_listed_not_failed(self):
        system = "/usr/lib/python3.12/os.py"
        self.fx.write_trace(self.fx.trace_lines() + [system])
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        reasons = {row["path"]: row["reason"]
                   for row in report["out_of_scope"]}
        self.assertEqual(reasons.get(system), "interpreter")

    def test_outside_roots_path_is_listed_not_failed(self):
        outside = "/var/tmp/somewhere-else/scratch.bin"
        self.fx.write_trace(self.fx.trace_lines() + [outside])
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        reasons = {row["path"]: row["reason"]
                   for row in report["out_of_scope"]}
        self.assertEqual(reasons.get(outside), "outside-declared-roots")

    def test_empty_trace_is_unreadable(self):
        self.fx.write_trace([])
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNREADABLE])
        self.assertEqual(report["status"], rst.STATUS_UNREADABLE)
        self.assertFalse(report["traced"])

    def test_absent_trace_file_is_unreadable(self):
        with contextlib.redirect_stdout(io.StringIO()):
            code = rst.main([
                "--receipt", str(self.fx.receipt_path),
                "--trace", str(self.fx.base / "no-such-trace"),
                "--repo", str(self.fx.base),
            ])
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNREADABLE])

    # -- trace format controls ------------------------------------------ #
    def test_strace_lines_parse(self):
        lines = []
        for index, path in enumerate(self.fx.inputs):
            lines.append(
                f'1234  openat(AT_FDCWD, "{path}", '
                f"O_RDONLY|O_CLOEXEC) = {index + 3}")
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertEqual(report["counts"]["matched"], len(self.fx.inputs))
        self.assertIn("openat", report["syscalls_observed"])

    def test_symlink_is_resolved_to_its_target(self):
        link = self.fx.base / "consumer/bin/alias"
        os.symlink(self.fx.paths["consumer/bin/ssh"], link)
        self.fx.write_trace(self.fx.trace_lines() + [str(link)])
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertIn(str(self.fx.paths["consumer/bin/ssh"]),
                      report["matched"])

    def test_dirfd_relative_openat(self):
        library_dir = self.fx.paths[
            "artifacts/phase2/install/lib/libcrypto.so.3"].parent
        lines = self.fx.trace_lines() + [
            f'openat(3<{library_dir}>, "libcrypto.so.3", O_RDONLY) = 4']
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertIn(str(self.fx.paths[
            "artifacts/phase2/install/lib/libcrypto.so.3"]),
            report["matched"])

    def test_write_only_output_is_not_an_input(self):
        edge = self.fx.paths[
            "court/tmp/v4-consumer-closure/edge-records.abc.jsonl"]
        lines = self.fx.trace_lines() + [
            f'openat(AT_FDCWD, "{edge}", '
            f"O_WRONLY|O_CREAT|O_TRUNC, 0644) = 7"]
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertIn(str(edge), report["write_only_skipped"])
        self.assertEqual(report["missing_input"], [])

    # -- annotation controls -------------------------------------------- #
    def test_annotation_marks_traced_and_keeps_root(self):
        self.fx.write_trace(self.fx.trace_lines())
        code, _, _, _ = self.fx.run("--annotate-receipt")
        self.assertEqual(code, 0)
        document = json.loads(self.fx.receipt_path.read_text())
        read_set = document["precision"]["analysis_read_set"]["read_set"]
        self.assertIs(read_set["traced"], True)
        self.assertEqual(read_set["trace"]["status"], rst.STATUS_MATCHES)
        self.assertEqual(read_set["root"], FAKE_ROOT)
        self.assertEqual(len(read_set["inputs"]), len(self.fx.inputs))

    def test_not_run_annotates_false(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rst.main([
                "--receipt", str(self.fx.receipt_path),
                "--not-run", "--reason", "strace absent",
                "--annotate-receipt",
            ])
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_NOT_RUN])
        document = json.loads(self.fx.receipt_path.read_text())
        read_set = document["precision"]["analysis_read_set"]["read_set"]
        self.assertIs(read_set["traced"], False)
        self.assertEqual(read_set["trace"]["status"], rst.STATUS_NOT_RUN)

    # -- read-set-only mode --------------------------------------------- #
    def test_read_set_only_with_explicit_root(self):
        read_set_path = self.fx.base / "read-set.json"
        read_set_path.write_text(json.dumps(self.fx.read_set))
        extra = self.fx.base / "artifacts/phase2/install/lib/libextra.so"
        extra.write_bytes(b"undeclared")
        self.fx.write_trace(self.fx.trace_lines() + [str(extra)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = rst.main([
                "--read-set", str(read_set_path),
                "--trace", str(self.fx.trace_path),
                "--repo", str(self.fx.base),
                "--root", str(self.fx.base / "artifacts/phase2/install"),
            ])
        report = json.loads(out.getvalue())
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNDECLARED_ROOT])
        self.assertEqual(report["status"], rst.STATUS_UNDECLARED_ROOT)

    # -- result-aware controls ------------------------------------------ #
    def _openat_success(self, path, flags="O_RDONLY|O_CLOEXEC"):
        return f'openat(AT_FDCWD, "{path}", {flags}) = 3'

    def test_failed_attempt_under_declared_root_does_not_fail(self):
        hwcaps = (self.fx.base
                  / "artifacts/phase2/install/lib/glibc-hwcaps/x86-64-v3"
                  / "libcrypto.so.3")
        denied = self.fx.base / "artifacts/phase2/install/lib/libdenied.so"
        lines = [self._openat_success(path) for path in self.fx.inputs]
        lines.append(
            f'openat(AT_FDCWD, "{hwcaps}", O_RDONLY|O_CLOEXEC) = -1 ENOENT '
            f"(No such file or directory)")
        lines.append(
            f'openat(AT_FDCWD, "{denied}", O_RDONLY|O_CLOEXEC) = -1 EACCES '
            f"(Permission denied)")
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertTrue(report["result_known"])
        self.assertEqual([row["path"] for row in report["failed_attempts"]],
                         sorted([str(hwcaps), str(denied)]))
        self.assertEqual({row["errno"] for row in report["failed_attempts"]},
                         {"ENOENT", "EACCES"})
        self.assertEqual(report["undeclared_root"], [])
        self.assertEqual(report["counts"]["failed_attempts"], 2)

    def test_successful_undeclared_regular_file_still_fails(self):
        extra = self.fx.base / "artifacts/phase2/install/lib/libextra.so"
        extra.write_bytes(b"undeclared but opened")
        lines = [self._openat_success(path) for path in self.fx.inputs]
        lines.append(self._openat_success(extra))
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNDECLARED_ROOT])
        self.assertEqual(report["status"], rst.STATUS_UNDECLARED_ROOT)
        self.assertEqual([row["path"] for row in report["undeclared_root"]],
                         [str(extra)])
        self.assertTrue(report["undeclared_root"][0]["result_known"])

    def test_successful_directory_open_is_listed_not_failed(self):
        directory = (self.fx.base
                     / "artifacts/phase2/install/include/openssl")
        directory.mkdir(parents=True)
        lines = [self._openat_success(path) for path in self.fx.inputs]
        lines.append(self._openat_success(
            directory, "O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY"))
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertEqual([row["path"] for row in report["directory_probe"]],
                         [str(directory)])
        self.assertEqual(report["directory_probe"][0]["root"],
                         "candidate_prefix")
        self.assertEqual(report["undeclared_root"], [])
        self.assertEqual(report["counts"]["directory_probe"], 1)

    def test_directory_flag_alone_marks_a_probe_when_path_is_absent(self):
        # The retained /work trace cannot be stat'd; O_DIRECTORY is the signal.
        gone = self.fx.base / "artifacts/phase2/install/include/openssl"
        lines = [self._openat_success(path) for path in self.fx.inputs]
        lines.append(self._openat_success(
            gone, "O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY"))
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertEqual([row["path"] for row in report["directory_probe"]],
                         [str(gone)])
        self.assertEqual(report["undeclared_root"], [])

    def test_declared_input_opened_successfully_matches(self):
        lines = [self._openat_success(path) for path in self.fx.inputs]
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertTrue(report["result_known"])
        self.assertEqual(report["counts"]["matched"], len(self.fx.inputs))
        self.assertEqual(report["counts"]["failed_attempts"], 0)
        self.assertEqual(report["counts"]["directory_probe"], 0)

    def test_audit_hook_undeclared_attempt_still_fails(self):
        extra = self.fx.base / "artifacts/phase2/install/lib/libextra.so"
        extra.write_bytes(b"undeclared and result unknown")
        lines = [
            "# trace_kind=python-audit-hook "
            'interpreter=CPython-3.12.3 argv=[]']
        lines += [f'open("{path}", O_RDONLY) = 0' for path in self.fx.inputs]
        lines.append(f'open("{extra}", O_RDONLY) = 0')
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNDECLARED_ROOT])
        self.assertEqual(report["status"], rst.STATUS_UNDECLARED_ROOT)
        # The synthetic = 0 is not a result: the channel is attempt-only.
        self.assertFalse(report["result_known"])
        self.assertEqual([row["path"] for row in report["undeclared_root"]],
                         [str(extra)])
        self.assertFalse(report["undeclared_root"][0]["result_known"])
        # A declared input that is merely attempted still matches.
        self.assertEqual(report["counts"]["matched"], len(self.fx.inputs))


class DeclarationHasherControls(unittest.TestCase):
    """A declaration must not make an input appear observed.

    The recorder hashes each declared input it was not handed a digest for and
    records those opens in ``hasher_opens``.  The comparison subtracts them, so:

    * a declared input whose only traced open is the hasher's is not matched
      (over-declaration is detected, ``TRACE_NOT_OPENED`` + ``declaration_hasher``);
    * a declared input the analysis also opens is matched;
    * an undeclared analysis open still fails, even alongside a hashed input;
    * a malformed ``hasher_opens`` row naming a non-declared path cannot mask
      that undeclared read.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fx = Fixture(Path(self.tmp).resolve())

    def _mark_hasher(self, paths):
        self.fx.read_set["hasher_opens"] = [
            {"path": str(path), "opens": 1} for path in paths]
        self.fx.receipt_path.write_text(json.dumps(self.fx.receipt, indent=2))

    def test_declared_input_opened_only_by_the_hasher_is_not_matched(self):
        target = self.fx.inputs[0]
        self._mark_hasher([target])
        # Each declared input is observed once; for ``target`` that single open
        # is the recorder's declaration hashing open, not an analysis read.
        self.fx.write_trace(self.fx.trace_lines())
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_NOT_OPENED])
        self.assertEqual(report["status"], rst.STATUS_NOT_OPENED)
        self.assertNotIn(str(target), report["matched"])
        self.assertEqual([row["path"] for row in report["not_opened"]],
                         [str(target)])
        self.assertEqual(
            [row["path"] for row in report["declaration_hasher"]],
            [str(target)])
        self.assertEqual(report["declaration_hasher"][0]["hasher_opens"], 1)
        # The remaining declared inputs are genuinely matched.
        self.assertEqual(report["counts"]["matched"], len(self.fx.inputs) - 1)

    def test_declared_input_genuinely_read_by_the_analysis_is_matched(self):
        target = self.fx.inputs[0]
        self._mark_hasher([target])
        lines = self.fx.trace_lines()
        lines.append(str(target))  # the analysis read the file too
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, 0, report)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertIn(str(target), report["matched"])
        self.assertEqual(report["declaration_hasher"], [])
        self.assertEqual(report["counts"]["matched"], len(self.fx.inputs))

    def test_undeclared_analysis_read_still_fails_with_hasher_subtraction(self):
        target = self.fx.inputs[0]
        self._mark_hasher([target])
        extra = self.fx.base / "artifacts/phase2/install/lib/libextra.so"
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_bytes(b"undeclared")
        lines = self.fx.trace_lines()
        lines.append(str(target))  # genuine analysis read of the hashed input
        lines.append(str(extra))   # undeclared analysis read
        self.fx.write_trace(lines)
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNDECLARED_ROOT])
        self.assertEqual(report["status"], rst.STATUS_UNDECLARED_ROOT)
        self.assertEqual([row["path"] for row in report["undeclared_root"]],
                         [str(extra)])
        self.assertIn(str(target), report["matched"])

    def test_malformed_hasher_row_cannot_mask_an_undeclared_read(self):
        extra = self.fx.base / "artifacts/phase2/install/lib/libextra.so"
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_bytes(b"undeclared")
        # A hasher_opens row names a path that is not a declared input.
        # Subtraction is restricted to declared inputs, so this cannot hide it.
        self.fx.read_set["hasher_opens"] = [{"path": str(extra), "opens": 1}]
        self.fx.receipt_path.write_text(json.dumps(self.fx.receipt, indent=2))
        self.fx.write_trace(self.fx.trace_lines() + [str(extra)])
        code, report, _, _ = self.fx.run()
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNDECLARED_ROOT])
        self.assertEqual([row["path"] for row in report["undeclared_root"]],
                         [str(extra)])


class InstalledHeaderTraceControls(unittest.TestCase):
    """Declared install headers are matched, and the trace stays a check.

    The read set is built with ``consumer_closure``'s independent enumeration
    of ``include/openssl/*.h`` (the directory its layout/ABI witnesses read);
    the trace is fed separately.  A header the read set declares matches; a
    non-header under the candidate prefix that no declaration names is still
    ``TRACE_UNDECLARED_ROOT``; an absent include tree refuses.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.install = self.tmp / "artifacts/phase2/install"
        self.hdr = self.install / "include" / "openssl"
        self.hdr.mkdir(parents=True)
        self._write_headers(["a.h", "b.h"])

    def _write_headers(self, names):
        for name in names:
            (self.hdr / name).write_text(f"/* {name} */\n")

    def _receipt(self):
        return {"candidate_identity": {
            "install_prefix": "artifacts/phase2/install"}}

    def _declared_read_set(self):
        import consumer_closure as cc
        recorder = cc.ReadSetRecorder()
        headers = cc.declare_install_headers(self.install, recorder)
        return headers, cc.read_set_summary(recorder, headers)

    def _run(self, lines, read_set):
        trace = self.tmp / "trace.log"
        trace.write_text("\n".join(str(line) for line in lines) + "\n")
        events = rst.parse_trace_text(trace.read_text(), cwd=str(self.tmp))
        return rst.evaluate(events, read_set, receipt=self._receipt(),
                            repo=self.tmp)

    @staticmethod
    def _traced_opens(headers, per_file=2):
        """One line per copy of each header the trace observed.

        ``per_file=2`` models the real run: the recorder hashes each declared
        header once (its declaration-hashing open) and the analysis reads each
        header once (the ``_header_texts`` glob).  ``per_file=1`` models a
        header the analysis never read -- only the hasher touched it.
        """
        return [str(header) for header in headers
                for _ in range(per_file)]

    def test_the_include_tree_is_declared_and_the_trace_matches(self):
        headers, read_set = self._declared_read_set()
        # The read set records the recorder's hashing opens; the analysis also
        # reads each header, so the trace observes two opens per header.
        self.assertEqual(len(read_set["hasher_opens"]), len(headers))
        self.assertEqual({row["path"] for row in read_set["hasher_opens"]},
                         {str(h) for h in headers})
        self.assertTrue(all(row["opens"] == 1
                            for row in read_set["hasher_opens"]))
        report = self._run(self._traced_opens(headers), read_set)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertEqual(report["counts"]["matched"], len(headers))
        self.assertEqual(report["counts"]["declaration_hasher"], 0)
        self.assertEqual(report["counts"]["undeclared_root"], 0)
        self.assertEqual(report["counts"]["not_opened"], 0)

    def test_a_new_header_is_declared_and_the_trace_matches(self):
        self._write_headers(["c.h"])
        headers, read_set = self._declared_read_set()
        self.assertIn(self.hdr / "c.h", headers)
        report = self._run(self._traced_opens(headers), read_set)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertEqual(report["counts"]["matched"], len(headers))

    def test_a_declared_header_the_analysis_never_reads_is_not_matched(self):
        # Only the declaration hasher opens each header (once); the analysis
        # never reads it.  The subtraction must leave no analysis open, so the
        # declaration cannot self-fulfil and over-declaration is detected.
        headers, read_set = self._declared_read_set()
        report = self._run(self._traced_opens(headers, per_file=1), read_set)
        self.assertEqual(report["status"], rst.STATUS_NOT_OPENED)
        self.assertEqual(report["counts"]["matched"], 0)
        self.assertEqual(report["counts"]["not_opened"], len(headers))
        self.assertEqual(report["counts"]["declaration_hasher"], len(headers))
        self.assertEqual(
            [row["path"] for row in report["declaration_hasher"]],
            sorted(str(h) for h in headers))

    def test_an_undeclared_non_header_under_the_prefix_still_fails(self):
        headers, read_set = self._declared_read_set()
        extra = self.install / "lib" / "libextra.so"
        extra.parent.mkdir(parents=True)
        extra.write_bytes(b"undeclared")
        report = self._run([*self._traced_opens(headers), extra], read_set)
        self.assertEqual(report["status"], rst.STATUS_UNDECLARED_ROOT)
        self.assertEqual([row["path"] for row in report["undeclared_root"]],
                         [str(extra)])
        self.assertEqual(report["undeclared_root"][0]["root"],
                         "candidate_prefix")

    def test_an_absent_include_tree_refuses(self):
        import consumer_closure as cc
        with tempfile.TemporaryDirectory() as tmp:
            install = Path(tmp) / "install"
            (install / "lib").mkdir(parents=True)
            with self.assertRaises(cc.ReadSetDeclarationRefusal) as ctx:
                cc.install_header_inputs(install)
            self.assertEqual(ctx.exception.code, "INSTALL_HEADERS_ABSENT")


if __name__ == "__main__":
    unittest.main()
