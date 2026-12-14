#!/usr/bin/env python3
"""Controls for the interpreter-level (audit hook) trace channel.

``audit_trace_runner.py`` is the fallback witness used when ``strace`` is
absent.  These tests run it in a subprocess (an audit hook cannot be removed
once installed, so in-process execution would poison the test runner) against
a synthetic analysis and then feed the resulting trace to
``read_set_trace.py``, whose scope rules are unchanged:

* the synthetic analysis opens a declared input and an undeclared file under
  a declared input root -- the latter must be ``TRACE_UNDECLARED_ROOT``;
* the header records ``trace_kind=python-audit-hook``, the interpreter and
  the forwarded argv, and the parser surfaces ``trace_kind``;
* the runner propagates the analysis's exit code;
* a non-``SystemExit`` exception is not swallowed;
* a write-only output under a declared root is still skipped (the flags are
  load-bearing);
* an unwritable trace is refused before the analysis runs.

Run by name:

    python3 -m unittest forensics.tools.tests.test_audit_trace_runner -v
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import audit_trace_runner as atr  # noqa: E402
import read_set_trace as rst  # noqa: E402

RUNNER = TOOLS / "audit_trace_runner.py"


class AuditTraceRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="audit-trace-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "input-root"
        self.root.mkdir()
        self.declared = self.root / "declared.txt"
        self.declared.write_bytes(b"declared input\n")
        self.undeclared = self.root / "undeclared.txt"
        self.undeclared.write_bytes(b"undeclared input\n")
        self.trace = self.tmp / "trace.raw"

    # -- helpers --------------------------------------------------------- #
    def write_script(self, name, body):
        path = self.tmp / name
        path.write_text(body)
        return path

    def run_runner(self, script, args=(), trace=None):
        trace = Path(trace) if trace is not None else self.trace
        cmd = [sys.executable, str(RUNNER), "--trace", str(trace), str(script)]
        cmd.extend(str(arg) for arg in args)
        return subprocess.run(cmd, cwd=str(self.tmp), capture_output=True,
                              text=True)

    def read_set(self, inputs):
        return {
            "schema": rst.READ_SET_SCHEMA,
            "inputs": [
                {"path": str(path), "size": path.stat().st_size,
                 "sha256": "a" * 64}
                for path in inputs
            ],
            "expected": [str(path) for path in inputs],
            "read_set_complete": True,
        }

    def compare(self, read_set):
        read_set_path = self.tmp / "read-set.json"
        read_set_path.write_text(json.dumps(read_set))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = rst.main([
                "--read-set", str(read_set_path),
                "--trace", str(self.trace),
                "--repo", str(self.tmp),
                "--root", str(self.root),
            ])
        return code, json.loads(out.getvalue())

    # -- controls -------------------------------------------------------- #
    def test_declared_and_undeclared_under_root(self):
        script = self.write_script(
            "analysis.py",
            "import sys\n"
            "open(sys.argv[1], 'rb').read()\n"
            "open(sys.argv[2], 'rb').read()\n",
        )
        result = self.run_runner(script, [self.declared, self.undeclared])
        self.assertEqual(result.returncode, 0, result.stderr)

        text = self.trace.read_text()
        header = rst.parse_trace_header(text)
        self.assertEqual(header["trace_kind"], "python-audit-hook")
        self.assertIn("interpreter", header)
        self.assertEqual(header["argv"],
                         [str(script), str(self.declared),
                          str(self.undeclared)])
        # The witness file is opened before the hook is installed.
        self.assertNotIn(str(self.trace), text)
        self.assertIn(str(self.declared), text)
        self.assertIn(str(self.undeclared), text)

        code, report = self.compare(self.read_set([self.declared]))
        self.assertEqual(code, rst.EXIT_CODES[rst.STATUS_UNDECLARED_ROOT])
        self.assertEqual(report["status"], rst.STATUS_UNDECLARED_ROOT)
        self.assertTrue(report["traced"])
        self.assertEqual(report["trace_kind"], "python-audit-hook")
        self.assertEqual([row["path"] for row in report["undeclared_root"]],
                         [str(self.undeclared)])
        self.assertEqual(report["undeclared_root"][0]["root"], "explicit")

    def test_header_parser_reads_trace_kind_interpreter_and_argv(self):
        text = (
            "# trace_kind=python-audit-hook interpreter=CPython-3.12.3 "
            'argv=["a b", "c"]\n'
            'open("/x/y", O_RDONLY) = 0\n'
        )
        header = rst.parse_trace_header(text)
        self.assertEqual(header["trace_kind"], "python-audit-hook")
        self.assertEqual(header["interpreter"], "CPython-3.12.3")
        self.assertEqual(header["argv"], ["a b", "c"])
        events = rst.parse_trace_text(text, cwd="/")
        self.assertEqual([event["path"] for event in events], ["/x/y"])

    def test_runner_propagates_inner_exit_code(self):
        script = self.write_script("exit7.py", "import sys\nsys.exit(7)\n")
        result = self.run_runner(script)
        self.assertEqual(result.returncode, 7, result.stderr)

    def test_non_system_exit_exception_is_not_swallowed(self):
        script = self.write_script(
            "boom.py", "raise RuntimeError('boom')\n")
        result = self.run_runner(script)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RuntimeError", result.stderr)

    def test_write_only_output_under_root_is_skipped(self):
        output = self.root / "output.bin"
        script = self.write_script(
            "writer.py",
            "import sys\n"
            "open(sys.argv[1], 'rb').read()\n"
            "open(sys.argv[2], 'w').write('written')\n",
        )
        result = self.run_runner(script, [self.declared, output])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("O_WRONLY", self.trace.read_text())

        code, report = self.compare(self.read_set([self.declared]))
        self.assertEqual(code, 0, report)
        self.assertEqual(report["status"], rst.STATUS_MATCHES)
        self.assertIn(str(output), report["write_only_skipped"])
        self.assertEqual(report["undeclared_root"], [])

    def test_unwritable_trace_is_refused_before_analysis(self):
        marker = self.tmp / "ran.marker"
        script = self.write_script(
            "marker.py",
            f"open({str(marker)!r}, 'w').write('ran')\n",
        )
        result = self.run_runner(script, trace=self.tmp)
        self.assertEqual(result.returncode, atr.EXIT_TRACE_UNWRITABLE)
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
