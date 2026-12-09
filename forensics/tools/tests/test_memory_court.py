#!/usr/bin/env python3
"""Synthetic suite for ``memory_court.py`` (no systemd required).

The court is unit-tested through a mock runner: argument construction, sentinel
parsing, metric extraction and the cold/warm record shape are all exercised
without starting a cgroup.  One subprocess check covers the in-scope probe.

Run by name: ``python3 -m unittest forensics.tools.tests.test_memory_court -v``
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

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import memory_court as mc  # noqa: E402

PROBE = {
    "probe": True,
    "exit_code": 0,
    "elapsed_s": 1.25,
    "peak_rss_bytes": 123456,
    "cgroup_peak_bytes": 654321,
    "cgroup_path": "/sys/fs/cgroup/example.scope",
    "oom_events": {"oom": 0, "oom_kill": 0},
}

TARGET_OUTPUT = "\n".join(
    [
        "incremental index: blobs hashed=3 hits=4 misses=2 facts=3 errors=0",
        "incremental merkle: root=" + "a" * 64 + " leaves=3 domain=evidence-index/1",
        "incremental plan: changed_objects=2 affected_records=1 "
        "unaffected_records=0 skipped=0 (report-only)",
        "classifications: CURRENT=2, DRIFTED=0",
    ]
)


class CapParsing(unittest.TestCase):
    def test_suffixes_and_bytes(self) -> None:
        self.assertEqual(mc.parse_cap("4G"), 4 * 1024**3)
        self.assertEqual(mc.parse_cap("4096M"), 4 * 1024**3)
        self.assertEqual(mc.parse_cap("4GiB"), 4 * 1024**3)
        self.assertEqual(mc.parse_cap("2048K"), 2 * 1024**2)
        self.assertEqual(mc.parse_cap("1073741824"), 1024**3)

    def test_rejects_malformed_and_zero(self) -> None:
        for bad in ("", "0G", "abc", "-4G", "4X"):
            with self.assertRaises(mc.MemoryCourtError):
                mc.parse_cap(bad)


class CommandConstruction(unittest.TestCase):
    def test_scope_cap_and_probe_prefix(self) -> None:
        command = mc.build_systemd_command(
            ["/bin/true", "--flag"],
            4 * 1024**3,
            probe_python="/usr/bin/python3",
            probe_script="/tools/memory_court.py",
        )
        self.assertEqual(command[0], "systemd-run")
        self.assertIn("--user", command)
        self.assertIn("--scope", command)
        self.assertIn("MemoryMax=4294967296", command)
        self.assertIn("MemorySwapMax=0", command)
        self.assertIn("--", command)
        tail = command[command.index("--") + 1:]
        self.assertEqual(tail[:2], ["/usr/bin/python3", "/tools/memory_court.py"])
        self.assertEqual(tail[2:4], ["--probe", "--"])
        self.assertEqual(tail[4:], ["/bin/true", "--flag"])


class ProbeParsing(unittest.TestCase):
    def test_last_sentinel_wins(self) -> None:
        stdout = (
            "ordinary target line\n"
            + mc.SENTINEL
            + json.dumps({"n": 1})
            + "\n"
            + mc.SENTINEL
            + json.dumps(PROBE)
            + "\n"
        )
        self.assertEqual(mc.parse_probe_sentinel(stdout), PROBE)

    def test_absent_and_malformed(self) -> None:
        self.assertIsNone(mc.parse_probe_sentinel("no payload here\n"))
        with self.assertRaises(mc.MemoryCourtError):
            mc.parse_probe_sentinel(mc.SENTINEL + "{not json}\n")

    def test_metrics_and_cache_hit_rate(self) -> None:
        metrics = mc.extract_metrics(TARGET_OUTPUT)
        self.assertEqual(metrics["blobs_hashed"], 3)
        self.assertEqual(metrics["index_hits"], 4)
        self.assertEqual(metrics["index_misses"], 2)
        self.assertEqual(metrics["changed_objects"], 2)
        self.assertEqual(metrics["skipped_records"], 0)
        self.assertEqual(metrics["cache_hit_rate"], 0.6667)
        self.assertIn("CURRENT=2", metrics["classifications"])
        self.assertEqual(metrics["merkle_root"], "a" * 64)


class CourtRuns(unittest.TestCase):
    def _runner(self, stdout: str):
        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(command, 0, stdout, "")

        return runner

    def test_run_once_merges_probe_and_metrics(self) -> None:
        stdout = TARGET_OUTPUT + "\n" + mc.SENTINEL + json.dumps(PROBE) + "\n"
        with contextlib.redirect_stderr(io.StringIO()):
            result = mc.run_once(
                ["/bin/true"],
                cap_bytes=4 * 1024**3,
                label="cold",
                runner=self._runner(stdout),
                systemd_run="systemd-run",
            )
        self.assertEqual(result["schema"], mc.SCHEMA)
        self.assertEqual(result["label"], "cold")
        self.assertEqual(result["outer_returncode"], 0)
        self.assertEqual(result["peak_rss_bytes"], 123456)
        self.assertEqual(result["cgroup_peak_bytes"], 654321)
        self.assertEqual(result["elapsed_s"], 1.25)
        self.assertEqual(result["metrics"]["blobs_hashed"], 3)
        self.assertEqual(result["command"], ["/bin/true"])

    def test_missing_sentinel_is_an_error(self) -> None:
        with self.assertRaises(mc.MemoryCourtError):
            mc.run_once(
                ["/bin/true"],
                cap_bytes=1024**3,
                runner=self._runner("only target output\n"),
            )

    def test_cold_warm_reuses_the_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "facts.sqlite"
            artifact.write_bytes(b"")
            calls = []

            def runner(command, **_kwargs):
                calls.append(command)
                if len(calls) == 1:
                    artifact.write_bytes(b"x" * 10)
                stdout = mc.SENTINEL + json.dumps(PROBE) + "\n"
                return subprocess.CompletedProcess(command, 0, stdout, "")

            payload = mc.run_cold_warm(
                ["/bin/true"],
                cap_bytes=2 * 1024**3,
                artifact=str(artifact),
                runner=runner,
            )
            self.assertEqual(payload["schema"], mc.SCHEMA)
            self.assertEqual([r["label"] for r in payload["runs"]], ["cold", "warm"])
            cold, warm = payload["runs"]
            self.assertEqual(cold["artifact_bytes_before"], 0)
            self.assertEqual(cold["artifact_bytes_after"], 10)
            self.assertEqual(warm["artifact_bytes_before"], 10)
            self.assertEqual(warm["artifact_bytes_after"], 10)


class ProbePath(unittest.TestCase):
    def test_probe_reports_exit_status_and_json(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(TOOLS / "memory_court.py"),
                "--probe",
                "--",
                sys.executable,
                "-c",
                "print('probe-ok')",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("probe-ok", proc.stdout)
        payload = mc.parse_probe_sentinel(proc.stdout)
        assert payload is not None
        self.assertEqual(payload["exit_code"], 0)
        self.assertIn("peak_rss_bytes", payload)
        self.assertIn("cgroup_peak_bytes", payload)


if __name__ == "__main__":
    unittest.main()
