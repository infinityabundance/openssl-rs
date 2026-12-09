"""Synthetic controls for the memguard wrapper and installer.

No systemd, no cargo, no rustc: the wrapper's pass-through and fail-closed
paths are exercised with a fake toolchain proxy, and the installer runs
against a temporary CARGO_BIN_DIR/XDG_CONFIG_HOME with a fake systemctl.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
MEMGUARD = REPO / "forensics" / "tools" / "memguard"
WRAPPER = MEMGUARD / "memguard-wrapper.sh"
INSTALLER = MEMGUARD / "install.sh"


def _run(argv, *, env=None, cwd=None):
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(argv, capture_output=True, text=True, env=merged, cwd=cwd)


class WrapperTests(unittest.TestCase):
    def test_refuses_without_a_cap(self):
        result = _run(["bash", str(WRAPPER), "--version"],
                      env={"MEMGUARD_FLOOR": "999999",
                           "MEMGUARD_REAL": "/bin/echo",
                           "OPENSSL_RS_MEMGUARDED": "0"})
        self.assertEqual(result.returncode, 97, result.stderr)
        self.assertIn("REFUSED", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_missing_real_proxy_is_refused(self):
        result = _run(["bash", str(WRAPPER), "--version"],
                      env={"MEMGUARD_FLOOR": "1",
                           "MEMGUARD_REAL": "/nonexistent/rustup.real",
                           "OPENSSL_RS_MEMGUARDED": "0"})
        self.assertEqual(result.returncode, 97, result.stderr)
        self.assertIn("real tool missing", result.stderr)

    @unittest.skipUnless(shutil.which("systemd-run") and os.environ.get("XDG_RUNTIME_DIR"),
                         "needs a systemd user manager")
    def test_env_marker_alone_does_not_bypass(self):
        # The old wrapper trusted OPENSSL_RS_MEMGUARDED=1. A service cgroup is
        # deliberately not a /app.slice/run- scope, so the marker alone must be
        # refused. (Run inside a run-scope, the cgroup half would legitimately
        # pass, which is why this control uses a transient service.)
        cmd = ["systemd-run", "--user", "--quiet", "--wait", "--pipe",
               f"--unit=memguard-neg-{os.getpid()}",
               "-p", "MemoryAccounting=yes",
               "-p", "MemoryMax=1G", "-p", "MemorySwapMax=0",
               "-E", "OPENSSL_RS_MEMGUARDED=1",
               "-E", "MEMGUARD_FLOOR=999999",
               "-E", "MEMGUARD_REAL=/bin/echo",
               "--", "bash", str(WRAPPER), "x"]
        result = _run(cmd)
        self.assertEqual(result.returncode, 97, result.stderr)
        self.assertIn("REFUSED", result.stderr)
        self.assertEqual(result.stdout, "")

    @unittest.skipUnless(shutil.which("systemd-run") and os.environ.get("XDG_RUNTIME_DIR"),
                         "needs a systemd user manager")
    def test_passthrough_inside_real_scope(self):
        cmd = ["systemd-run", "--user", "--scope", "--quiet",
               "-p", "MemoryAccounting=yes",
               "-p", "MemoryMax=1G", "-p", "MemorySwapMax=0",
               "-E", "OPENSSL_RS_MEMGUARDED=1",
               "-E", "MEMGUARD_REAL=/bin/echo",
               "--", "bash", str(WRAPPER), "x"]
        result = _run(cmd)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "x")

    def test_cap_and_nesting_flags_are_present(self):
        text = WRAPPER.read_text()
        self.assertIn("MemoryAccounting=yes", text)
        self.assertIn('MemoryMax=${CAP}G', text)
        self.assertIn("MemorySwapMax=0", text)
        self.assertIn("OPENSSL_RS_MEMGUARDED=1", text)
        self.assertIn("/app.slice/run-", text)
        self.assertIn("cat /proc/self/cgroup", text)
        self.assertIn("MEMGUARD_PY_CAP", text)
        self.assertIn("CARGO_BUILD_JOBS:=4", text)
        self.assertIn("flock -w 1800", text)
        self.assertIn("exit 97", text)


class InstallerTests(unittest.TestCase):
    def _installer_env(self, tmp: Path) -> dict:
        bin_dir = tmp / "cargo-bin"
        bin_dir.mkdir()
        (bin_dir / "rustup").write_text("#!/bin/sh\necho real-rustup \"$@\"\n")
        (bin_dir / "rustup").chmod(0o755)
        fake_bin = tmp / "fakebin"
        fake_bin.mkdir()
        (fake_bin / "systemctl").write_text("#!/bin/sh\nexit 0\n")
        (fake_bin / "systemctl").chmod(0o755)
        return {
            "CARGO_BIN_DIR": str(bin_dir),
            "XDG_CONFIG_HOME": str(tmp / "config"),
            "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
        }

    def test_installer_preserves_proxy_and_installs_idempotently(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = self._installer_env(tmp)
            bin_dir = Path(env["CARGO_BIN_DIR"])

            first = _run(["bash", str(INSTALLER)], env=env)
            self.assertEqual(first.returncode, 0, first.stderr)
            real = bin_dir / "rustup.real"
            self.assertTrue(real.is_file() and os.access(real, os.X_OK))
            before = real.read_bytes()
            for tool in ("cargo", "rustc", "rustup", "python3", "python"):
                path = bin_dir / tool
                self.assertTrue(path.is_file(), tool)
                self.assertIn("memguard", path.read_text(), tool)
                self.assertTrue(path.stat().st_mode & stat.S_IXUSR, tool)

            second = _run(["bash", str(INSTALLER)], env=env)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(real.read_bytes(), before)
            dropin = tmp / "config" / "systemd" / "user" / "app-dev.zed.Zed@.service.d" / "limits.conf"
            body = dropin.read_text()
            self.assertIn("MemorySwapMax=4G", body)
            self.assertIn("MemoryHigh=14G", body)
            self.assertIn("OOMScoreAdjust=-500", body)
            self.assertIn("ManagedOOMPreference=avoid", body)

    @unittest.skipUnless(shutil.which("systemd-run") and os.environ.get("XDG_RUNTIME_DIR"),
                         "needs a systemd user manager")
    def test_installed_wrapper_passes_through_in_real_scope(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env = self._installer_env(tmp)
            self.assertEqual(_run(["bash", str(INSTALLER)], env=env).returncode, 0)
            bin_dir = Path(env["CARGO_BIN_DIR"])
            cmd = ["systemd-run", "--user", "--scope", "--quiet",
                   "-p", "MemoryAccounting=yes",
                   "-p", "MemoryMax=1G", "-p", "MemorySwapMax=0",
                   "-E", "OPENSSL_RS_MEMGUARDED=1",
                   "-E", f"MEMGUARD_REAL={bin_dir / 'rustup.real'}",
                   "--", "bash", str(bin_dir / "cargo"), "x"]
            result = _run(cmd)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("real-rustup x", result.stdout)


if __name__ == "__main__":
    unittest.main()
