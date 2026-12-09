#!/usr/bin/env python3
"""Synthetic suite for ``registry_paths_check.py``.

The gate exists because a committed registry twice kept naming a file after it
had moved (``scheduling.SHARED_MECHANISMS`` naming the old
``src/runtime/bio/owned.rs``, and the ETP-T7 register naming the old
``src/runtime/secret.rs``).  Each case below is built in a temporary directory;
the real ``evidence/`` corpus is never walked.

Run by name:

    python3 -m unittest forensics.tools.tests.test_registry_paths_check -v
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import registry_paths_check as rpc  # noqa: E402

EXISTING = "forensics/tools/docs_consistency.py"
MISSING = "src/__registry_paths_test_missing__.rs"


def _registry(root: Path, data: dict) -> None:
    (root / "registry.json").write_text(json.dumps(data), encoding="utf-8")


class RegistryPathsCheck(unittest.TestCase):
    def test_path_token_forms(self) -> None:
        self.assertEqual(rpc.path_token("src/foo.rs:247-249"), "src/foo.rs")
        self.assertEqual(rpc.path_token("src/foo.rs::SYMBOL"), "src/foo.rs")
        self.assertEqual(rpc.path_token("./src/foo.rs"), "src/foo.rs")
        self.assertEqual(rpc.path_token("Cargo.toml at 0000"), "Cargo.toml")
        self.assertIsNone(rpc.path_token("src/*.rs"))
        self.assertIsNone(rpc.path_token("docs/phase seals"))

    def test_scan_reports_absent_and_accepts_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _registry(Path(tmp), {"present": EXISTING, "absent": MISSING})
            result = rpc.scan([Path(tmp)])
        found = {entry["path"] for entry in result["missing"]}
        self.assertEqual(found, {MISSING})

    def test_exit_zero_when_every_path_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _registry(Path(tmp), {"present": EXISTING})
            with contextlib.redirect_stdout(io.StringIO()):
                code = rpc.main(["--root", tmp, "--check"])
        self.assertEqual(code, 0)

    def test_exit_one_when_a_path_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _registry(Path(tmp), {"absent": MISSING})
            with contextlib.redirect_stdout(io.StringIO()):
                code = rpc.main(["--root", tmp, "--check"])
        self.assertEqual(code, 1)

    def test_control_fires(self) -> None:
        # The tool's own control, asserted here so breaking it fails the suite
        # rather than only changing the output of --negative-control.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rpc.negative_control(), 0)

    def test_missing_root_is_not_run_exit_two(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = rpc.main(["--root", "/nonexistent/registry-root"])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", out.getvalue())

    def test_unparseable_registry_is_not_run_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "broken.json").write_text("{not json", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = rpc.main(["--root", tmp])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", out.getvalue())

    def test_stale_locator_is_a_documented_limitation(self) -> None:
        # The gate checks existence, not a line/symbol locator inside the file.
        with tempfile.TemporaryDirectory() as tmp:
            _registry(Path(tmp), {"stale": f"{EXISTING}:99999"})
            result = rpc.scan([Path(tmp)])
        self.assertEqual(result["missing"], [])


if __name__ == "__main__":
    unittest.main()
