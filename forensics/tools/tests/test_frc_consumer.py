#!/usr/bin/env python3
"""Synthetic suite for ``frc_consumer.py``'s absent-tool handling.

The consumer witness is derived from ``objdump``, ``nm`` and ``readelf``.  When
one of those is not installed the witness cannot be derived: that must be an
explicit ``NOT_RUN`` (exit 2), not a traceback and not a failed witness.  A tool
that is present but exits nonzero is still a refusal.

Run by name:

    python3 -m unittest forensics.tools.tests.test_frc_consumer -v
"""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import frc_consumer as fc  # noqa: E402


class FrcConsumerAbsentTool(unittest.TestCase):
    def test_run_absent_tool_raises_tool_absent(self) -> None:
        # `subprocess.run` raises FileNotFoundError when the executable is not
        # installed; the helper must translate that into ToolAbsent, not leak it.
        with mock.patch.object(
            fc.subprocess, "run", side_effect=FileNotFoundError("nm")
        ):
            with self.assertRaises(fc.ToolAbsent) as caught:
                fc._run("nm", "-D", "x")
        self.assertEqual(caught.exception.tool, "nm")

    def test_run_present_tool_returns_symbol_dump(self) -> None:
        dump = "0000000000001234 T EVP_PKEY_sign@@OPENSSL_3.0.0\n"
        completed = types.SimpleNamespace(
            returncode=0, stdout=dump, stderr=""
        )
        with mock.patch.object(fc.subprocess, "run", return_value=completed):
            self.assertEqual(fc._run("nm", "-D", "x"), dump)

    def test_symbols_on_a_synthetic_dump(self) -> None:
        # Tool present: parse a synthetic `nm -D --defined-only` dump.
        dump = (
            "0000000000001234 T EVP_PKEY_sign@@OPENSSL_3.0.0\n"
            "0000000000005678 T EVP_PKEY_verify@@OPENSSL_3.0.0\n"
        )
        with mock.patch.object(fc, "_run", return_value=dump):
            symbols = fc._symbols(Path("libcrypto.so.3"))
        self.assertEqual(
            symbols,
            {"EVP_PKEY_sign": 0x1234, "EVP_PKEY_verify": 0x5678},
        )

    def test_main_absent_tool_is_not_run(self) -> None:
        # Artifact present (build reaches the ELF reader), reader absent: the
        # gate must return NOT_RUN/exit 2 -- not a pass, not an exception.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "witness.json"
            with mock.patch.object(
                fc, "build", side_effect=fc.ToolAbsent("objdump")
            ), mock.patch.object(fc, "OUT", out):
                with contextlib.redirect_stdout(io.StringIO()) as captured:
                    code = fc.main(["--write"])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", captured.getvalue())
        self.assertIn("objdump", captured.getvalue())


if __name__ == "__main__":
    unittest.main()
