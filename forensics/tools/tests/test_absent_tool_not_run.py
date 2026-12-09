#!/usr/bin/env python3
"""Synthetic controls: an absent external tool is ``NOT_RUN``, never a pass.

Each analysis module that shells out to ``nm``/``objdump``/``readelf``/``cargo``
translates ``FileNotFoundError`` from ``subprocess`` into a typed ``ToolAbsent``
signal, and its ``main`` maps that to ``NOT_RUN`` / exit 2.  A tool that is
*present* but exits nonzero keeps the module's original behaviour (a finding or
a refusal), and a present tool with synthetic output is parsed as before.

The controls monkey-patch ``subprocess`` so no real tool runs; each is bounded
and finishes in milliseconds.

Run by name:

    python3 -m unittest forensics.tools.tests.test_absent_tool_not_run -v
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import asan_closure as ac  # noqa: E402
import atlas_common  # noqa: E402
import consumer_closure as cc  # noqa: E402
import location_fidelity as lf  # noqa: E402
import ms_asan  # noqa: E402
import ms_non_rust_tcb as tcb  # noqa: E402
import ms_tsan  # noqa: E402
import phase22_install_manifest as p22  # noqa: E402


def _completed(rc: int = 0, out: str = "", err: str = "") -> types.SimpleNamespace:
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


class ConsumerClosureAbsentTool(unittest.TestCase):
    def test_absent_tool_raises_tool_absent(self) -> None:
        with mock.patch.object(cc.subprocess, "run", side_effect=FileNotFoundError("nm")):
            with self.assertRaises(cc.ToolAbsent) as caught:
                cc.run(["nm", "-D", "x"])
        self.assertEqual(caught.exception.tool, "nm")

    def test_present_tool_returns_result(self) -> None:
        with mock.patch.object(cc.subprocess, "run", return_value=_completed(rc=1, out="o")):
            res = cc.run(["nm", "-D", "x"])
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stdout, "o")

    def test_main_maps_absence_to_not_run(self) -> None:
        with mock.patch.object(
            cc, "build_receipt", side_effect=cc.ToolAbsent("nm")
        ):
            with contextlib.redirect_stdout(io.StringIO()) as captured:
                code = cc.main(["--family", "f", "--artifact", "a"])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", captured.getvalue())
        self.assertIn("nm", captured.getvalue())


class Phase22ManifestAbsentTool(unittest.TestCase):
    def test_absent_tool_raises_tool_absent(self) -> None:
        with mock.patch.object(
            atlas_common.subprocess, "run", side_effect=FileNotFoundError("readelf")
        ):
            with self.assertRaises(p22.ToolAbsent) as caught:
                p22.must_run(["readelf", "-h", "x"])
        self.assertEqual(caught.exception.tool, "readelf")

    def test_present_tool_with_synthetic_output_succeeds(self) -> None:
        with mock.patch.object(
            atlas_common.subprocess, "run", return_value=_completed(out="ELF")
        ):
            res = p22.must_run(["readelf", "-h", "x"])
        self.assertTrue(res.ok)
        self.assertEqual(res.stdout, "ELF")

    def test_present_nonzero_exit_is_still_a_failure(self) -> None:
        with mock.patch.object(
            atlas_common.subprocess, "run", return_value=_completed(rc=3, err="boom")
        ):
            with self.assertRaises(atlas_common.AtlasError):
                p22.must_run(["readelf", "-h", "x"])

    def test_main_maps_absence_to_not_run(self) -> None:
        with mock.patch.object(
            p22, "_main", side_effect=p22.ToolAbsent("readelf")
        ):
            with contextlib.redirect_stdout(io.StringIO()) as captured:
                code = p22.main([])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", captured.getvalue())


class AsanClosureAbsentTool(unittest.TestCase):
    def test_absent_tool_raises_tool_absent(self) -> None:
        with mock.patch.object(
            ac.subprocess, "run", side_effect=FileNotFoundError("cargo")
        ):
            with self.assertRaises(ac.ToolAbsent) as caught:
                ac.run(["cargo", "build"])
        self.assertEqual(caught.exception.tool, "cargo")

    def test_present_tool_returns_triple(self) -> None:
        with mock.patch.object(
            ac.subprocess, "run", return_value=_completed(rc=0, out="o", err="e")
        ):
            self.assertEqual(ac.run(["cargo", "build"]), (0, "o", "e"))

    def test_present_nonzero_exit_is_not_absence(self) -> None:
        with mock.patch.object(
            ac.subprocess, "run", return_value=_completed(rc=2, out="o", err="e")
        ):
            self.assertEqual(ac.run(["cargo", "build"]), (2, "o", "e"))

    def test_main_maps_absence_to_not_run(self) -> None:
        with mock.patch.object(ac, "_main", side_effect=ac.ToolAbsent("cargo")):
            with contextlib.redirect_stdout(io.StringIO()) as captured:
                code = ac.main([])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", captured.getvalue())


class _MsModuleContract:
    """Shared controls for the three phase-25 measurement tools."""

    module = None  # set by subclass

    def test_absent_tool_raises_tool_absent(self) -> None:
        mod = self.module
        with mock.patch.object(
            mod.subprocess, "run", side_effect=FileNotFoundError("nm")
        ):
            with self.assertRaises(mod.ToolAbsent) as caught:
                mod._run(["nm", "x"])
        self.assertEqual(caught.exception.tool, "nm")

    def test_present_tool_returns_completed_process(self) -> None:
        mod = self.module
        with mock.patch.object(
            mod.subprocess, "run", return_value=_completed(rc=0, out="ok")
        ):
            res = mod._run(["nm", "x"])
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "ok")

    def test_main_maps_absence_to_not_run(self) -> None:
        mod = self.module
        with mock.patch.object(
            mod.phase25_guard, "require_admitted", lambda **kw: None
        ), mock.patch.object(
            mod, "_measure", side_effect=mod.ToolAbsent("nm")
        ):
            with contextlib.redirect_stdout(io.StringIO()) as captured:
                code = mod.main(["--measure"])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", captured.getvalue())


class MsAsanAbsentTool(_MsModuleContract, unittest.TestCase):
    module = ms_asan


class MsTsanAbsentTool(_MsModuleContract, unittest.TestCase):
    module = ms_tsan


class MsNonRustTcbAbsentTool(_MsModuleContract, unittest.TestCase):
    module = tcb


class LocationFidelityAbsentTool(unittest.TestCase):
    def test_symbol_table_absent_tool_raises_tool_absent(self) -> None:
        with mock.patch.object(
            lf.subprocess, "run", side_effect=FileNotFoundError("nm")
        ):
            with self.assertRaises(lf.ToolAbsent) as caught:
                lf._symbol_table(Path("lib.so"))
        self.assertEqual(caught.exception.tool, "nm")

    def test_symbol_table_present_tool_parses_output(self) -> None:
        dump = "foo T 1000 0010\n"
        with mock.patch.object(
            lf.subprocess, "run", return_value=_completed(out=dump)
        ):
            table = lf._symbol_table(Path("lib.so"))
        self.assertEqual(table, {"foo": (0x1000, 0x10)})

    def test_symbol_table_present_nonzero_exit_is_refusal(self) -> None:
        with mock.patch.object(
            lf.subprocess, "run", return_value=_completed(rc=1)
        ):
            with self.assertRaises(lf.Refusal):
                lf._symbol_table(Path("lib.so"))

    def test_observation_absent_tool_raises_tool_absent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artefact = Path(tmp) / "lib.so"
            artefact.write_bytes(b"x")
            digest = hashlib.sha256(b"x").hexdigest()
            document = {
                "instances": [
                    {
                        "observations": [
                            {
                                "artefact": {"path": "lib.so", "sha256": digest},
                                "kind": "symbol",
                                "symbol": "foo",
                                "address": "1000",
                                "size": "16",
                            }
                        ]
                    }
                ]
            }
            with mock.patch.object(
                lf.subprocess, "run", side_effect=FileNotFoundError("nm")
            ):
                with self.assertRaises(lf.ToolAbsent):
                    lf.verify_observations(document, Path(tmp))

    def test_main_maps_observation_absence_to_not_run(self) -> None:
        document = {"instances": []}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            lf, "_read_json", return_value=document
        ), mock.patch.object(
            lf, "verify_instances", return_value={}
        ), mock.patch.object(
            lf, "verify_observations", side_effect=lf.ToolAbsent("nm")
        ):
            with contextlib.redirect_stderr(io.StringIO()) as captured:
                code = lf.main(["verify-instances", "x", "--observe", tmp])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", captured.getvalue())


if __name__ == "__main__":
    unittest.main()
