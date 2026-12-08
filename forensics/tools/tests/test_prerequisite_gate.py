#!/usr/bin/env python3
"""Controls for the prerequisite gate's identity-aware reference lens.

Check A used to fail on *any* identifier whose spelling matched an authority
name. That made `let has = |needle: &str| ..` in ``src/runtime/constant_time.rs``
look like a reference to ``safe_math.h``'s ``has`` macro. The lens now requires
the name to be reached -- a non-shadowed bare occurrence, ``NAME!`` in the macro
namespace, or ``::NAME`` -- rather than merely spelled.

These controls pin both directions:

* a genuine unwired prerequisite is still reported and still exits 1;
* a local binding / closure name, and a bare spelling of a macro, are not;
* the gate exits 0 when the only candidate is such a spelling.

Run directly (`python3 forensics/tools/tests/test_prerequisite_gate.py`) or with
`python3 -m unittest forensics.tools.tests.test_prerequisite_gate`.
No Rust build, no authority tree, no committed artefact is written.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import prerequisite_gate as gate  # noqa: E402


class ReferenceIdentityControls(unittest.TestCase):
    """A spelling is not a reference; only a reached name is."""

    def test_closure_binding_is_not_a_reference(self) -> None:
        text = (
            "fn check() {\n"
            "    let has = |needle: &str| needle.is_empty();\n"
            "    assert!(has(\"x\"));\n"
            "}\n"
        )
        self.assertNotIn("has", gate.authority_reference_names(text, {"has"}))

    def test_genuine_bare_function_reference_is_kept(self) -> None:
        text = "fn caller() { ossl_canary_gap(); }\n"
        self.assertIn(
            "ossl_canary_gap",
            gate.authority_reference_names(text, set()),
        )

    def test_macro_invocation_is_a_reference(self) -> None:
        text = "fn caller() { OSSL_CANARY_MACRO!(1); }\n"
        self.assertIn(
            "OSSL_CANARY_MACRO",
            gate.authority_reference_names(text, {"OSSL_CANARY_MACRO"}),
        )

    def test_bare_macro_spelling_is_not_a_reference(self) -> None:
        text = "fn caller() { let OSSL_CANARY_MACRO = 1; OSSL_CANARY_MACRO; }\n"
        self.assertNotIn(
            "OSSL_CANARY_MACRO",
            gate.authority_reference_names(text, {"OSSL_CANARY_MACRO"}),
        )

    def test_block_scoping_does_not_hide_an_outer_reference(self) -> None:
        # The binding lives in an inner block; the later use is outside it, so it
        # still reaches the crate-level name.
        text = (
            "fn caller() {\n"
            "    { let OSSL_CANARY_GAP = 1; }\n"
            "    OSSL_CANARY_GAP();\n"
            "}\n"
        )
        self.assertIn(
            "OSSL_CANARY_GAP",
            gate.authority_reference_names(text, set()),
        )


class _FakeAtlas:
    @classmethod
    def from_repo(cls, **_: object) -> "_FakeAtlas":
        return cls()


class GateExitControls(unittest.TestCase):
    """The gate's exit status still follows genuine findings only."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.src = self.root / "src"
        self.src.mkdir()
        self._saved = {
            name: getattr(gate, name)
            for name in (
                "INTERNAL", "MACROS", "TYPEDEFS", "EDGES", "OWNERSHIP",
                "SURFACE", "PHASE_STATE", "PREREQUISITES", "SRC",
                "BlockerAtlas", "check_rows",
            )
        }
        gate.SRC = self.src
        gate.INTERNAL = self._write("internal-symbols.json", {
            "body": {"records": [
                {"symbol": "ossl_canary_gap", "translation_unit": "crypto/canary.c"},
            ]},
        })
        gate.MACROS = self._write("macro-owners.json", {
            "body": {
                "counts": {"records": 1},
                "records": [{
                    "name": "has", "kind": "macro", "owner_phase": None,
                    "defined_in": ["include/internal/safe_math.h"],
                }],
            },
        })
        gate.TYPEDEFS = self._write("typedef-owners.json", {
            "body": {"counts": {"records": 0}, "records": []},
        })
        gate.EDGES = self._write("transcription-edges.json", {
            "body": {"modules": [], "units": []},
        })
        gate.OWNERSHIP = self._write("symbol-ownership.json", {
            "body": {"records": []},
        })
        gate.SURFACE = self._write("implemented-surface.json", {
            "body": {
                "libraries": {
                    "libcrypto": {"implemented_symbols": []},
                    "libssl": {"implemented_symbols": []},
                },
                "internal_symbols": {"c_style": []},
            },
        })
        gate.PHASE_STATE = self._write("phase-state.json", {
            "body": {"phases": []},
        })
        gate.PREREQUISITES = self._write("prerequisites.json", {
            "body": {"deferrals": [], "divergences": []},
        })
        gate.BlockerAtlas = _FakeAtlas
        gate.check_rows = lambda *a, **k: []

    def tearDown(self) -> None:
        for name, value in self._saved.items():
            setattr(gate, name, value)
        self._tmp.cleanup()

    def _write(self, name: str, doc: dict) -> Path:
        path = self.root / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def _source(self, text: str) -> None:
        (self.src / "lib.rs").write_text(text, encoding="utf-8")

    def _run(self) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = gate.main(["--no-write"])
        return code, out.getvalue(), err.getvalue()

    def test_genuine_prerequisite_still_fails(self) -> None:
        self._source("fn caller() { ossl_canary_gap(); }\n")
        code, out, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("undefined_prerequisite", err)
        self.assertIn("ossl_canary_gap", err)
        self.assertNotIn("spelling_without_a_reference", out)

    def test_closure_binding_is_not_reported(self) -> None:
        self._source(
            "fn check() {\n"
            "    let has = |needle: &str| needle.is_empty();\n"
            "    has(\"x\");\n"
            "}\n"
        )
        code, out, err = self._run()
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertIn("spelling_without_a_reference: 1", out)

    def test_genuine_name_reported_and_binding_not(self) -> None:
        self._source(
            "fn check() {\n"
            "    let has = |needle: &str| needle.is_empty();\n"
            "    has(\"x\");\n"
            "    ossl_canary_gap();\n"
            "}\n"
        )
        code, out, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("ossl_canary_gap", err)
        self.assertNotIn("    has", err)
        self.assertIn("spelling_without_a_reference: 1", out)


if __name__ == "__main__":
    unittest.main()
