#!/usr/bin/env python3
"""Synthetic suite for ``split_owner_deps.py``.

The derivation exists so a split artifact's single-owner dependency edges can be
classified STATEFUL vs STATELESS instead of being counted only.  The defect it
guards against is duplicated state: a module holding a ``static``, thread-local
or once-cell is defined by both artifacts, while a ``#[repr(C)]`` type or pure
function is not.  All fixtures are temporary files; the real ``src/`` tree is
never walked.

Run by name:

    python3 -m unittest forensics.tools.tests.test_split_owner_deps -v
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import split_owner_deps as sod  # noqa: E402


class OwnerEdges(unittest.TestCase):
    def test_tree_of_classifies_referring_artifact(self) -> None:
        self.assertEqual(sod.tree_of(Path("ssl/x.rs")), "ssl")
        self.assertEqual(sod.tree_of(Path("apps/main.rs")), "apps")
        self.assertEqual(sod.tree_of(Path("runtime/bio/owned.rs")), "runtime")
        self.assertEqual(sod.tree_of(Path("evp/pkey.rs")), "crypto")

    def test_owner_regex_requires_crate_prefix_and_longest_owner(self) -> None:
        owners = [m.group(1) for m in sod.OWNER_RE.finditer("crate::x509::store")]
        # A nested path is attributed to its top-level owner, not to `store`.
        self.assertEqual(owners, ["x509"])
        owners = [
            m.group(1)
            for m in sod.OWNER_RE.finditer("crate::evp::pkey crate::bn::x")
        ]
        self.assertEqual(owners, ["evp", "bn"])
        # A local alias without `crate::` is not a counted dependency.
        self.assertEqual(list(sod.OWNER_RE.finditer("ct::SSL_kRSA")), [])

    def test_strip_noncode_blanks_comments_and_literals(self) -> None:
        text = '// static A\nlet s = "static B";\nstatic C: u8 = 0;\n'
        stripped = sod.strip_noncode(text)
        self.assertNotIn("static A", stripped)
        self.assertNotIn("static B", stripped)
        self.assertIn("static C", stripped)

    def test_drop_test_items_ignores_test_only_statics(self) -> None:
        text = "static OUT: u8 = 0;\n#[cfg(test)]\nmod tests {\n    static IN: u8 = 0;\n}\n"
        dropped = sod.drop_test_items(text)
        self.assertIn("static OUT", dropped)
        self.assertNotIn("static IN", dropped)

    def _classify(self, text: str, *, name: str = "mod") -> tuple:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "sample.rs"
            path.write_text(text, encoding="utf-8")
            with mock.patch.object(sod, "ROOT", root), mock.patch.object(
                sod, "resolve_module", lambda _name: [path]
            ):
                return sod.classify_module(name)

    def test_stateful_module_is_detected(self) -> None:
        verdict, _file, line, evidence = self._classify("static COUNTER: u8 = 0;\n")
        self.assertEqual(verdict, "STATEFUL")
        self.assertEqual(line, "1")
        self.assertEqual(evidence, "static")

    def test_thread_local_and_once_cell_are_stateful(self) -> None:
        for source, evidence in (
            ("thread_local! { static T: u8 = 0; }\n", "thread_local!"),
            ("static C: OnceCell<u8> = OnceCell::new();\n", "OnceCell"),
        ):
            verdict, _file, _line, got = self._classify(source)
            self.assertEqual(verdict, "STATEFUL")
            self.assertEqual(got, evidence)

    def test_stateless_module_is_detected(self) -> None:
        # A `'static` lifetime and a comment saying "static" are not state.
        verdict, _file, line, evidence = self._classify(
            "pub fn f<'a>(x: &'a str) -> &'a str { x }\n// no static here\n"
        )
        self.assertEqual(verdict, "STATELESS")
        self.assertEqual(line, "-")
        self.assertEqual(evidence, "no state token")

    def test_control_flips_stateless_to_stateful(self) -> None:
        # The separation is the instrument: injecting a static into an otherwise
        # stateless module must change the verdict.
        before = self._classify("pub fn f() {}\n")[0]
        after = self._classify("pub fn f() {}\nstatic INJECTED: u8 = 0;\n")[0]
        self.assertEqual(before, "STATELESS")
        self.assertEqual(after, "STATEFUL")

    def test_unresolved_module_is_reported(self) -> None:
        with mock.patch.object(sod, "resolve_module", lambda _name: None):
            verdict, _file, _line, evidence = sod.classify_module("missing")
        self.assertEqual(verdict, "UNRESOLVED")
        self.assertEqual(evidence, "no source path")


if __name__ == "__main__":
    unittest.main()
