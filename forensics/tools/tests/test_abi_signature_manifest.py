#!/usr/bin/env python3
"""Tests for ``forensics/tools/abi_signature_manifest.py``.

The fixtures are deliberately synthetic: they exercise the parser, the path
normalisation and the three-status contract without depending on the real
tree.  Each test builds a throwaway checkout under ``tempfile.mkdtemp``.

Run directly (``python3 forensics/tools/tests/test_abi_signature_manifest.py``)
or with ``python3 -m unittest forensics.tools.tests.test_abi_signature_manifest``.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import abi_signature_manifest  # noqa: E402


ABI = '''\
unsafe extern "C" {
    pub(crate) fn DEMO_add(
        a: usize,
        b: *const c_char,
    ) -> c_int;

    pub(crate) safe fn DEMO_none();
}

const _: unsafe extern "C" fn(usize, *const c_char) -> c_int = DEMO_add;
const _: unsafe extern "C" fn(usize, *const c_char) -> c_int =
    crate::demo::DEMO_add;
const _: extern "C" fn() = DEMO_none;
const _: extern "C" fn() = crate::demo::DEMO_none;
'''

MATCHING_DEFINITION = '''\
use core::ffi::{c_char, c_int};

pub unsafe extern "C" fn DEMO_add(
    a: usize,
    b: *const c_char,
) -> c_int {
    0
}

pub extern "C" fn DEMO_none() {}
'''

CHANGED_ARGUMENT_DEFINITION = '''\
use core::ffi::{c_char, c_int};

pub unsafe extern "C" fn DEMO_add(
    a: usize,
    b: *mut c_char,
) -> c_int {
    0
}

pub extern "C" fn DEMO_none() {}
'''


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="abi-manifest-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        (self.root / "src").mkdir()

    def write(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def manifest(self) -> dict:
        self.write("src/crypto_abi.rs", ABI)
        return abi_signature_manifest.build_manifest(self.root)


class StatusTests(Fixture):
    def test_matching_pair_agrees(self) -> None:
        self.write("src/demo.rs", MATCHING_DEFINITION)
        manifest = self.manifest()
        self.assertEqual(manifest["DEMO_add"]["status"], "agree")
        self.assertEqual(manifest["DEMO_none"]["status"], "agree")
        self.assertEqual(
            manifest["DEMO_add"]["declaration"],
            "(usize, *const c_char) -> c_int",
        )

    def test_changed_argument_type_disagrees(self) -> None:
        self.write("src/demo.rs", CHANGED_ARGUMENT_DEFINITION)
        manifest = self.manifest()
        self.assertEqual(manifest["DEMO_add"]["status"], "disagree")
        self.assertNotEqual(
            manifest["DEMO_add"]["declaration"],
            manifest["DEMO_add"]["definition"],
        )

    def test_missing_definition_is_unresolved(self) -> None:
        # No src/demo.rs at all: the resolver cannot reach the definition.
        manifest = self.manifest()
        self.assertEqual(manifest["DEMO_add"]["status"], "unresolved")
        self.assertIsNone(manifest["DEMO_add"]["definition"])

    def test_local_alias_matches_expansion(self) -> None:
        self.write(
            "src/crypto_abi.rs",
            'type Cb = unsafe extern "C" fn(*mut c_void) -> c_int;\n'
            'unsafe extern "C" {\n'
            "    pub(crate) fn DEMO_cb(f: Option<Cb>) -> c_int;\n"
            "}\n"
            'const _: unsafe extern "C" fn(Option<Cb>) -> c_int = DEMO_cb;\n'
            'const _: unsafe extern "C" fn(Option<Cb>) -> c_int =\n'
            "    crate::demo::DEMO_cb;\n",
        )
        self.write(
            "src/demo.rs",
            'pub unsafe extern "C" fn DEMO_cb(\n'
            '    f: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,\n'
            ") -> c_int {\n    0\n}\n",
        )
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_cb"]["status"], "agree")


class CheckModeTests(Fixture):
    def test_check_fails_only_on_disagreement(self) -> None:
        self.write("src/crypto_abi.rs", ABI)
        self.write("src/demo.rs", CHANGED_ARGUMENT_DEFINITION)
        self.assertEqual(
            abi_signature_manifest.main(
                ["--check", "--root", str(self.root)]
            ),
            1,
        )

    def test_check_does_not_fail_on_unresolved(self) -> None:
        self.write("src/crypto_abi.rs", ABI)
        # DEMO_add's definition is absent, so it is unresolved, not disagree.
        self.assertEqual(
            abi_signature_manifest.main(
                ["--check", "--root", str(self.root)]
            ),
            0,
        )


if __name__ == "__main__":
    unittest.main()
