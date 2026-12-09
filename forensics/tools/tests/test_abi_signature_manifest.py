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


class QualifiedIdentityTests(Fixture):
    """Negative controls for full-path type identity.

    Two types that share a final path segment but resolve to different paths
    must never be absorbed as equal; a genuinely equal pair must still agree.
    This is the regression guard for the old final-segment normalisation.
    """

    ABI = '''\
unsafe extern "C" {
    pub(crate) fn DEMO_diff() -> *const module_a::Context;
    pub(crate) fn DEMO_same() -> *const module_a::Context;
    pub(crate) fn DEMO_qualified_vs_bare() -> *const module_a::Context;
}

const _: unsafe extern "C" fn() -> *const module_a::Context =
    crate::demo::DEMO_diff;
const _: unsafe extern "C" fn() -> *const module_a::Context =
    crate::demo::DEMO_same;
const _: unsafe extern "C" fn() -> *const module_a::Context =
    crate::demo::DEMO_qualified_vs_bare;
'''

    DEFINITION = '''\
pub unsafe extern "C" fn DEMO_diff() -> *const module_b::Context {
    core::ptr::null()
}

pub unsafe extern "C" fn DEMO_same() -> *const module_a::Context {
    core::ptr::null()
}

pub unsafe extern "C" fn DEMO_qualified_vs_bare() -> *const Context {
    core::ptr::null()
}
'''

    def manifest(self) -> dict:
        self.write("src/crypto_abi.rs", self.ABI)
        self.write("src/demo.rs", self.DEFINITION)
        return abi_signature_manifest.build_manifest(self.root)

    def test_same_final_name_different_path_disagrees(self) -> None:
        # module_a::Context vs module_b::Context: same leaf, different path.
        self.assertNotEqual(
            self.manifest()["DEMO_diff"]["status"], "agree"
        )
        self.assertEqual(self.manifest()["DEMO_diff"]["status"], "disagree")

    def test_identical_qualified_path_agrees(self) -> None:
        self.assertEqual(self.manifest()["DEMO_same"]["status"], "agree")

    def test_qualified_path_is_not_reduced_to_final_segment(self) -> None:
        # module_a::Context vs bare Context must not agree on the leaf alone.
        self.assertEqual(
            self.manifest()["DEMO_qualified_vs_bare"]["status"], "disagree"
        )

    def test_cross_module_alias_matches_expansion(self) -> None:
        # A declaration that names a callback through an imported alias must
        # agree with a definition that spells the alias's expansion inline.
        self.write(
            "src/callback.rs",
            'pub type Cb = unsafe extern "C" fn(*mut c_void) -> c_int;\n',
        )
        self.write(
            "src/crypto_abi.rs",
            "use crate::callback::Cb;\n"
            'unsafe extern "C" {\n'
            "    pub(crate) fn DEMO_alias(f: Option<Cb>) -> c_int;\n"
            "}\n"
            'const _: unsafe extern "C" fn(Option<Cb>) -> c_int =\n'
            "    crate::demo::DEMO_alias;\n",
        )
        self.write(
            "src/demo.rs",
            'pub unsafe extern "C" fn DEMO_alias(\n'
            '    f: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,\n'
            ") -> c_int {\n    0\n}\n",
        )
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_alias"]["status"], "agree")

    def test_alias_expansion_does_not_hide_a_different_type(self) -> None:
        # Negative control: side A names the callback through an alias that
        # expands to `fn(*mut c_void)`, side B spells a *different* callback
        # type (`fn(*mut c_char)`).  Comparing expansions must keep this a
        # disagreement rather than absorbing it as equal.
        self.write(
            "src/callback.rs",
            'pub type Cb = unsafe extern "C" fn(*mut c_void) -> c_int;\n',
        )
        self.write(
            "src/crypto_abi.rs",
            "use crate::callback::Cb;\n"
            'unsafe extern "C" {\n'
            "    pub(crate) fn DEMO_alias_mismatch(f: Option<Cb>) -> c_int;\n"
            "}\n"
            'const _: unsafe extern "C" fn(Option<Cb>) -> c_int =\n'
            "    crate::demo::DEMO_alias_mismatch;\n",
        )
        self.write(
            "src/demo.rs",
            'pub unsafe extern "C" fn DEMO_alias_mismatch(\n'
            '    f: Option<unsafe extern "C" fn(*mut c_char) -> c_int>,\n'
            ") -> c_int {\n    0\n}\n",
        )
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(
            manifest["DEMO_alias_mismatch"]["status"], "disagree"
        )


class ReexportHopTests(Fixture):
    """Definitions reachable only through ``pub use sub::SYMBOL;``.

    Following the re-export must locate the definition (positive control) while
    keeping a genuinely different type a disagreement (negative control).
    """

    def write_hop(self, inner_param: str) -> None:
        self.write(
            "src/crypto_abi.rs",
            'unsafe extern "C" {\n'
            "    pub(crate) fn DEMO_hop(a: *mut crate::module_a::Handle) -> c_int;\n"
            "}\n"
            'const _: unsafe extern "C" fn(*mut crate::module_a::Handle) -> c_int =\n'
            "    crate::demo::DEMO_hop;\n",
        )
        self.write("src/demo/mod.rs", "pub use inner::DEMO_hop;\n")
        self.write(
            "src/demo/inner.rs",
            'pub unsafe extern "C" fn DEMO_hop(\n'
            f"    a: {inner_param},\n"
            ") -> c_int {\n    0\n}\n",
        )

    def test_reexported_definition_is_located(self) -> None:
        self.write_hop("*mut crate::module_a::Handle")
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_hop"]["status"], "agree")

    def test_reexport_hop_does_not_absorb_a_different_type(self) -> None:
        self.write_hop("*mut crate::module_b::Handle")
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_hop"]["status"], "disagree")


class SuperPathTests(Fixture):
    """``super::T`` in a definition must qualify, not stay textually bare."""

    def write_super(self, super_path: str) -> None:
        self.write(
            "src/crypto_abi.rs",
            'unsafe extern "C" {\n'
            "    pub(crate) fn DEMO_super(a: *mut crate::top::Handle) -> c_int;\n"
            "}\n"
            'const _: unsafe extern "C" fn(*mut crate::top::Handle) -> c_int =\n'
            "    crate::demo::DEMO_super;\n",
        )
        self.write(
            "src/demo.rs",
            'pub unsafe extern "C" fn DEMO_super(\n'
            f"    a: {super_path},\n"
            ") -> c_int {\n    0\n}\n",
        )

    def test_super_qualified_type_agrees(self) -> None:
        self.write_super("*mut super::top::Handle")
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_super"]["status"], "agree")

    def test_super_qualified_path_keeps_a_different_type_apart(self) -> None:
        self.write_super("*mut super::other::Handle")
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_super"]["status"], "disagree")


class UniformImportTests(Fixture):
    """A bare ``use alias::Thing;`` resolves to the local module, not ``Thing``."""

    def write_uniform(self, declared: str) -> None:
        self.write(
            "src/crypto_abi.rs",
            'unsafe extern "C" {\n'
            f"    pub(crate) fn DEMO_uniform(a: *mut {declared}) -> c_int;\n"
            "}\n"
            f'const _: unsafe extern "C" fn(*mut {declared}) -> c_int =\n'
            "    crate::demo::DEMO_uniform;\n",
        )
        self.write(
            "src/demo/mod.rs",
            "use alias::Thing;\n"
            'pub unsafe extern "C" fn DEMO_uniform(a: *mut Thing) -> c_int {\n'
            "    0\n}\n",
        )
        self.write("src/demo/alias.rs", "pub struct Thing;\n")

    def test_uniform_import_resolves_to_the_local_module(self) -> None:
        self.write_uniform("crate::demo::alias::Thing")
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_uniform"]["status"], "agree")

    def test_uniform_import_does_not_absorb_a_different_type(self) -> None:
        self.write_uniform("crate::demo::Thing")
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_uniform"]["status"], "disagree")


class MacroExpansionTests(Fixture):
    """Deterministic ``macro_rules!`` expansion must not manufacture agreement.

    The expander is generic: it reads the macro arm, matches the invocation's
    arity, substitutes the arguments and parses the resulting ``fn`` with the
    ordinary signature code.  A different type argument therefore stays a
    disagreement, and a template that cannot be expanded deterministically
    stays unresolved rather than becoming a guessed ``agree``.
    """

    def write_getter(self, invoked_type: str) -> None:
        self.write(
            "src/crypto_abi.rs",
            'unsafe extern "C" {\n'
            "    pub(crate) fn DEMO_macro() -> *const crate::module_a::Context;\n"
            "    pub(crate) fn DEMO_macro_ok() -> *const crate::module_a::Context;\n"
            "}\n"
            'const _: unsafe extern "C" fn() -> *const crate::module_a::Context =\n'
            "    crate::demo::DEMO_macro;\n"
            'const _: unsafe extern "C" fn() -> *const crate::module_a::Context =\n'
            "    crate::demo::DEMO_macro_ok;\n",
        )
        self.write(
            "src/macros.rs",
            "macro_rules! make_getter {\n"
            "    ($name:ident, $t:ty) => {\n"
            "        pub extern \"C\" fn $name() -> *const $t {\n"
            "            core::ptr::null()\n"
            "        }\n"
            "    };\n"
            "}\n"
            "pub(crate) use make_getter;\n",
        )
        self.write(
            "src/demo.rs",
            "use crate::macros::make_getter;\n"
            f"make_getter!(DEMO_macro, {invoked_type});\n"
            "make_getter!(DEMO_macro_ok, crate::module_a::Context);\n",
        )

    def test_expanded_signature_resolves_to_the_invoked_type(self) -> None:
        self.write_getter("crate::module_a::Context")
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertEqual(manifest["DEMO_macro"]["status"], "agree")
        self.assertEqual(manifest["DEMO_macro_ok"]["status"], "agree")

    def test_different_invoked_type_never_agrees(self) -> None:
        # Declaration says module_a; the macro is invoked with module_b.  The
        # expansion is genuine, so this is a disagreement, never an agreement.
        self.write_getter("crate::module_b::Context")
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertNotEqual(manifest["DEMO_macro"]["status"], "agree")
        self.assertEqual(manifest["DEMO_macro"]["status"], "disagree")
        # The same macro still agrees where the type really matches.
        self.assertEqual(manifest["DEMO_macro_ok"]["status"], "agree")

    def test_repetition_template_is_not_guessed(self) -> None:
        # A repetition body cannot be expanded by the simple template rule, so
        # the symbol must stay unresolved instead of being guessed as equal.
        self.write(
            "src/crypto_abi.rs",
            'unsafe extern "C" {\n'
            "    pub(crate) fn DEMO_rep() -> ();\n"
            "}\n"
            'const _: unsafe extern "C" fn() -> () = crate::demo::DEMO_rep;\n',
        )
        self.write(
            "src/demo.rs",
            "macro_rules! repeat_fn {\n"
            "    ($($name:ident),*) => {\n"
            "        $(pub extern \"C\" fn $name() {})*\n"
            "    };\n"
            "}\n"
            "repeat_fn!(DEMO_rep);\n",
        )
        manifest = abi_signature_manifest.build_manifest(self.root)
        self.assertNotEqual(manifest["DEMO_rep"]["status"], "agree")
        self.assertEqual(manifest["DEMO_rep"]["status"], "unresolved")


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
