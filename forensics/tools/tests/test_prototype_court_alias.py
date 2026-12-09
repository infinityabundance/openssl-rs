#!/usr/bin/env python3
"""Synthetic controls for named type-alias resolution in ``prototype_court.py``.

The crate declares real aliases for C spellings (``type D2iOfVoid = unsafe extern
"C" fn(...)``, ``type OsslAsyncFd = c_int``). The court canonicalises a declaration
into a small grammar before comparing it to the authority, and a name it cannot
resolve used to fall through to ``opaque`` -- which made a genuine function-pointer
parameter compare unequal to the authority (a false positive) or, for an opaque
pointee, could compare equal (a false negative).

These tests feed synthetic alias tables only; they do not read the real tree. Each
asserts both halves where it matters: the alias resolves *and* the resolver still
refuses to guess when it cannot.

Run by name:

    python3 -m unittest forensics.tools.tests.test_prototype_court_alias -v
"""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import prototype_court as pc  # noqa: E402

FN_TEXT = 'unsafe extern "C" fn(*mut *mut c_void, *mut *const c_uchar, c_long) -> *mut c_void'


class NamedAliasResolution(unittest.TestCase):
    def test_named_alias_resolves_and_agrees(self) -> None:
        """(a) A named alias expands to its underlying type before comparison."""
        aliases = {"D2iOfVoid": FN_TEXT}
        from_alias = pc.canon_rust_type("D2iOfVoid", aliases)
        from_inline = pc.canon_rust_type(FN_TEXT, aliases)
        self.assertEqual(from_alias, from_inline)
        # The resolved form is a function pointer, not the opaque fallback that
        # produced the false positive against the authority's prototype.
        self.assertTrue(from_alias.startswith("fptr("))
        self.assertNotEqual(from_alias, "opaque")
        self.assertEqual(pc.classify_rust("D2iOfVoid", aliases), "function_pointer")

    def test_alias_of_alias_resolves_recursively(self) -> None:
        aliases = {"AliasA": "AliasB", "AliasB": "c_int"}
        self.assertEqual(
            pc.canon_rust_type("AliasA", aliases),
            pc.canon_rust_type("c_int", {}),
        )
        self.assertEqual(pc.classify_rust("AliasA", aliases), "integer")

    def test_consistent_duplicate_is_global_but_conflicting_is_not(self) -> None:
        """The regression: copies that agree resolve; copies that disagree do not.

        ``OsslAsyncFd`` is declared identically in two files and must be usable
        outside either; ``FreeFn`` is declared with different signatures and must
        stay confined to the file that defines it.
        """
        consistent = pc._alias_scope({"OsslAsyncFd": "c_int"}, set(), {})
        self.assertEqual(
            pc.canon_rust_type("OsslAsyncFd", consistent),
            pc.canon_rust_type("c_int", {}),
        )

        elsewhere = pc._alias_scope({}, {"FreeFn"}, {})
        self.assertIs(elsewhere["FreeFn"], pc.UNRESOLVED_ALIAS)

        local = pc._alias_scope(
            {}, {"FreeFn"}, {"FreeFn": 'unsafe extern "C" fn(*mut c_void) -> c_int'})
        self.assertEqual(pc.classify_rust("FreeFn", local), "function_pointer")


class UnresolvedAliasHandling(unittest.TestCase):
    def test_unknown_alias_is_not_silently_collapsed_to_opaque(self) -> None:
        """(b) A declared-but-unresolvable alias stays a mismatch, never `opaque`."""
        scope = {"MysteryFn": pc.UNRESOLVED_ALIAS}
        got = pc.canon_rust_type("MysteryFn", scope)
        self.assertEqual(got, "unresolved(MysteryFn)")
        self.assertNotEqual(got, "opaque")
        # It cannot be made to agree with the authority's concrete type...
        self.assertNotEqual(
            pc.canon_rust_type("*mut MysteryFn", scope),
            pc.canon_rust_type("*mut c_int", {}),
        )
        # ...nor with the authority's opaque pointee, which is the silent pass that
        # collapsing to `opaque` would have allowed.
        self.assertNotEqual(
            pc.canon_rust_type("*mut MysteryFn", scope),
            pc.canon_rust_type("*mut c_void", {}),
        )
        self.assertEqual(pc.classify_rust("MysteryFn", scope), "unclassified")

    def test_a_real_opaque_struct_is_still_opaque(self) -> None:
        """The unresolved marker must not turn legitimate opaque types into failures."""
        self.assertEqual(pc.canon_rust_type("Bio", {}), "opaque")
        self.assertEqual(pc.canon_rust_type("*mut Bio", {}), "ptr(opaque)")


class CycleGuard(unittest.TestCase):
    def test_cyclic_aliases_do_not_hang(self) -> None:
        """(c) A cycle terminates promptly and is reported unresolved."""
        aliases = {"A": "B", "B": "A"}
        start = time.monotonic()
        value = pc.canon_rust_type("A", aliases)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 1.0)
        self.assertEqual(value, "unresolved(A)")
        self.assertEqual(pc.classify_rust("A", aliases), "unclassified")

    def test_cycle_through_a_pointer_terminates(self) -> None:
        start = time.monotonic()
        value = pc.canon_rust_type("A", {"A": "*mut A"})
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 1.0)
        self.assertEqual(value, "ptr(unresolved(A))")


if __name__ == "__main__":
    unittest.main()
