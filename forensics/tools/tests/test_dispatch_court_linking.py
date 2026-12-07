#!/usr/bin/env python3
"""Synthetic controls for the alias-to-authority link rule in ``dispatch_court.py``.

The court's whole argument is that an alias with no authority counterpart must be
*visible*: a naming convention that silently accepts an unmatched name cannot
distinguish a correct spelling from a typo. These tests feed synthetic alias
tables only -- they never read ``src/`` or the authority atlas -- and assert both
halves of the rule:

  * a link the resolver can make is reported as linked and then compared;
  * a name no rule resolves is reported ``unlinked`` rather than silently
    acquiring a counterpart;
  * a name that *would* link by convention stays unlinked when the authority has
    no such function-type typedef (the authority symbol is genuinely absent).

The explicit ``LINKS`` entries added for ``crypto_abi.rs``'s short ABI names are
also exercised directly, so a regression that drops them shows up here.

Run by name:

    python3 -m unittest forensics.tools.tests.test_dispatch_court_linking -v
"""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import dispatch_court as dc  # noqa: E402
from prototype_court import canon_c_type, canon_rust_type  # noqa: E402

# A shape both canonicalisers understand without resolving any named typedef.
AUTH = "int (*)(void *, int)"
RUST = 'unsafe extern "C" fn(*mut c_void, c_int) -> c_int'


def alias(name: str, *, rhs: str = RUST, doc: str = "",
          file: str = "src/synthetic.rs") -> dict:
    return {"name": name, "rhs": rhs, "file": file, "doc": doc, "scope": {}}


class ResolvableLink(unittest.TestCase):
    def test_convention_link_passes_and_is_compared(self) -> None:
        """A conventional link resolves and the signature is checked, not exempted."""
        by_key = {dc.authority_key("Synthetic_fn"): ["Synthetic_fn"]}
        targets, how, reason = dc.resolve(alias("SyntheticFn"), by_key)
        self.assertEqual(targets, ["Synthetic_fn"])
        self.assertEqual(how, "convention")
        self.assertIsNone(reason)

        result = dc.compare({}, {"Synthetic_fn": AUTH}, {"Synthetic_fn": AUTH},
                            {}, [alias("SyntheticFn")])
        self.assertEqual([r["alias"] for r in result["signatures"]["checked"]],
                         ["SyntheticFn"])
        self.assertEqual(result["signatures"]["unlinked"], [])
        self.assertEqual(result["signatures"]["mismatches"], [])
        self.assertFalse([p for p in result["problems"]
                          if p.get("alias") == "SyntheticFn"])

    def test_explicit_link_carries_the_short_abi_name(self) -> None:
        """`MemMallocFn` names no authority spelling, so `LINKS` must supply it."""
        by_key = {
            dc.authority_key("CRYPTO_malloc_fn"):
                ["CRYPTO_malloc_fn", "OSSL_FUNC_CRYPTO_malloc_fn"],
        }
        targets, how, reason = dc.resolve(alias("MemMallocFn"), by_key)
        self.assertEqual(how, "explicit")
        self.assertIsNone(reason)
        self.assertEqual(set(targets),
                         {"CRYPTO_malloc_fn", "OSSL_FUNC_CRYPTO_malloc_fn"})

    def test_explicit_link_targets_canonicalise_to_one_signature(self) -> None:
        """The two allocator spellings agree, so the link is not ambiguous."""
        malloc = "void *(*)(size_t, const char *, int)"
        dispatch = "void *(size_t, const char *, int)"
        typedefs = {"CRYPTO_malloc_fn": malloc,
                    "OSSL_FUNC_CRYPTO_malloc_fn": dispatch}
        got = dc.as_fptr(canon_rust_type(
            'unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void', {}))
        canon = {t: dc.as_fptr(canon_c_type(v, typedefs))
                 for t, v in typedefs.items()}
        self.assertEqual(len(set(canon.values())), 1)
        self.assertEqual(canon["CRYPTO_malloc_fn"], got)


class UnresolvableName(unittest.TestCase):
    def test_unknown_name_is_reported_unlinked_not_linked(self) -> None:
        """No rule matches, so the alias is surfaced as unlinked."""
        by_key = {dc.authority_key("Synthetic_fn"): ["Synthetic_fn"]}
        targets, how, reason = dc.resolve(alias("ZzNoSuchCallback"), by_key)
        self.assertEqual(targets, [])
        self.assertEqual(how, "unlinked")
        self.assertIsNone(reason)

        result = dc.compare({}, {}, {}, {}, [alias("ZzNoSuchCallback")])
        self.assertEqual([r["alias"] for r in result["signatures"]["unlinked"]],
                         ["ZzNoSuchCallback"])
        self.assertEqual(result["signatures"]["checked"], [])

    def test_doc_does_not_silently_link_an_unknown_name(self) -> None:
        """Only `OSSL_FUNC_*_fn` names in the doc can link; a bare mention cannot."""
        doc = "A callback, unrelated to `Synthetic_fn` or to OBJ_create."
        targets, how, _ = dc.resolve(alias("ZzUnknown", doc=doc), {})
        self.assertEqual((targets, how), ([], "unlinked"))


class GenuinelyAbsentAuthoritySymbol(unittest.TestCase):
    def test_convention_shape_without_authority_typedef_stays_unlinked(self) -> None:
        """`SyntheticFn` would link by convention, but the authority has no typedef."""
        result = dc.compare({}, {}, {}, {}, [alias("SyntheticFn")])
        self.assertEqual([r["alias"] for r in result["signatures"]["unlinked"]],
                         ["SyntheticFn"])
        self.assertEqual(result["signatures"]["checked"], [])

    def test_exported_function_prototype_without_typedef_stays_unlinked(self) -> None:
        """`OBJ_create` is an exported function; the atlas records no typedef for it."""
        targets, how, _ = dc.resolve(alias("ObjCreateFn"), {})
        self.assertEqual((targets, how), ([], "unlinked"))


class Fast(unittest.TestCase):
    def test_many_resolutions_stay_under_two_seconds(self) -> None:
        """The link rule is a pure name lookup; a batch of it must not be slow."""
        by_key = {dc.authority_key("Synthetic_fn"): ["Synthetic_fn"]}
        item = alias("SyntheticFn")
        start = time.monotonic()
        for _ in range(5000):
            dc.resolve(item, by_key)
        self.assertLess(time.monotonic() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
