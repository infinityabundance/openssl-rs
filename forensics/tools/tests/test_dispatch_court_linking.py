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
        """`OBJ_create` is an exported function; unclassified, it stays visible."""
        targets, how, _ = dc.resolve(alias("ZzObjCreateFn"), {})
        self.assertEqual((targets, how), ([], "unlinked"))


class ExplicitClassification(unittest.TestCase):
    """The named exempt classes: each entry is consistent and is reported, not dropped."""

    CATEGORIES = {dc.CATEGORY_AUTHORITY_EXPORTED_PROTOTYPE, dc.CATEGORY_CRATE_LOCAL}

    def test_classification_tables_agree(self) -> None:
        """Every classification names a `NOT_A_DISPATCH` entry and one known category."""
        for key, cls in dc.EXEMPT_CLASSIFICATION.items():
            self.assertIn(key, dc.NOT_A_DISPATCH, key)
            self.assertIn(cls.category, self.CATEGORIES, key)
            if cls.category == dc.CATEGORY_AUTHORITY_EXPORTED_PROTOTYPE:
                self.assertTrue(cls.authority, key)
                self.assertEqual(cls.crate, (), key)
            else:
                self.assertTrue(cls.crate, key)
                self.assertEqual(cls.authority, (), key)

    def test_real_exported_prototypes_are_classified(self) -> None:
        """The 13 aliases are a named class, not anonymous reason strings."""
        expected = {
            "ConfListCb", "CleanupFn@src/runtime/dso_shared.rs", "ObjCreateFn",
            "ObjNid2ObjFn", "ObjNid2NameFn", "ObjName2NidFn", "ObjObj2NidFn",
            "ObjTxt2ObjFn", "ObjNewNidFn", "ObjAddObjectFn", "ThreadGetLocalExFn",
            "ThreadSetLocalExFn", "ThreadEventAccessorFn",
        }
        self.assertEqual(set(dc.EXEMPT_CLASSIFICATION), expected)

    def test_classified_alias_is_exempt_and_reported_in_its_named_list(self) -> None:
        cls = {"SyntheticLocalFn": dc.Exemption(dc.CATEGORY_CRATE_LOCAL,
                                               crate=("openssl_rs_synthetic",))}
        na = {"SyntheticLocalFn": dc.CRATE_LOCAL_EXPORT}
        result = dc.compare({}, {}, {}, {}, [alias("SyntheticLocalFn")],
                            classification=cls, not_a_dispatch=na)
        self.assertEqual([r["alias"] for r in result["signatures"]["exempt_crate_local"]],
                         ["SyntheticLocalFn"])
        self.assertEqual(result["signatures"]["unlinked"], [])
        self.assertEqual([p for p in result["problems"]
                          if p.get("alias") == "SyntheticLocalFn"
                          or p.get("key") == "SyntheticLocalFn"], [])

    def test_an_unclassified_alias_is_still_unlinked(self) -> None:
        """Classifications are exact-name entries; the resolver does not extrapolate."""
        cls = {"SyntheticLocalFn": dc.Exemption(dc.CATEGORY_CRATE_LOCAL)}
        na = {"SyntheticLocalFn": dc.CRATE_LOCAL_EXPORT}
        result = dc.compare({}, {}, {}, {}, [alias("SyntheticLocalFn"),
                                             alias("ZzFourteenthFn")],
                            classification=cls, not_a_dispatch=na)
        self.assertEqual(len(result["signatures"]["exempt_crate_local"]), 1)
        self.assertEqual([r["alias"] for r in result["signatures"]["unlinked"]],
                         ["ZzFourteenthFn"])

    def test_classification_without_an_exemption_entry_is_a_problem(self) -> None:
        """A classification that is missing from `NOT_A_DISPATCH` cannot silently exempt."""
        cls = {"ZzOrphanFn": dc.Exemption(dc.CATEGORY_CRATE_LOCAL)}
        result = dc.compare({}, {}, {}, {}, [alias("ZzOrphanFn")],
                            classification=cls, not_a_dispatch={})
        self.assertTrue([p for p in result["problems"]
                         if p.get("key") == "ZzOrphanFn"
                         and "not in `NOT_A_DISPATCH`" in p["problem"]])
        self.assertEqual(result["signatures"]["exempt_crate_local"], [])


class ExemptionNegativeControl(unittest.TestCase):
    """A classification may not hide an alias the convention still resolves."""

    def _hidden(self):
        by_key = {dc.authority_key("OSSL_FUNC_zz_hidden_fn"): ["OSSL_FUNC_zz_hidden_fn"]}
        na = {"ZzHiddenFn": dc.CRATE_LOCAL_EXPORT}
        cls = {"ZzHiddenFn": dc.Exemption(dc.CATEGORY_CRATE_LOCAL)}
        return by_key, na, cls

    def test_classified_name_with_a_real_typedef_is_refused(self) -> None:
        by_key, na, cls = self._hidden()
        targets, how, reason = dc.resolve(alias("ZzHiddenFn"), by_key,
                                          classification=cls, not_a_dispatch=na)
        self.assertEqual((targets, how, reason), ([], "refused", None))

    def test_refusal_is_reported_and_never_exempted(self) -> None:
        _by_key, na, cls = self._hidden()
        fn_types = {"OSSL_FUNC_zz_hidden_fn": AUTH}
        typedefs = {"OSSL_FUNC_zz_hidden_fn": AUTH}
        result = dc.compare({}, fn_types, typedefs, {}, [alias("ZzHiddenFn")],
                            classification=cls, not_a_dispatch=na)
        self.assertEqual([r["alias"] for r in result["signatures"]["refused_exemptions"]],
                         ["ZzHiddenFn"])
        self.assertEqual(result["signatures"]["not_a_dispatch"], [])
        self.assertEqual(result["signatures"]["exempt_crate_local"], [])
        self.assertTrue([p for p in result["problems"]
                         if p.get("alias") == "ZzHiddenFn"])

    def test_unclassified_hidden_name_would_but_does_not_exempt(self) -> None:
        """Without a classification the name links by convention, so nothing is hidden."""
        by_key, _na, _cls = self._hidden()
        targets, how, reason = dc.resolve(alias("ZzHiddenFn"), by_key)
        self.assertEqual(targets, ["OSSL_FUNC_zz_hidden_fn"])
        self.assertEqual(how, "convention")
        self.assertIsNone(reason)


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
