#!/usr/bin/env python3
"""Controls for `forensics/tools/frc_callsites.py` (FRC-5).

The inventory is only worth anything if its parser is correct, if it refuses a
site without a disposition, and if two runs over the same inputs are
byte-identical.  These controls use synthetic objdump / nm / source text, never
the repository's DSO, and add one firing control per refusal code that has a
mechanical trigger.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import frc_callsites as f5  # noqa: E402

CALLER = "_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith15run_mont_ladder"
MUL = "_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith17mont_mul_fallible"
LADDER = "_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith20mont_mul_ladder_into"

OBJDUMP = f"""\
dso:     file format elf64-x86-64

Disassembly of section .text:

0000000000161120 <{MUL}>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000192c30 <{LADDER}>:
  192c30:\tsub    $0x8,%rsp
  192c37:\tret

0000000000200000 <{CALLER}>:
  200000:\tcall   161120 <{MUL}>
  200005:\tcall   192c30 <{LADDER}>
  20000a:\tcall   *%rax
  20000b:\tret
"""

NM = f"""\
0000000000161120 0000000000000717 t {MUL}
0000000000192c30 0000000000002431 t {LADDER}
"""

SOURCE = {
    "src/bn/arith.rs": [
        "fn run_mont_ladder(a: &[u64], m: &[u64]) -> bool {",
        "    let n0 = 0u64;",
        "    mont_mul_fallible(a, a, m, n0);",
        "    mont_mul_ladder_into(a, a, &mut [], m, n0, &mut [], &mut []);",
        "    true",
        "}",
        "",
        "#[cfg(test)]",
        "mod tests {",
        "    #[test]",
        "    fn a_test() {",
        "        mont_n0(1u64);",
        "    }",
        "}",
    ],
}


def _document() -> dict:
    return f5.derive_inventory(
        OBJDUMP, NM, SOURCE, f5.EXPECTED_SHA256, "929a451c16f821efeabe38bd17f06ccf96193b6c")


class Parser(unittest.TestCase):
    def test_direct_edges_are_resolved_to_kernels(self) -> None:
        kernels = f5.parse_nm(NM, ("mont_mul_fallible", "mont_mul_ladder_into"))
        parsed = f5.parse_objdump(OBJDUMP, kernels)
        edges = sorted((e["address"], e["callee"]) for e in parsed["edges"])
        self.assertEqual(edges, [
            ("0x200000", "mont_mul_fallible"),
            ("0x200005", "mont_mul_ladder_into"),
        ])

    def test_indirect_call_is_recorded_but_unresolved(self) -> None:
        kernels = f5.parse_nm(NM, ("mont_mul_fallible", "mont_mul_ladder_into"))
        parsed = f5.parse_objdump(OBJDUMP, kernels)
        self.assertEqual([i["resolved_callee"] for i in parsed["indirect"]], [None])

    def test_source_call_sites_classify_test_only(self) -> None:
        sites = f5.source_call_sites(SOURCE, f5.KERNELS + f5.INLINED_HELPERS)
        by_line = {(s["line"], s["callee"]): s for s in sites}
        self.assertEqual(by_line[(3, "mont_mul_fallible")]["test_only"], False)
        self.assertEqual(by_line[(4, "mont_mul_ladder_into")]["test_only"], False)
        self.assertEqual(by_line[(12, "mont_n0")]["test_only"], True)


class Validation(unittest.TestCase):
    def _base(self) -> dict:
        return {
            "schema": f5.SCHEMA,
            "dso": {"sha256": f5.EXPECTED_SHA256},
            "sites": [{
                "provenance": "object", "location": "0x1", "caller": "f",
                "callee": "mont_mul_fallible", "disposition": "BLOCKED",
                "obligation": "FRC-1 / FRC-2 not discharged",
            }],
            "counts": {"total": 1, "discharged": 0, "excluded": 0, "blocked": 1},
        }

    def test_site_without_disposition_is_refused(self) -> None:
        doc = self._base()
        del doc["sites"][0]["disposition"]
        self.assertTrue(any(r.code == f5.FRC5_SITE_NO_DISPOSITION
                            for r in f5.validate(doc)))

    def test_discharged_is_refused(self) -> None:
        doc = self._base()
        doc["sites"][0]["disposition"] = "DISCHARGED"
        self.assertTrue(any(r.code == f5.FRC5_DISCHARGED_UNSUPPORTED
                            for r in f5.validate(doc)))

    def test_excluded_without_witness_is_refused(self) -> None:
        doc = self._base()
        doc["sites"][0]["disposition"] = "EXCLUDED"
        doc["sites"][0].pop("obligation", None)
        doc["counts"] = {"total": 1, "discharged": 0, "excluded": 1, "blocked": 0}
        self.assertTrue(any(r.code == f5.FRC5_EXCLUDED_WITHOUT_WITNESS
                            for r in f5.validate(doc)))

    def test_blocked_without_obligation_is_refused(self) -> None:
        doc = self._base()
        doc["sites"][0].pop("obligation")
        self.assertTrue(any(r.code == f5.FRC5_BLOCKED_WITHOUT_OBLIGATION
                            for r in f5.validate(doc)))

    def test_count_mismatch_is_refused(self) -> None:
        doc = self._base()
        doc["counts"]["blocked"] = 0
        self.assertTrue(any(r.code == f5.FRC5_COUNT_MISMATCH
                            for r in f5.validate(doc)))

    def test_dso_digest_mismatch_is_refused(self) -> None:
        doc = self._base()
        doc["dso"]["sha256"] = "0" * 64
        self.assertTrue(any(r.code == f5.FRC5_DSO_DIGEST_MISMATCH
                            for r in f5.validate(doc)))


class Derivation(unittest.TestCase):
    def test_no_site_is_discharged_and_counts_sum(self) -> None:
        doc = _document()
        counts = doc["counts"]
        self.assertEqual(counts["discharged"], 0)
        self.assertEqual(counts["total"], len(doc["sites"]))
        self.assertEqual(counts["total"],
                         counts["discharged"] + counts["excluded"] + counts["blocked"])
        self.assertEqual(counts["object"], 2)
        self.assertEqual(counts["source"], 3)

    def test_two_runs_are_byte_identical(self) -> None:
        first = json.dumps(_document(), indent=1, sort_keys=True)
        second = json.dumps(_document(), indent=1, sort_keys=True)
        self.assertEqual(first, second)

    def test_object_sites_are_blocked_and_source_test_site_excluded(self) -> None:
        doc = _document()
        by_loc = {s["location"]: s for s in doc["sites"]}
        self.assertEqual(by_loc["0x200000"]["disposition"], "BLOCKED")
        self.assertEqual(by_loc["0x200005"]["disposition"], "BLOCKED")
        self.assertEqual(by_loc["src/bn/arith.rs:12"]["disposition"], "EXCLUDED")


class CommandLine(unittest.TestCase):
    def test_self_test_exits_zero(self) -> None:
        self.assertEqual(f5._self_test(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
