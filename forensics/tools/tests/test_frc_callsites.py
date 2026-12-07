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

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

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

    def test_distance_separated_register_load_resolves(self) -> None:
        # The hand-disassembled pattern: the load is five instructions before the
        # call, not immediately before it.
        text = f"""\
0000000000161120 <{MUL}>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000200000 <{CALLER}>:
  200000:\tlea    0xffffffffffff1120(%rip),%r12        # 161120 <{MUL}>
  200007:\tmov    $0x1,%ecx
  20000c:\tmov    %r15,%rdx
  20000f:\tcall   *%r12
  200011:\tret
"""
        kernels = f5.parse_nm(NM, ("mont_mul_fallible", "mont_mul_ladder_into"))
        parsed = f5.parse_objdump(text, kernels)
        self.assertEqual(
            [(e["address"], e["callee"], e["kind"]) for e in parsed["edges"]],
            [("0x20000f", "mont_mul_fallible", "register-reaching-def")])
        witness = parsed["edges"][0]["witness"]
        self.assertEqual(witness["slot"], "%r12")
        self.assertEqual(witness["slot_written_at"], "0x200000")
        self.assertEqual(witness["caller"], CALLER)

    def test_register_value_across_a_branch_is_not_resolved(self) -> None:
        # The same load, but a branch can reach the call without it: the definition
        # does not dominate, so the resolver must refuse rather than guess.
        text = f"""\
0000000000161120 <{MUL}>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000200000 <{CALLER}>:
  200000:\tlea    0xffffffffffff1120(%rip),%r12        # 161120 <{MUL}>
  200007:\tje     200020 <{CALLER}+0x20>
  20000d:\tcall   *%r12
  20000f:\tret
  200010:\tnop
  200011:\tret
  200020:\tcall   *%r12
"""
        kernels = f5.parse_nm(NM, ("mont_mul_fallible", "mont_mul_ladder_into"))
        parsed = f5.parse_objdump(text, kernels)
        self.assertEqual(parsed["edges"], [])
        self.assertEqual([i["resolved_callee"] for i in parsed["indirect"]], [None, None])

    def test_rip_relative_slot_resolves_from_relative_relocation(self) -> None:
        text = f"""\
0000000000161120 <{MUL}>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000200000 <{CALLER}>:
  200000:\tcall   *0x1000(%rip)        # 9000 <slot>
  200006:\tret
"""
        document = f5.derive_inventory(
            text, NM, {}, f5.EXPECTED_SHA256, None,
            relocations={0x9000: 0x161120})
        object_sites = [s for s in document["sites"] if s["provenance"] == "object"]
        self.assertEqual(len(object_sites), 1)
        site = object_sites[0]
        self.assertEqual(site["callee"], "mont_mul_fallible")
        self.assertEqual(site["kind"], "rip-relative-memory-slot")
        self.assertEqual(site["witness"]["slot"], "0x9000")
        self.assertIn("R_X86_64_RELATIVE", site["witness"]["slot_written_by"])

    def test_non_rip_memory_indirect_is_not_resolved(self) -> None:
        text = f"""\
0000000000161120 <{MUL}>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000200000 <{CALLER}>:
  200000:\tcall   *0x18(%rax)
  200003:\tcall   *(%rax,%rcx,8)
  200007:\tret
"""
        kernels = f5.parse_nm(NM, ("mont_mul_fallible", "mont_mul_ladder_into"))
        parsed = f5.parse_objdump(text, kernels)
        self.assertEqual(parsed["edges"], [])

    def test_parse_relocations_extracts_relative_addends(self) -> None:
        text = (
            "00000000008f3e20  0000000000000008 R_X86_64_RELATIVE"
            "                         2bca40\n"
            "0000000000601020  0000000900000007 R_X86_64_JUMP_SLOT"
            "     0000000000000000 free@GLIBC_2.2.5 + 0\n")
        self.assertEqual(f5.parse_relocations(text), {0x8F3E20: 0x2BCA40})

    def test_narrow_register_copy_does_not_carry_an_address(self) -> None:
        # A 32-bit copy truncates the address, so it must not be treated as a
        # 64-bit kernel pointer.
        text = f"""\
0000000000161120 <{MUL}>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000200000 <{CALLER}>:
  200000:\tlea    0xffffffffffff1120(%rip),%r12        # 161120 <{MUL}>
  200007:\tmov    %r12d,%eax
  20000a:\tcall   *%rax
  20000c:\tret
"""
        kernels = f5.parse_nm(NM, ("mont_mul_fallible", "mont_mul_ladder_into"))
        parsed = f5.parse_objdump(text, kernels)
        self.assertEqual(parsed["edges"], [])

    def test_implicit_register_write_clears_state(self) -> None:
        # One-operand `imul` writes rax/rdx implicitly; the modelled value must go.
        text = f"""\
0000000000161120 <{MUL}>:
  161120:\tsub    $0x8,%rsp
  161127:\tret

0000000000200000 <{CALLER}>:
  200000:\tlea    0xffffffffffff1120(%rip),%rax        # 161120 <{MUL}>
  200007:\timul   %rbx
  20000a:\tcall   *%rax
  20000c:\tret
"""
        kernels = f5.parse_nm(NM, ("mont_mul_fallible", "mont_mul_ladder_into"))
        parsed = f5.parse_objdump(text, kernels)
        self.assertEqual(parsed["edges"], [])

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

    def test_object_site_without_witness_is_refused(self) -> None:
        doc = self._base()
        self.assertTrue(any(r.code == f5.FRC5_OBJECT_SITE_WITHOUT_WITNESS
                            for r in f5.validate(doc)))
        doc["sites"][0]["witness"] = {"class": "direct-call", "target": "mont_mul_fallible"}
        self.assertFalse(any(r.code == f5.FRC5_OBJECT_SITE_WITHOUT_WITNESS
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


class MissingTool(unittest.TestCase):
    """ID-ABSENT-TOOL: absent is NOT_RUN; present-but-failing is failure."""

    def test_absent_tool_names_the_tool(self) -> None:
        with self.assertRaises(f5.ToolAbsent) as caught:
            f5._run(["frc5-no-such-tool-9c1f"])
        self.assertEqual(caught.exception.tool, "frc5-no-such-tool-9c1f")

    def test_present_but_failing_tool_is_a_failure(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError):
            f5._run([sys.executable, "-c", "raise SystemExit(3)"])

    def test_cli_reports_not_run_naming_the_tool(self) -> None:
        with mock.patch.object(f5, "collect",
                               side_effect=f5.ToolAbsent("objdump")):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = f5.main(["--write", "--root", "."])
        self.assertEqual(code, f5.EXIT_NOT_RUN)
        self.assertIn("NOT_RUN", out.getvalue())
        self.assertIn("objdump", out.getvalue())


class ModuleInventory(unittest.TestCase):
    """Controls for the parameterised, module-scoped indirect-call inventory."""

    OBJDUMP = """\
0000000000300000 <_RNvNtCs1u_10openssl_rs5modes3gcm10crypt_core>:
  300000:\tlea    0x1000(%rip),%rcx        # 301000 <_RNvNtCs1u_10openssl_rs3aes3aes_encrypt_block>
  300007:\tcall   *%rcx
  300009:\tcall   *0x2000(%rip)        # 302000 <memcpy@GLIBC_2.14>
  300010:\tmov    0x8(%rdi),%rax
  300014:\tcall   *%rax
  300016:\tlea    0x2000(%rip),%r8        # 302800 <_switch_table>
  30001d:\tmovslq (%r8,%rcx,4),%rcx
  300021:\tadd    %r8,%rcx
  300024:\tjmp    *%rcx
  300026:\tcall   *%r15
  300030:\tmov    0x4000(%rip),%rax        # 304000 <_RNvNtCs1u_10openssl_rs7runtime3mem7FREE_FN>
  300037:\ttest   %rax,%rax
  300039:\tlea    0x3000(%rip),%rcx        # 303000 <_RNvNtCs1u_10openssl_rs7runtime3mem12default_free>
  300040:\tcmovne %rax,%rcx
  300044:\tcall   *%rcx
  300046:\tret
"""

    NM = """\
0000000000300000 0000000000000100 t openssl_rs::modes::gcm::crypt_core
0000000000301000 0000000000000010 t openssl_rs::aes::aes_encrypt_block
"""

    RELOCATIONS = """\
0000000000302000  0000000100000006 R_X86_64_GLOB_DAT      0000000000000000 memcpy@GLIBC_2.14 + 0
"""

    def _doc(self) -> dict:
        return f5.derive_module_inventory(
            self.OBJDUMP, self.NM,
            f5.parse_relocations_full(self.RELOCATIONS),
            {"TLS-RECORD": ("openssl_rs::modes::",)})

    def test_relocation_split_keeps_relative_and_imports(self) -> None:
        reloc = f5.parse_relocations_full(
            "  302000  0000000100000006 R_X86_64_GLOB_DAT      0 memcpy@GLIBC_2.14 + 0\n"
            "  301000  0000000000000008 R_X86_64_RELATIVE      301000\n")
        self.assertEqual(reloc["imports"], {0x302000: "memcpy"})
        self.assertEqual(reloc["relative"], {0x301000: 0x301000})

    def test_each_mechanism_is_classified_from_its_witness(self) -> None:
        sites = self._doc()["sites"]
        by_site = {site["call_site"]: site for site in sites}
        self.assertEqual(by_site["0x300007"]["class"], "compiler-materialised")
        self.assertEqual(by_site["0x300009"]["class"], "loader-relocation")
        self.assertEqual(by_site["0x300009"]["target_import"], "memcpy")
        self.assertEqual(by_site["0x300014"]["class"], "interface-dispatch")
        self.assertEqual(by_site["0x300014"]["dispatch"], "field-dispatch")
        self.assertEqual(by_site["0x300014"]["field"], {"base": "%rdi", "disp": 8})
        self.assertEqual(by_site["0x300024"]["class"], "compiler-materialised")
        self.assertEqual(by_site["0x300024"]["mechanism"], "jump-table")
        self.assertEqual(by_site["0x300026"]["class"], "unresolved")
        self.assertEqual(by_site["0x300026"]["mechanism"], "incoming-argument")

    def test_allocator_hook_select_is_interface_dispatch(self) -> None:
        site = {s["call_site"]: s for s in self._doc()["sites"]}["0x300044"]
        self.assertEqual(site["class"], "interface-dispatch")
        self.assertEqual(site["mechanism"], "mutable-global")
        self.assertIn("FREE_FN", site["global_symbol"])

    def test_group_summary_counts_sum_to_sites(self) -> None:
        doc = self._doc()
        self.assertEqual(doc["summary"]["TLS-RECORD"]["total"], len(doc["sites"]))
        self.assertEqual(doc["summary"]["TLS-RECORD"]["total"], 6)
        self.assertEqual(doc["summary"]["TLS-RECORD"]["by_class"], {
            "compiler-materialised": 2,
            "interface-dispatch": 2,
            "loader-relocation": 1,
            "unresolved": 1,
        })

    def test_two_runs_are_byte_identical(self) -> None:
        first = json.dumps(self._doc(), indent=1, sort_keys=True)
        second = json.dumps(self._doc(), indent=1, sort_keys=True)
        self.assertEqual(first, second)

    def test_a_function_outside_the_module_filter_is_not_inventoried(self) -> None:
        doc = f5.derive_module_inventory(
            self.OBJDUMP, self.NM, f5.parse_relocations_full(self.RELOCATIONS),
            {"OTHER": ("openssl_rs::provider::kdf",)})
        self.assertEqual(doc["sites"], [])
        self.assertEqual(doc["summary"]["OTHER"]["total"], 0)


class BaseTypeWitness(unittest.TestCase):
    """The interface name must come from the base struct type, not an offset.

    ``ASN1_TEMPLATE.item`` and ``ASN1_ITEM.funcs`` are both at displacement
    ``0x20``.  The old detector named a site from the caller module and the
    displacement, so it conflated distinct structs.  These controls require a
    symbol-backed base witness and refuse to name a type without one.
    """

    OBJDUMP = """\
0000000000310000 <_RNvNtCs1u_10openssl_rs4asn13new14item_embed_new>:
  310000:\tcall   *0x20(%rdi)
  310003:\tret

0000000000311000 <_RNvNtCs1u_10openssl_rs8provider10cipher_gcm14ossl_gcm_dinit>:
  311000:\tcall   *0x20(%rsi)
  311003:\tret

0000000000312000 <_RNvNtCs1u_10openssl_rs4asn13new14named_static_case>:
  312000:\tlea    0x2000(%rip),%rax        # 314000 <ASN1_TEMPLATE_item_table>
  312007:\tcall   *0x20(%rax)
  312009:\tret

0000000000313000 <_RNvNtCs1u_10openssl_rs4asn13new14second_static_case>:
  313000:\tlea    0x2000(%rip),%rcx        # 314100 <ASN1_ITEM_funcs_table>
  313007:\tcall   *0x20(%rcx)
  313009:\tret
"""

    NM = """\
0000000000310000 0000000000000010 t openssl_rs::asn1::new::item_embed_new
0000000000311000 0000000000000010 t openssl_rs::provider::cipher_gcm::ossl_gcm_dinit
0000000000312000 0000000000000010 t openssl_rs::asn1::new::named_static_case
0000000000313000 0000000000000010 t openssl_rs::asn1::new::second_static_case
"""

    def _sites(self) -> dict:
        doc = f5.derive_module_inventory(
            self.OBJDUMP, self.NM,
            f5.parse_relocations_full(""),
            {"X509-PARSE": ("openssl_rs::asn1::",),
             "TLS-RECORD": ("openssl_rs::provider::cipher_gcm",)})
        return {site["call_site"]: site for site in doc["sites"]}

    def test_same_displacement_in_different_structs_is_not_conflated(self) -> None:
        # Both sites read `0x20` from an incoming argument, the exact shape the
        # old detector named from the caller module.  Neither may receive a
        # type name, and the two must not collapse onto one interface.
        sites = self._sites()
        asn1 = f5.interface_name(sites["0x310000"])
        prov = f5.interface_name(sites["0x311000"])
        self.assertEqual(asn1["interface"], "UNIDENTIFIED")
        self.assertEqual(prov["interface"], "UNIDENTIFIED")
        self.assertNotEqual(asn1["interface"], "ASN1_ITEM.funcs")
        self.assertNotEqual(prov["interface"], "PROV_CIPHER_HW")
        self.assertEqual(asn1["base_type_witness"], "unestablished")
        self.assertEqual(sites["0x310000"]["field"]["base"], "%rdi")
        self.assertEqual(sites["0x311000"]["field"]["base"], "%rsi")

    def test_named_static_base_resolves_a_genuine_dispatch(self) -> None:
        # A `lea` of a named static gives the base register a symbol witness, so
        # the site is named by that static.  Positive control: the detector is
        # not merely refusing everything.
        sites = self._sites()
        first = f5.interface_name(sites["0x312007"])
        second = f5.interface_name(sites["0x313007"])
        self.assertEqual(first["base_type_witness"], "named-static")
        self.assertIn("ASN1_TEMPLATE_item_table", first["interface"])
        self.assertEqual(second["base_type_witness"], "named-static")
        self.assertIn("ASN1_ITEM_funcs_table", second["interface"])
        self.assertNotEqual(first["interface"], second["interface"])

    def test_allocator_seam_resolves_from_its_named_global(self) -> None:
        # `runtime::mem::FREE_FN` is a named global; the reaching `mov` names it,
        # so the allocator seam remains identified by a binary witness.
        doc = f5.derive_module_inventory(
            ModuleInventory.OBJDUMP, ModuleInventory.NM,
            f5.parse_relocations_full(ModuleInventory.RELOCATIONS),
            {"TLS-RECORD": ("openssl_rs::modes::",)})
        site = {s["call_site"]: s for s in doc["sites"]}["0x300044"]
        info = f5.interface_name(site)
        self.assertEqual(info["base_type_witness"], "named-global")
        self.assertEqual(info["interface"],
                         "CRYPTO_set_mem_functions allocation hooks")


class CommandLine(unittest.TestCase):
    def test_self_test_exits_zero(self) -> None:
        self.assertEqual(f5._self_test(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
