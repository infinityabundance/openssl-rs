#!/usr/bin/env python3
"""Controls for the ct_release_gate witness table and matrix contracts.

These are cheap, host-only checks.  They do not run valgrind or a court: the
point is that the fail-closed rules -- witness acceptance (symbol *and*
instruction address *and* caller frames *and* DSO digest), unclassified
contexts, the recombination-scoped BN_sub/BN_mul class, and the mandatory
matrix -- behave as the release gate documents.

Run directly (`python3 forensics/tools/tests/test_ct_release_gate.py`) or with
`python3 -m unittest forensics.tools.tests.test_ct_release_gate`.
"""

from __future__ import annotations

import contextlib
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import ct_release_gate as gate  # noqa: E402

DIGEST = "a" * 64
OTHER = "b" * 64
CURRENT = "d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a"
CANARY = "9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86"


def symmetric_witness() -> gate.Witness:
    return gate.Witness(
        DIGEST, "rsa", r"\bBN_bn2binpad\b", gate.AUTHORISED_BOUNDARY,
        "public-signature export: fixed-width result encoding",
        0x4A80779, 0x4A80779,
        ((r"\bopenssl_rs::rsa::ossl::rsa_ossl_private_encrypt\b",
          0x4DCA219, 0x4DCA219),),
    )


def frames(addr=0x4A80779, caller_addr=0x4DCA219,
           top="BN_bn2binpad (in /work/libcrypto.so.3)",
           caller=("openssl_rs::rsa::ossl::rsa_ossl_private_encrypt "
                   "(in /work/libcrypto.so.3)")):
    return [gate.Frame(addr, top), gate.Frame(caller_addr, caller)]


INLINE_MARKER = (
    r"UnknownInlinedFun \(library/core/src/slice/iter/macros\.rs:407\)"
)
INLINE_ADDR = 0x4CFF9D9
INLINE_CALLER_ADDR = 0x4D54029


def inlined_witness() -> gate.Witness:
    return gate.Witness(
        DIGEST, "rsa", INLINE_MARKER, gate.AUTHORISED_BOUNDARY,
        "public-signature export: fixed-width result encoding",
        INLINE_ADDR, INLINE_ADDR,
        ((r"padded_bytes\ \(bignum\.rs:1888\)", INLINE_ADDR, INLINE_ADDR),
         (r"BN_bn2binpad\ \(bignum\.rs:1910\)", INLINE_ADDR, INLINE_ADDR),
         (r"openssl_rs::rsa::ossl::rsa_ossl_private_encrypt\ \(ossl\.rs:1149\)",
          INLINE_CALLER_ADDR, INLINE_CALLER_ADDR)),
        inline_top=True,
    )


def inlined_frames(addr=INLINE_ADDR, caller_addr=INLINE_CALLER_ADDR):
    return [
        gate.Frame(addr, "UnknownInlinedFun "
                        "(library/core/src/slice/iter/macros.rs:407)"),
        gate.Frame(addr, "padded_bytes (bignum.rs:1888)"),
        gate.Frame(addr, "BN_bn2binpad (bignum.rs:1910)"),
        gate.Frame(caller_addr,
                  "openssl_rs::rsa::ossl::rsa_ossl_private_encrypt (ossl.rs:1149)"),
    ]


class WitnessAcceptanceTest(unittest.TestCase):
    def test_exact_witness_accepts(self):
        w, reason = gate.witness_for("rsa", frames(), DIGEST,
                                     (symmetric_witness(),))
        self.assertIsNotNone(w)
        self.assertIsNone(reason)
        self.assertEqual(w.category, gate.AUTHORISED_BOUNDARY)

    def test_address_outside_range_is_unclassified(self):
        # The symbol matches, but the instruction is one byte past the witness.
        w, reason = gate.witness_for("rsa", frames(addr=0x4A8077A), DIGEST,
                                     (symmetric_witness(),))
        self.assertIsNone(w)
        self.assertIn("outside-witness", reason)

    def test_digest_mismatch_is_unclassified(self):
        # A different build cannot reuse the recorded witness.
        w, reason = gate.witness_for("rsa", frames(), OTHER,
                                     (symmetric_witness(),))
        self.assertIsNone(w)
        self.assertIn("unwitnessed-dso", reason)

    def test_caller_change_is_unclassified(self):
        w, reason = gate.witness_for(
            "rsa", frames(caller_addr=0x4DCA21A, caller="other_caller"), DIGEST,
            (symmetric_witness(),))
        self.assertIsNone(w)
        self.assertEqual(reason, "caller-frames-do-not-match-witness")

    def test_inlined_marker_witness_accepts(self):
        # The top frame is an inlined marker with no symbol of its own; the
        # attributed symbol is in the same-address inline prefix and the whole
        # caller chain is recorded.
        w, reason = gate.witness_for("rsa", inlined_frames(), DIGEST,
                                     (inlined_witness(),))
        self.assertIsNotNone(w)
        self.assertIsNone(reason)
        self.assertTrue(w.inline_top)
        self.assertEqual(w.category, gate.AUTHORISED_BOUNDARY)

    def test_new_branch_inside_inlined_region_is_unclassified(self):
        # A secret-bearing branch added to the same inlined region is a new
        # instruction: the recorded extent is one instruction, so it cannot
        # inherit the accepted witness.
        w, reason = gate.witness_for(
            "rsa", inlined_frames(addr=INLINE_ADDR + 1), DIGEST,
            (inlined_witness(),))
        self.assertIsNone(w)
        self.assertIn("outside-witness", reason)

    def test_moved_inlined_context_is_unclassified(self):
        # Same marker and symbol, but the instruction moved within the region.
        w, reason = gate.witness_for(
            "rsa", inlined_frames(addr=INLINE_ADDR + 7), DIGEST,
            (inlined_witness(),))
        self.assertIsNone(w)
        self.assertIn("outside-witness", reason)

    def test_inlined_marker_caller_change_is_unclassified(self):
        w, reason = gate.witness_for(
            "rsa", inlined_frames(caller_addr=INLINE_CALLER_ADDR + 1), DIGEST,
            (inlined_witness(),))
        self.assertIsNone(w)
        self.assertEqual(reason, "caller-frames-do-not-match-witness")

    def test_inlined_marker_requires_same_digest(self):
        w, reason = gate.witness_for("rsa", inlined_frames(), OTHER,
                                     (inlined_witness(),))
        self.assertIsNone(w)
        self.assertIn("unwitnessed-dso", reason)

    def test_unrelated_symbol_is_unclassified(self):
        w, reason = gate.witness_for(
            "rsa", frames(top="openssl_rs::new::secret_branch (in /work/x.so)"),
            DIGEST, (symmetric_witness(),))
        self.assertIsNone(w)
        self.assertEqual(reason, "no-witness-symbol")

    def test_unclassified_is_not_residue_through_measure(self):
        top = "openssl_rs::new::secret_branch (in /work/libcrypto.so.3)"
        log = (
            "==1== Conditional jump or move depends on uninitialised value(s)\n"
            f"==1==    at 0x1: {top}\n"
            "==1==    by 0x2: caller (in /work/libcrypto.so.3)\n"
            "==1==\n"
            "==1== ERROR SUMMARY: 1 errors from 1 contexts\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
            f.write(log)
            f.flush()
            row = gate.Row("entry", "rsa-crt", "ct_rsa", "crt", "x",
                           profile="rsa")
            row.measure(Path(f.name), dso_sha256=DIGEST,
                        witnesses=(symmetric_witness(),))
        self.assertEqual(len(row.unclassified), 1)
        self.assertIn("secret_branch", row.unclassified[0])
        self.assertEqual(row.unclassified_reasons, ["no-witness-symbol"])

    def test_known_context_is_classified_only_with_matching_address(self):
        log = (
            "==1== Conditional jump or move depends on uninitialised value(s)\n"
            "==1==    at 0x4A80779: BN_bn2binpad (in /work/libcrypto.so.3)\n"
            "==1==    by 0x4DCA219: openssl_rs::rsa::ossl::rsa_ossl_private_encrypt (in /work/libcrypto.so.3)\n"
            "==1==\n"
            "==1== ERROR SUMMARY: 1 errors from 1 contexts\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
            f.write(log)
            f.flush()
            row = gate.Row("entry", "rsa-crt", "ct_rsa", "crt", "x",
                           profile="rsa")
            row.measure(Path(f.name), dso_sha256=DIGEST,
                        witnesses=(symmetric_witness(),))
        self.assertEqual(row.classified, {gate.AUTHORISED_BOUNDARY: 1})
        self.assertEqual(row.unclassified, [])
        self.assertEqual(len(row.witness_hits), 1)


class RecombinationTest(unittest.TestCase):
    def test_variable_time_bn_sub_in_recombination_fires(self):
        frames = [
            "BN_sub (in /work/libcrypto.so.3)",
            "openssl_rs::rsa::ossl::rsa_ossl_mod_exp (in /work/libcrypto.so.3)",
            "run_crt (ct_rsa.c:181)",
        ]
        self.assertTrue(gate.is_recombination_context(frames[0], frames))

    def test_fixed_width_fault_decision_is_not_recombination(self):
        frames = [
            "openssl_rs::rsa::ossl::rsa_ossl_mod_exp (in /work/libcrypto.so.3)",
            "openssl_rs::rsa::ossl::rsa_ossl_private_encrypt (in /work/libcrypto.so.3)",
        ]
        self.assertFalse(gate.is_recombination_context(frames[0], frames))

    def test_bn_sub_outside_recombination_is_not_recombination(self):
        frames = [
            "BN_sub (in /work/libcrypto.so.3)",
            "some_unrelated_caller (in /work/libcrypto.so.3)",
        ]
        self.assertFalse(gate.is_recombination_context(frames[0], frames))


class WitnessTableTest(unittest.TestCase):
    def test_table_entries_are_digest_bound(self):
        self.assertTrue(gate.WITNESSES)
        for w in gate.WITNESSES:
            self.assertRegex(w.dso_sha256, r"^[0-9a-f]{64}$")
            self.assertLessEqual(w.lo, w.hi)
            self.assertTrue(w.pattern)

    def test_table_has_no_symbol_only_entry(self):
        # Every witness carries a concrete instruction address and caller chain;
        # an entry with no address would be a symbol-level acceptance.
        for w in gate.WITNESSES:
            self.assertIsInstance(w.lo, int)
            self.assertIsInstance(w.hi, int)

    def test_current_candidate_and_canary_are_witnessed(self):
        # Removing either digest from the table must be a deliberate act that
        # also fails the retained current-candidate / canary controls.
        digests = {w.dso_sha256 for w in gate.WITNESSES}
        self.assertIn(CURRENT, digests)
        self.assertIn(CANARY, digests)

    def test_inlined_marker_entries_record_their_caller_chain(self):
        # An inlined-marker witness is only meaningful with the same-address
        # inline prefix and the outer caller chain recorded.
        inline = [w for w in gate.WITNESSES if w.inline_top]
        self.assertTrue(inline)
        for w in inline:
            self.assertTrue(w.callers)
            self.assertLessEqual(w.lo, w.hi)


class LayoutPortabilityTest(unittest.TestCase):
    """A witness is stored as a load-image offset, not a runtime address."""

    def layout(self):
        dso = gate.ImageLayout("dso", 0x5000000,
                              ((".text", 0, 0x5000000),))
        exe = gate.ImageLayout("exe", 0x100000,
                              ((".text", 0, 0x100000),))
        return dso, exe

    def witness(self, segment=".text"):
        return gate.Witness(
            DIGEST, "rsa", r"\bBN_bn2binpad\b", gate.AUTHORISED_BOUNDARY, "x",
            0x1F000, 0x1F000,
            ((r"\bcaller\b", "dso", 0x2A000, 0x2A000, ".text"),),
            segment=segment,
        )

    def context(self, base):
        return [
            gate.Frame(base + 0x1F000,
                      "BN_bn2binpad (in /work/libcrypto.so.3)"),
            gate.Frame(base + 0x2A000,
                      "caller (in /work/libcrypto.so.3)"),
        ]

    def test_same_witness_matches_two_different_load_bases(self):
        # The absolute addresses differ by 8 MiB; the relative offsets do not.
        dso, exe = self.layout()
        for base in (0x4000000, 0x4800000):
            rel = gate.normalise_context(self.context(base), base, 0x100000,
                                        dso, exe)
            self.assertIsNotNone(rel)
            w, reason = gate.witness_for("rsa", rel, DIGEST, (self.witness(),))
            self.assertIsNotNone(w, reason)

    def test_frame_outside_both_images_is_refused(self):
        dso, exe = self.layout()
        frames = [gate.Frame(0xDEADBEEF, "x (in /work/libcrypto.so.3)")]
        self.assertIsNone(
            gate.normalise_context(frames, 0x4000000, 0x100000, dso, exe))

    def test_wrong_section_is_unclassified(self):
        dso, exe = self.layout()
        rel = gate.normalise_context(self.context(0x4000000), 0x4000000,
                                    0x100000, dso, exe)
        w, reason = gate.witness_for("rsa", rel, DIGEST,
                                     (self.witness(segment=".data"),))
        self.assertIsNone(w)
        self.assertEqual(reason, "section-does-not-match-witness")


class AesGcmPortablePathTest(unittest.TestCase):
    """The ``aes-gcm-portable`` row must prove the *selected* arm.

    The OPENSSL_ia32cap literal only proves the string clears the AES-NI bit.
    The shipped portable arm is constant-pattern, so memcheck silence is shared
    by both arms; acceptance rests on the driver's selected-path marker, which
    is backed by the library's own ``has_aes()`` observable.
    """

    def test_portable_profile_is_distinct_from_the_default_profile(self):
        default = gate.Row("entry", "aes-gcm", "aesgcm_ct", "gcm",
                           "AES-256-GCM", profile="aesgcm")
        portable = gate.Row("entry", "aes-gcm-portable", "aesgcm_ct",
                            "gcm-portable", "AES-256-GCM portable",
                            profile="aesgcm_portable")
        self.assertIn(default.name, gate.REQUIRED_ENTRIES)
        self.assertIn(portable.name, gate.REQUIRED_ENTRIES)
        self.assertNotEqual(default.profile, portable.profile)

    def test_default_profile_witness_cannot_cover_the_portable_row(self):
        # A witness is keyed by profile as well as digest and offset.  A witness
        # recorded for the default AES-GCM row must not cover the portable row.
        witness = gate.Witness(
            DIGEST, "aesgcm", r"\bAES_encrypt\b", gate.KNOWN_RESIDUE, "x",
            0x100, 0x100, ())
        frames = [gate.RelFrame(0x100, "AES_encrypt (in /work/libcrypto.so.3)")]
        covered, reason = gate.witness_for("aesgcm_portable", frames, DIGEST,
                                           (witness,))
        self.assertIsNone(covered)
        self.assertEqual(reason, "no-witness-symbol")

    def test_genuine_portable_selection_is_accepted(self):
        text = "aesgcm_ct.gcm-portable.returned=1 path=portable aes_ni=0\n"
        self.assertEqual(gate.aesgcm_portable_path_proven(text), (True, ""))

    def test_hardware_path_selection_is_refused(self):
        for text in (
            "aesgcm_ct.gcm-portable.portable_path_not_proven "
            "reason=library_aesni_predicate_still_true "
            "ia32cap=~0x0200000000000000\n",
            # The default row's own success line is not a portable proof.
            "aesgcm_ct.gcm.returned=1\n",
            # A portable row that never named the selected path.
            "aesgcm_ct.gcm-portable.returned=1\n",
            # Silence is not proof.
            "",
        ):
            proven, reason = gate.aesgcm_portable_path_proven(text)
            self.assertFalse(proven, text)
            self.assertTrue(reason)

    def test_driver_proves_the_path_not_just_the_literal(self):
        src = (TOOLS.parents[1] / "courts/phase18/timing/aesgcm_ct.c").read_text()
        self.assertIn("EVP_aes_128_cbc_hmac_sha1", src)
        self.assertIn("portable_path_not_proven", src)
        self.assertIn("path=portable", src)


class MatrixTest(unittest.TestCase):
    def test_all_mlkem_parameter_sets_are_required(self):
        for bits in (512, 768, 1024):
            self.assertIn(f"mlkem-decap-{bits}", gate.REQUIRED_ENTRIES)

    def test_rsa_crt_dec_is_required(self):
        self.assertIn("rsa-crt-dec", gate.REQUIRED_ENTRIES)

    def test_required_entries_cover_every_profile(self):
        self.assertIn("ecdsa-sign", gate.REQUIRED_ENTRIES)
        self.assertIn("rsa-noncrt", gate.REQUIRED_ENTRIES)
        self.assertIn("bn-modexp", gate.REQUIRED_ENTRIES)

    def test_aes_gcm_and_its_forced_off_fallback_are_required(self):
        self.assertIn("aes-gcm", gate.REQUIRED_ENTRIES)
        self.assertIn("aes-gcm-portable", gate.REQUIRED_ENTRIES)
        # The fallback literal must actually clear the AES-NI bit (lv0 bit 57);
        # otherwise the "portable" row would silently measure the hardware arm.
        mask = int(gate.AESGCM_PORTABLE_IA32CAP[1:], 16)
        self.assertTrue(mask & (1 << 57))

    def test_new_aes_profiles_have_no_fabricated_attribution(self):
        self.assertEqual(gate.SYMBOL_REGISTRY.get("aesgcm"), [])
        self.assertEqual(gate.SYMBOL_REGISTRY.get("aesgcm_portable"), [])

    def test_p256_fused_cios_and_forced_off_fallback_are_required(self):
        self.assertIn("p256-fused-mul", gate.REQUIRED_ENTRIES)
        self.assertIn("p256-fused-mul-generic", gate.REQUIRED_ENTRIES)
        # The fallback literal must clear LV1 bits 8 (BMI2) and 19 (ADX);
        # otherwise the "generic" row would silently measure the fused arm.
        fields = gate.P256_CIOS_GENERIC_IA32CAP.split(":")
        self.assertEqual(len(fields), 5)
        mask = int(fields[1][1:], 16)
        self.assertTrue(mask & (1 << 8))
        self.assertTrue(mask & (1 << 19))

    def test_p256_fused_subject_cannot_inherit_another_profiles_witness(self):
        # A witness is keyed by profile as well as digest and offset.  A recorded
        # ECDSA witness must not cover the new subject merely because the public
        # entry point is the same.
        witness = gate.Witness(
            DIGEST, "ecdsa", r"\bBN_bin2bn\b", gate.KNOWN_RESIDUE, "x",
            0x100, 0x100, ())
        frames = [gate.RelFrame(0x100, "BN_bin2bn (in /work/libcrypto.so.3)")]
        for profile in ("p256_fused", "p256_generic"):
            covered, reason = gate.witness_for(profile, frames, DIGEST,
                                               (witness,))
            self.assertIsNone(covered)
            self.assertEqual(reason, "no-witness-symbol")

    def test_p256_fused_kernel_context_has_no_registry_attribution(self):
        # The fused kernel itself is not an accepted residue.  A context whose
        # top frame is the kernel must be unclassified until a witness measured
        # on that DSO records it; the registry must not absorb it.
        top = "openssl_rs::ec::p256::cios::mul (in /work/libcrypto.so.3)"
        for profile in ("p256_fused", "p256_generic"):
            self.assertFalse(any(re.search(pattern, top)
                                 for pattern, _category, _why in
                                 gate.SYMBOL_REGISTRY.get(profile, ())))
        frames = [gate.RelFrame(0x500, top)]
        covered, reason = gate.witness_for("p256_fused", frames, DIGEST, ())
        self.assertIsNone(covered)
        self.assertEqual(reason, "no-witness-symbol")

    def test_fused_skip_is_never_a_pass_and_needs_the_exact_reason(self):
        # valgrind 3.19 exposes neither BMI2 nor ADX, so the fused row is a
        # named capability SKIP -- not a PASS, and only with the exact reason.
        row = gate.Row("entry", "p256-fused-mul", "ecdsa_ct", "ecdsa-fused",
                       "ECDSA P-256 sign", profile="p256_fused")
        row.exit_code = gate.CT_SKIP_EXIT
        row.verdict = "SKIP"
        row.skip_reason = gate.JUSTIFIED_SKIPS["p256-fused-mul"]
        self.assertTrue(gate.skip_is_justified(row))

        # A skip on any other row, or with a different reason, is not
        # justified; nor is a skip that merely reused exit 2.
        row.name = "p256-fused-mul-generic"
        self.assertFalse(gate.skip_is_justified(row))
        row.name = "p256-fused-mul"
        row.skip_reason = "something-else"
        self.assertFalse(gate.skip_is_justified(row))
        row.skip_reason = gate.JUSTIFIED_SKIPS["p256-fused-mul"]
        row.exit_code = 2
        self.assertFalse(gate.skip_is_justified(row))

    def test_skip_reason_is_carried_in_the_report(self):
        row = gate.Row("entry", "p256-fused-mul", "ecdsa_ct", "ecdsa-fused",
                       "ECDSA P-256 sign", profile="p256_fused")
        row.exit_code = gate.CT_SKIP_EXIT
        row.verdict = "SKIP"
        row.skip_reason = gate.JUSTIFIED_SKIPS["p256-fused-mul"]
        record = row.as_dict()
        self.assertEqual(record["verdict"], "SKIP")
        self.assertEqual(record["skip_reason"],
                         gate.JUSTIFIED_SKIPS["p256-fused-mul"])

    def test_driver_reports_the_instrument_capability_skip(self):
        # The gate's skip contract and the driver must agree on the sentinel
        # and the exact reason, which now encodes both the policy and the
        # missing instrument capability.
        src = (TOOLS.parents[1] / "courts/phase18/timing/ecdsa_ct.c").read_text()
        self.assertIn(
            "reason=public_operands_only+instrument_cpu_lacks_bmi2_adx", src)
        self.assertEqual(
            gate.JUSTIFIED_SKIPS["p256-fused-mul"],
            "public_operands_only+instrument_cpu_lacks_bmi2_adx")
        self.assertIn("return 77;", src)
        self.assertIn("override_clears_capability", src)

    def test_fused_subject_is_repointed_to_verification(self):
        # The fused row must drive ECDSA verification (public operands), not
        # signing (Secret, generic).  The driver proves the workload, not just
        # that the kernel ran.
        src = (TOOLS.parents[1] / "courts/phase18/timing/ecdsa_ct.c").read_text()
        self.assertIn("ECDSA_do_verify", src)
        self.assertIn("workload=verify", src)
        self.assertIn("public_operands_only=1", src)

    def test_verification_workload_success_line_is_accepted(self):
        text = (
            "ecdsa_ct.base=0x1 ecdsa_do_sign=0x2 off=0x3\n"
            "ecdsa_ct.ecdsa-fused.returned=1 cios=1 "
            "public_operands_only=1 workload=verify\n"
        )
        self.assertEqual(gate.p256_fused_selection_proven(text), (True, ""))

    def test_signing_driven_line_is_refused(self):
        # The superseded signing line has the same cios=1 shape but names no
        # public-operand verification workload; accepting it would attest the
        # wrong subject.
        text = "ecdsa_ct.ecdsa-fused.returned=1 cios=1\n"
        accepted, why = gate.p256_fused_selection_proven(text)
        self.assertFalse(accepted)
        self.assertEqual(why, "signing_workload_refused")

    def test_refusal_marker_is_not_a_selection_proof(self):
        text = (
            "ecdsa_ct.ecdsa-fused.cios_unavailable "
            "reason=public_operands_only+instrument_cpu_lacks_bmi2_adx\n"
        )
        accepted, why = gate.p256_fused_selection_proven(text)
        self.assertFalse(accepted)
        self.assertEqual(why, "fused_selection_not_proven")

    def test_skip_with_wrong_reason_is_refused(self):
        # A skip that drops either half of the reason is not the declared skip.
        for wrong in ("instrument_cpu_lacks_bmi2_adx",
                      "public_operands_only",
                      "public_operands_only+something_else"):
            row = gate.Row("entry", "p256-fused-mul", "ecdsa_ct",
                           "ecdsa-fused", "x", profile="p256_fused")
            row.exit_code = gate.CT_SKIP_EXIT
            row.verdict = "SKIP"
            row.skip_reason = wrong
            self.assertFalse(gate.skip_is_justified(row))

    def test_fused_generic_row_cannot_be_skipped(self):
        # The generic row is the arm that handles secrets; a skip is refused
        # even with the fused row's exact reason and sentinel.
        self.assertNotIn("p256-fused-mul-generic", gate.JUSTIFIED_SKIPS)
        row = gate.Row("entry", "p256-fused-mul-generic", "ecdsa_ct",
                       "ecdsa-generic", "x", profile="p256_generic")
        row.exit_code = gate.CT_SKIP_EXIT
        row.verdict = "SKIP"
        row.skip_reason = gate.JUSTIFIED_SKIPS["p256-fused-mul"]
        self.assertFalse(gate.skip_is_justified(row))

    def test_fused_profile_no_longer_absorbs_signing_contexts(self):
        # The re-pointed row taints no secret; a signing context would mean the
        # wrong workload ran, so the registry must not classify it.
        self.assertEqual(gate.SYMBOL_REGISTRY.get("p256_fused"), [])


class RetentionOnAbortTest(unittest.TestCase):
    """A matrix abort must retain the rows and raw output produced so far."""

    def _run_aborting_matrix(self, tmp: Path) -> list[gate.Row]:
        workdir = tmp / "work"
        workdir.mkdir()
        calls = {"n": 0}

        def fake_stage(name, libcrypto, libssl, workdir):
            libdir = workdir / name / "lib"
            libdir.mkdir(parents=True)
            return libdir

        def fake_subject_rows(workdir, libdir, include):
            return {name: Path("/bin/true")
                    for name in ("ct_bn", "ct_rsa", "ecdsa_ct", "aesgcm_ct")}

        def fake_run_valgrind(binary, args, libdir, log, stdout, timeout,
                              env_extra=None, skip_exit=None):
            calls["n"] += 1
            Path(log).write_text(
                "==1== ERROR SUMMARY: %d errors from 1 contexts\n"
                % (0 if calls["n"] == 1 else 1))
            if calls["n"] == 1:
                Path(stdout).write_text("ok: first subject ran\n")
                return 0
            # The second subject exits 2 before it can produce a measurement.
            Path(stdout).write_text("boom: second subject exited 2\n")
            raise gate.Failure("RG_CT_VALGRIND_EXIT",
                               "second subject exited 2", exit_code=2)

        rows: list[gate.Row] = []
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(gate, "stage_subject", fake_stage))
            stack.enter_context(mock.patch.object(
                gate, "subject_rows", fake_subject_rows))
            stack.enter_context(mock.patch.object(
                gate, "compile_driver", lambda *a, **k: None))
            stack.enter_context(mock.patch.object(
                gate, "run_valgrind", fake_run_valgrind))
            stack.enter_context(mock.patch.object(
                gate, "expect_marker", lambda *a, **k: None))
            stack.enter_context(mock.patch.object(
                gate, "parse_summary", lambda log: (0, 0)))
            stack.enter_context(mock.patch.object(
                gate, "load_bases", lambda stdout: (0x400000, 0x100000)))
            stack.enter_context(mock.patch.object(
                gate.Row, "measure", lambda self, *a, **k: None))
            with self.assertRaises(gate.Failure):
                gate.run_subject(
                    "subject", tmp / "libcrypto.so.3",
                    tmp / "libssl.so.3", tmp / "include", tmp / "canary.so.3",
                    tmp / "rsa.der", workdir, 1, DIGEST, OTHER, rows)
        return rows

    def test_abort_retains_successful_and_failing_rows(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            rows = self._run_aborting_matrix(tmp)
            self.assertEqual([r.name for r in rows], ["bn-modexp", "rsa-crt"])

            report = gate.Report(
                subject={"libcrypto": "libcrypto.so.3",
                         "libssl": "libssl.so.3",
                         "libcrypto_sha256": DIGEST, "libssl_sha256": DIGEST,
                         "workdir": str(tmp / "work"),
                         "rsa_fixture": "rsa.der",
                         "rsa_fixture_sha256": DIGEST},
                canary={"path": "canary.so.3", "sha256": OTHER},
                rows=rows, verdict="FAIL", exit_code=1,
                failure={"code": "RG_CT_VALGRIND_EXIT",
                         "detail": "second subject exited 2"},
            )
            identity = {"gate_identity": "test", "retain_dir": "test"}
            dest = tmp / "runs" / "test"
            # The table is empty because judge() never ran on the aborted matrix.
            gate.retain_records(dest, identity, rows, "", report)

            record = json.loads((dest / "report.json").read_text())
            self.assertEqual([r["name"] for r in record["rows"]],
                             ["bn-modexp", "rsa-crt"])
            ok, failed = record["rows"]
            self.assertEqual(ok["verdict"], "PASS")
            self.assertEqual(ok["exit"], 0)
            self.assertEqual(failed["exit"], 2)
            self.assertEqual(failed["verdict"], "FAIL")
            self.assertEqual(failed["reason"], "RG_CT_VALGRIND_EXIT")

            # Raw output for both the successful and the aborting subject is
            # retained, and the report points at the durable relative copies.
            self.assertEqual((dest / ok["stdout"]).read_text(),
                             "ok: first subject ran\n")
            self.assertEqual((dest / failed["stdout"]).read_text(),
                             "boom: second subject exited 2\n")
            self.assertTrue((dest / failed["log"]).is_file())
            for row in record["rows"]:
                self.assertFalse(Path(row["stdout"]).is_absolute())
                self.assertFalse(Path(row["log"]).is_absolute())


if __name__ == "__main__":
    unittest.main()
