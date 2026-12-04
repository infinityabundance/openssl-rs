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

import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import ct_release_gate as gate  # noqa: E402

DIGEST = "a" * 64
OTHER = "b" * 64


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
        self.assertIn(
            "a64e009ecfd47eca7754ab60a3e4f210ac5c0d54567775dedd3b1a1ce0863c26",
            digests)
        self.assertIn(
            "9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86",
            digests)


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


if __name__ == "__main__":
    unittest.main()
