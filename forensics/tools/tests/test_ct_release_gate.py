#!/usr/bin/env python3
"""Controls for the ct_release_gate classification and matrix contracts.

These are cheap, host-only checks.  They do not run valgrind or a court: the
point is that the fail-closed rules -- unclassified contexts, the
recombination-scoped BN_sub/BN_mul class, and the mandatory matrix -- behave as
the release gate documents.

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


class ClassificationTest(unittest.TestCase):
    def test_authorised_boundary(self):
        top = "BN_bn2binpad (in /work/libcrypto.so.3)"
        self.assertEqual(gate.classify_top("rsa", top),
                         gate.AUTHORISED_BOUNDARY)

    def test_inherent_fault_decision(self):
        top = "openssl_rs::rsa::ossl::rsa_ossl_mod_exp (in /work/libcrypto.so.3)"
        self.assertEqual(gate.classify_top("rsa", top),
                         gate.INHERENT_FAULT)

    def test_known_and_attributed_residue(self):
        top = "openssl_rs::ec::ecdsa_ossl::ecdsa_sign_setup (in /work/libcrypto.so.3)"
        self.assertEqual(gate.classify_top("ecdsa", top),
                         gate.KNOWN_RESIDUE)

    def test_unclassified_is_not_residue(self):
        top = "openssl_rs::new::secret_branch (in /work/libcrypto.so.3)"
        self.assertIsNone(gate.classify_top("rsa", top))
        # A context with no registry entry is the gate's exit-3 case.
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
            row.measure(Path(f.name))
        self.assertEqual(len(row.unclassified), 1)
        self.assertIn("secret_branch", row.unclassified[0])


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

    def test_known_context_is_classified_through_measure(self):
        log = (
            "==1== Conditional jump or move depends on uninitialised value(s)\n"
            "==1==    at 0x1: BN_bn2binpad (in /work/libcrypto.so.3)\n"
            "==1==    by 0x2: caller (in /work/libcrypto.so.3)\n"
            "==1==\n"
            "==1== ERROR SUMMARY: 1 errors from 1 contexts\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
            f.write(log)
            f.flush()
            row = gate.Row("entry", "rsa-crt", "ct_rsa", "crt", "x",
                           profile="rsa")
            row.measure(Path(f.name))
        self.assertEqual(row.classified, {gate.AUTHORISED_BOUNDARY: 1})
        self.assertEqual(row.unclassified, [])

    def test_bn_sub_outside_recombination_is_not_recombination(self):
        frames = [
            "BN_sub (in /work/libcrypto.so.3)",
            "some_unrelated_caller (in /work/libcrypto.so.3)",
        ]
        self.assertFalse(gate.is_recombination_context(frames[0], frames))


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
