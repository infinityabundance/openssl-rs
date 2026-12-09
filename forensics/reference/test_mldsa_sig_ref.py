"""Execution tests for the independent ML-DSA (FIPS 204) signature model.

Standard-library ``unittest`` only.  These tests exist because the module was
quarantined: its docstring claimed ACVP replay and sign/verify behaviour that had
never been executed.  Every claim below is now a test, and the tests were run.

What is checked
---------------
* The XOF reader's byte stream is identical to a one-shot squeeze, including
  across the 512-byte regrowth boundary (the module's original defect).
* ``ML-DSA-44``, ``-65`` and ``-87`` ``KeyGen`` reproduce the external NIST ACVP
  ``ML-DSA-keyGen-FIPS204`` generated vectors for the replayed subset.
* The external-interface ``Sign`` reproduces the ACVP ``ML-DSA-sigGen-FIPS204``
  signature byte-for-byte, for deterministic (``rnd = 0^32``) and randomised
  vectors.
* A valid signature verifies; a message-mutated and a signature-mutated copy are
  rejected.
* Sizes follow the FIPS 204 packing widths.

Not checked here
----------------
* The ACVP *internal* sigGen vector (``tcId`` 91) supplies ``mu`` directly.  This
  model's entry point is ``sign_internal(sk, M', rnd)`` and cannot reconstruct
  ``M'`` from ``mu``, so that case is reported as skipped, not passed.  The Rust
  differential (`src/ml_dsa/tests_acvp.rs`) covers it through the crate's
  ``msg_is_mu`` path, but that is a separate instrument and not claimed here.
* This is not the Rust implementation, is not constant-time and makes no
  side-channel or forgery-resistance claim.

Run from the repository root:

    python3 -m unittest forensics.reference.test_mldsa_sig_ref -v

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from forensics.reference import keccak_ref as K
from forensics.reference import mldsa_sig_ref as S

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "vectors" / "mldsa_acvp_subset.json"

ZERO_RND = bytes(32)


def load_vectors() -> dict:
    with VECTORS.open(encoding="utf-8") as handle:
        return json.load(handle)


def hx(value: str) -> bytes:
    return bytes.fromhex(value)


def pk_from_sk(p: S.Params, sk: bytes) -> bytes:
    """Re-derive the FIPS 204 public key from a decoded secret key."""
    rho, _key, _tr, s1, s2, _t0 = S.sk_decode(sk, p)
    a_hat = S.expand_a(rho, p)
    s1_hat = [S.R.ntt([v % S.Q for v in poly]) for poly in s1]
    t = S._mat_vec(a_hat, s1_hat, p)
    t = [[(t[i][j] + s2[i][j]) % S.Q for j in range(S.N)] for i in range(p.k)]
    t1 = [[S.R.power2round(v)[0] for v in poly] for poly in t]
    return S.pk_encode(rho, t1)


class XofStreamTest(unittest.TestCase):
    """The reader must be a faithful prefix of the one-shot XOF."""

    def test_stream_equals_one_shot_across_the_regrowth_boundary(self) -> None:
        seed = bytes(range(32))
        want = 4096
        got = S._Xof(seed, K.shake256).read(want)
        self.assertEqual(got, K.shake256(seed, want))
        # The original defect re-emitted byte 0 at offset 512; pin that boundary.
        self.assertNotEqual(got[512:520], got[0:8])

    def test_short_reads_agree_with_one_long_read(self) -> None:
        seed = b"mldsa-xof-stream"
        stream = S._Xof(seed, K.shake256)
        chunked = b"".join(stream.read(3) for _ in range(400))
        self.assertEqual(chunked, K.shake256(seed, 1200))


class AcvpKeyGenTest(unittest.TestCase):
    """External ACVP keyGen expected values, replayed by the model."""

    def test_all_parameter_sets(self) -> None:
        vectors = load_vectors()["keyGen"]
        self.assertEqual(
            sorted({v["parameterSet"] for v in vectors}),
            ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        )
        for vector in vectors:
            with self.subTest(parameterSet=vector["parameterSet"], tcId=vector["tcId"]):
                p = S.get_params(vector["parameterSet"])
                pk, sk = S.keygen(p, hx(vector["seed"]))
                self.assertEqual(pk.hex().upper(), vector["pk"].upper(), "pk")
                self.assertEqual(sk.hex().upper(), vector["sk"].upper(), "sk")


class AcvpSigGenTest(unittest.TestCase):
    """External ACVP sigGen expected values and the rejection properties."""

    def test_external_signatures_match_and_verify(self) -> None:
        vectors = load_vectors()["sigGen"]
        external = [v for v in vectors if v["signatureInterface"] == "external"]
        self.assertEqual(
            sorted({v["parameterSet"] for v in external}),
            ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        )
        for vector in external:
            with self.subTest(parameterSet=vector["parameterSet"], tcId=vector["tcId"]):
                p = S.get_params(vector["parameterSet"])
                sk = hx(vector["sk"])
                msg = hx(vector["message"])
                ctx = hx(vector["context"])
                expected = hx(vector["signature"])
                rnd = ZERO_RND if vector["deterministic"] else hx(vector["rnd"])

                sig = S.sign(p, sk, msg, ctx, rnd=rnd)
                self.assertEqual(
                    sig, expected, "the model must reproduce the ACVP signature"
                )
                self.assertEqual(len(sig), p.sig_len)

                pk = pk_from_sk(p, sk)
                self.assertTrue(S.verify(p, pk, msg, expected, ctx), "valid verifies")

                mutated_msg = bytearray(msg)
                mutated_msg[0] ^= 1
                self.assertFalse(
                    S.verify(p, pk, bytes(mutated_msg), expected, ctx),
                    "a message-mutated signature must be rejected",
                )

                mutated_sig = bytearray(expected)
                mutated_sig[0] ^= 1
                self.assertFalse(
                    S.verify(p, pk, msg, bytes(mutated_sig), ctx),
                    "a signature-mutated signature must be rejected",
                )

    def test_internal_vector_is_reported_as_skipped(self) -> None:
        vectors = load_vectors()["sigGen"]
        internal = [v for v in vectors if v["signatureInterface"] == "internal"]
        self.assertEqual([v["tcId"] for v in internal], [91])
        self.skipTest(
            "ACVP internal sigGen supplies mu directly; the model's "
            "sign_internal(sk, M', rnd) cannot reconstruct M' from mu. "
            "Not covered here; Rust covers it via msg_is_mu in tests_acvp.rs."
        )


class SizeTest(unittest.TestCase):
    """Packing widths imply the published FIPS 204 sizes."""

    def test_derived_sizes(self) -> None:
        expected = {
            "ML-DSA-44": (1312, 2560, 2420),
            "ML-DSA-65": (1952, 4032, 3309),
            "ML-DSA-87": (2592, 4896, 4627),
        }
        for name, (pk_len, sk_len, sig_len) in expected.items():
            p = S.get_params(name)
            with self.subTest(name=name):
                self.assertEqual((p.pk_len, p.sk_len, p.sig_len), (pk_len, sk_len, sig_len))


if __name__ == "__main__":
    unittest.main(verbosity=2)
