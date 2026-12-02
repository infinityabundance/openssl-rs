"""Property tests for the independent ML-KEM (FIPS 203) KEM reference model.

Standard-library ``unittest`` only.  These validate the **spec model** in
``forensics/reference/mlkem_kem_ref.py``: parameter sizes, keygen → encaps →
decaps round-trip, determinism, the implicit-rejection branch, and that
decapsulation of a wrong-but-well-formed ciphertext does not raise.  A mutation
control disables the ``c' == c`` comparison and proves the
implicit-rejection test is sensitive.

They do **not** build, run, or otherwise exercise the Rust crate.  A passing run
says nothing about the Rust KEM, constant-time behaviour, side channels, or
NIST ACVP conformance (any KAT vectors are best-effort and marked UNVERIFIED
when not retrieved).

Run from the repository root:

    python3 -m unittest forensics.reference.test_mlkem_kem_ref -v

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import json
import re
import unittest
import urllib.request
from pathlib import Path

from forensics.reference import keccak_ref as K
from forensics.reference import mlkem_kem_ref as M

REPO_ROOT = Path(__file__).resolve().parents[2]
MOD_RS = REPO_ROOT / "src" / "ml_kem" / "mod.rs"
ARITH_RS = REPO_ROOT / "src" / "ml_kem" / "arith.rs"

#: Set by :meth:`TestKAT.test_kat_optional`; UNVERIFIED unless vectors replay.
KAT_STATUS = "UNVERIFIED"


def _rust_usize(text: str, name: str) -> int:
    """Parse ``name: usize = <int>;`` from a Rust source file."""
    match = re.search(rf"{re.escape(name)}\s*:\s*usize\s*=\s*(\d+)", text)
    if match is None:
        raise AssertionError(f"cannot find {name} in Rust source")
    return int(match.group(1))


def _det(*parts: bytes) -> bytes:
    """A deterministic 32-byte seed from the (audited) SHA3-256 sponge."""
    return K.sha3_256(b"|".join(parts))


def _keypair(name: str, i: int = 0) -> tuple[M.Params, bytes, bytes, bytes]:
    """Deterministic (params, ek, dk, z) for a named set."""
    p = M.params(name)
    tag = name.encode()
    d = _det(b"d", tag, bytes([i]))
    z = _det(b"z", tag, bytes([i]))
    ek, dk = M.keygen(p, d=d, z=z)
    return p, ek, dk, z


class TestParameters(unittest.TestCase):
    """Sizes match both the FIPS formula and the committed Rust constants."""

    def test_sizes(self):
        mod_text = MOD_RS.read_text(encoding="utf-8")
        idx = {"ML-KEM-512": 512, "ML-KEM-768": 768, "ML-KEM-1024": 1024}
        for name, bits in idx.items():
            with self.subTest(set=name):
                p = M.params(name)

                # 1. Source constants equal the model's parameter set.
                self.assertEqual(p.k, _rust_usize(mod_text, f"ML_KEM_{bits}_RANK"))
                self.assertEqual(p.du, _rust_usize(mod_text, f"ML_KEM_{bits}_DU"))
                self.assertEqual(p.dv, _rust_usize(mod_text, f"ML_KEM_{bits}_DV"))

                # 2. eta1 = 3 only for 512, eta2 = 2 always (FIPS 203 §7.1).
                self.assertEqual(p.eta1, 3 if bits == 512 else 2)
                self.assertEqual(p.eta2, 2)

                # 3. Byte-size formulas (FIPS 203 §7.1).
                self.assertEqual(p.ek_bytes, 384 * p.k + 32)
                self.assertEqual(p.dk_bytes, 768 * p.k + 96)
                self.assertEqual(p.ct_bytes, 32 * (p.du * p.k + p.dv))

                # 4. Actually produced objects have exactly those sizes.
                ek, dk = M.keygen(p, d=_det(b"d", name.encode()),
                                  z=_det(b"z", name.encode()))
                self.assertEqual(len(ek), p.ek_bytes)
                self.assertEqual(len(dk), p.dk_bytes)
                _, c = M.encaps(p, ek, m=_det(b"m", name.encode()))
                self.assertEqual(len(c), p.ct_bytes)

        # eta wiring in arith.rs: cbd_3 for 512, cbd_2 otherwise; eta2 = cbd_2.
        arith = ARITH_RS.read_text(encoding="utf-8")
        self.assertRegex(
            arith, r"cbd_3`\s+for\s+ML-KEM-512\s+and\s+`cbd_2`\s+otherwise")
        self.assertRegex(
            arith,
            r"EVP_PKEY_ML_KEM_512[\s\S]{0,120}?cbd_3",
            "cbd1 must select cbd_3 for ML-KEM-512",
        )
        self.assertIn("gencbd_vector(e1, cbd_2", arith)
        self.assertRegex(arith, r"cbd_2\(\s*e2")


class TestArithmetic(unittest.TestCase):
    """The NTT base-case multiply equals an independent negacyclic convolution."""

    @staticmethod
    def _poly(seed: bytes) -> list[int]:
        raw = K.shake256(seed, 2 * M.N)
        return [((raw[2 * i] << 8) | raw[2 * i + 1]) % M.Q for i in range(M.N)]

    def test_poly_mul_matches_schoolbook(self):
        for i in range(2):
            a = self._poly(b"poly-a" + bytes([i]))
            b = self._poly(b"poly-b" + bytes([i]))
            got = M.poly_mul_coeff(a, b)
            want = M.poly_mul_schoolbook(a, b)
            self.assertEqual(got, want, f"NTT product != schoolbook at vector {i}")


class TestRoundTrip(unittest.TestCase):
    """keygen -> encaps -> decaps returns the same shared secret."""

    def test_roundtrip(self):
        plan = [("ML-KEM-512", 4), ("ML-KEM-768", 2), ("ML-KEM-1024", 2)]
        for name, iters in plan:
            p = M.params(name)
            tag = name.encode()
            for i in range(iters):
                with self.subTest(set=name, i=i):
                    d = _det(b"d", tag, bytes([i]))
                    z = _det(b"z", tag, bytes([i]))
                    m = _det(b"m", tag, bytes([i]))
                    ek, dk = M.keygen(p, d=d, z=z)
                    k_send, c = M.encaps(p, ek, m=m)
                    k_recv = M.decaps(p, dk, c)
                    self.assertEqual(k_send, k_recv)


class TestDeterminism(unittest.TestCase):
    """Fixed coins give byte-identical ek, dk, ciphertext and secret."""

    def test_determinism(self):
        p = M.params("ML-KEM-768")
        tag = b"ML-KEM-768"
        d, z, m = _det(b"d", tag), _det(b"z", tag), _det(b"m", tag)
        ek1, dk1 = M.keygen(p, d=d, z=z)
        ek2, dk2 = M.keygen(p, d=d, z=z)
        self.assertEqual(ek1, ek2)
        self.assertEqual(dk1, dk2)
        k1, c1 = M.encaps(p, ek1, m=m)
        k2, c2 = M.encaps(p, ek2, m=m)
        self.assertEqual((k1, c1), (k2, c2))
        self.assertEqual(M.decaps(p, dk1, c1), M.decaps(p, dk2, c2))


class TestImplicitRejection(unittest.TestCase):
    """A tampered ciphertext selects K = J(z || c), deterministically."""

    def _check_implicit_rejection(self, decaps_fn, p, dk, c, true_k):
        """Assert the implicit-rejection contract for three tampered ciphertexts.

        Raises ``AssertionError`` on the first violation; a mutation that
        disables the comparison is expected to trip this.
        """
        positions = [0, len(c) // 2, len(c) - 1]
        observed: list[bytes] = []
        for pos in positions:
            tampered = bytearray(c)
            tampered[pos] ^= 0x01
            tampered = bytes(tampered)
            out = decaps_fn(dk, tampered)
            # (a) no raise reached here, (b) 32 bytes.
            self.assertEqual(len(out), 32)
            # (c) not the true shared secret.
            self.assertNotEqual(out, true_k)
            # (d) deterministic for this (z, c).
            self.assertEqual(out, decaps_fn(dk, tampered))
            # (e) the branch is exactly K = J(z || c), not merely "different".
            self.assertEqual(out, M.implicit_rejection_secret(dk, tampered))
            observed.append(out)
        # A different tampered c gives a different rejected secret.
        self.assertEqual(len(set(observed)), len(observed))

    def test_implicit_rejection(self):
        p, ek, dk, z = _keypair("ML-KEM-512")
        true_k, c = M.encaps(p, ek, m=_det(b"m", b"ML-KEM-512"))
        self.assertEqual(dk[-32:], z)  # the trailing z is the keygen seed
        self._check_implicit_rejection(
            lambda dk_, c_: M.decaps(p, dk_, c_), p, dk, c, true_k)

    def test_mutation_control(self):
        """Disabling the c' == c comparison must break the property above."""
        p, ek, dk, _ = _keypair("ML-KEM-512")
        true_k, c = M.encaps(p, ek, m=_det(b"m", b"ML-KEM-512"))
        always_accept = lambda dk_, c_: M._decaps_impl(p, dk_, c_, True)
        with self.assertRaises(AssertionError):
            self._check_implicit_rejection(always_accept, p, dk, c, true_k)


class TestInvalidCiphertext(unittest.TestCase):
    """Decapsulation of a wrong, well-formed ciphertext never raises."""

    def test_decaps_no_error_on_invalid(self):
        p, ek_a, dk_a, _ = _keypair("ML-KEM-512", 0)
        _, ek_b, _dk_b, _ = _keypair("ML-KEM-512", 1)
        # A ciphertext produced under a different key, same length.
        _k_b, c_other = M.encaps(p, ek_b, m=_det(b"m", b"other"))
        out = M.decaps(p, dk_a, c_other)
        self.assertEqual(len(out), 32)
        self.assertEqual(out, M.implicit_rejection_secret(dk_a, c_other))
        # Arbitrary structurally valid bytes.
        rand = K.shake256(b"invalid-ciphertext", p.ct_bytes)
        out2 = M.decaps(p, dk_a, rand)
        self.assertEqual(len(out2), 32)
        self.assertEqual(out2, M.implicit_rejection_secret(dk_a, rand))


class TestKAT(unittest.TestCase):
    """Best-effort NIST ACVP replay.  UNVERIFIED (never fabricated) if offline."""

    URLS = (
        "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/"
        "gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json",
        "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/"
        "gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json",
    )

    @staticmethod
    def _find_vectors(node, out):
        if isinstance(node, dict):
            keys = set(node)
            if {"d", "z", "ek", "dk"} <= keys:
                out.append(("keygen", node))
            elif {"ek", "m", "c", "k"} <= keys:
                out.append(("encaps", node))
            else:
                for value in node.values():
                    TestKAT._find_vectors(value, out)
        elif isinstance(node, list):
            for value in node:
                TestKAT._find_vectors(value, out)

    @staticmethod
    def _unhex(value):
        try:
            return bytes.fromhex(value)
        except (TypeError, ValueError):
            return None

    def test_kat_optional(self):
        global KAT_STATUS
        doc = None
        for url in self.URLS:
            try:
                with urllib.request.urlopen(url, timeout=3) as resp:  # noqa: S310
                    doc = json.loads(resp.read())
                break
            except Exception:  # offline / blocked / changed URL -> UNVERIFIED
                doc = None
        if doc is None:
            KAT_STATUS = "UNVERIFIED"
            print("\n[KAT] UNVERIFIED: no ACVP vectors retrieved (offline/blocked).")
            return

        candidates: list[tuple[str, dict]] = []
        self._find_vectors(doc, candidates)
        verified = 0
        for kind, vec in candidates:
            if kind == "keygen":
                d, z = self._unhex(vec.get("d")), self._unhex(vec.get("z"))
                ek, dk = self._unhex(vec.get("ek")), self._unhex(vec.get("dk"))
                if None in (d, z, ek, dk) or len(d) != 32 or len(z) != 32:
                    continue
                match = [n for n in M.PARAM_SETS
                         if M.params(n).ek_bytes == len(ek)
                         and M.params(n).dk_bytes == len(dk)]
                if len(match) != 1:
                    continue
                p = M.params(match[0])
                got_ek, got_dk = M.keygen(p, d=d, z=z)
                self.assertEqual(got_ek, ek, "ACVP keygen ek mismatch")
                self.assertEqual(got_dk, dk, "ACVP keygen dk mismatch")
                verified += 1
            else:
                ek, m = self._unhex(vec.get("ek")), self._unhex(vec.get("m"))
                c, k = self._unhex(vec.get("c")), self._unhex(vec.get("k"))
                if None in (ek, m, c, k) or len(m) != 32 or len(k) != 32:
                    continue
                match = [n for n in M.PARAM_SETS
                         if M.params(n).ek_bytes == len(ek)
                         and M.params(n).ct_bytes == len(c)]
                if len(match) != 1:
                    continue
                p = M.params(match[0])
                got_k, got_c = M.encaps(p, ek, m=m)
                self.assertEqual(got_k, k, "ACVP encaps K mismatch")
                self.assertEqual(got_c, c, "ACVP encaps c mismatch")
                verified += 1
            if verified >= 2:
                break
        if verified:
            KAT_STATUS = "VERIFIED"
            print(f"\n[KAT] VERIFIED: replayed {verified} ACVP vector(s).")
        else:
            KAT_STATUS = "UNVERIFIED"
            print("\n[KAT] UNVERIFIED: vectors retrieved but no recognised "
                  "keygen/encaps schema to replay.")


if __name__ == "__main__":
    unittest.main()
