"""Differential tests for elliptic-curve domain parameters and X25519.

The tests parse the *literal* constants embedded in the Rust crate and
compare them against the standards-derived values in
:mod:`forensics.reference.ec_constants_ref` (FIPS 186-4 / SEC 2 for P-256
and P-384; RFC 7748 for X25519).  A mismatch fails naming the exact field.

Rust source forms handled
-------------------------
* ``src/ec/curve_data.rs`` stores ``_EC_X9_62_PRIME_256V1_DATA`` (276 bytes:
  20-byte seed then 8 x 32-byte big-endian fields ``p || a || b || gx || gy ||
  order || RR_p || RR_n``) and ``_EC_NIST_PRIME_384_DATA`` (308 bytes: 20-byte
  seed then 6 x 48-byte big-endian fields ``p || a || b || gx || gy || order``).
  The transform is: skip ``seed_len`` bytes, then read each ``param_len``-byte
  field big-endian.  Only the first six fields are domain parameters; the last
  two P-256 fields are the nistz256 method's Montgomery constants and are not
  compared here.
* ``src/ec/p256.rs`` stores the field prime and group order as
  ``[Limb; 4]`` **little-endian** ``u64`` limbs; the transform is
  ``sum(limb[i] << (64*i))``.  ``src/ec/p384.rs`` stores the Solinas constant
  ``c = 2^384 - p`` the same way as ``[Limb; 3]``.
* X25519: ``src/ec/curve25519.rs`` does not tabulate ``p`` as one integer; it
  encodes ``p = 2^255 - 19`` as the little-endian limb constant ``P_LO`` used
  by ``fe64_tobytes`` (``2^255 == 19`` fold plus a masked subtraction).  Its
  doubling uses the multiplier ``121666`` on ``BB``, which is algebraically
  the RFC's ``a24 = 121665`` on ``AA`` because ``AA = BB + E``.  The base
  u-coordinate ``9`` is a public input from the caller (§6.1), not a stored
  constant, so it is recorded ``N/A: caller-supplied`` and exercised
  functionally.

Run from the repository root:

    python3 -m unittest forensics.reference.test_ec_constants -v

These tests validate the *spec model and the constant/geometry identity only*.
They do not build or run the Rust crate; they say nothing about the Rust
ladder/point-arithmetic correctness, constant-time behaviour, or full curve
conformance.  The build-time Rust<->model differential is NOT_RUN.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from forensics.reference import ec_constants_ref as R

REPO_ROOT = Path(__file__).resolve().parents[2]
P256_RS = REPO_ROOT / "src" / "ec" / "p256.rs"
P384_RS = REPO_ROOT / "src" / "ec" / "p384.rs"
CURVE_DATA_RS = REPO_ROOT / "src" / "ec" / "curve_data.rs"
CURVE25519_RS = REPO_ROOT / "src" / "ec" / "curve25519.rs"

_HEX = re.compile(r"0x[0-9A-Fa-f_]+")

# Standard parameter dictionaries keyed by the field names the tests report.
P256_STD = {
    "p": R.P256_P, "a": R.P256_A, "b": R.P256_B,
    "gx": R.P256_GX, "gy": R.P256_GY, "n": R.P256_N,
}
P384_STD = {
    "p": R.P384_P, "a": R.P384_A, "b": R.P384_B,
    "gx": R.P384_GX, "gy": R.P384_GY, "n": R.P384_N,
}


def _array_body(path: Path, name: str) -> str:
    text = path.read_text(encoding="utf-8")
    match = re.search(
        rf"(?:static|const)\s+{re.escape(name)}\s*:\s*\[[^\]]*\]\s*=\s*\[(.*?)\];",
        text,
        re.S,
    )
    if match is None:
        raise AssertionError(f"{path}: cannot find the {name} initialiser")
    return match.group(1)


def parse_hex_bytes(path: Path, name: str) -> list[int]:
    """Parse a byte-array initialiser into its byte values, in source order."""
    values = [int(tok.replace("_", ""), 16)
              for tok in _HEX.findall(_array_body(path, name))]
    if not values:
        raise AssertionError(f"{path}: no hex values found for {name}")
    return values


def parse_limbs(path: Path, name: str) -> list[int]:
    """Parse a ``[Limb; N]`` (or ``[u64; N]``) initialiser into ``u64`` values.

    Limb literals may be hex (``0xFFFF_...``), decimal (``1``) or ``u64::MAX``,
    so the body is split on commas rather than scanned only for ``0x`` tokens.
    """
    values: list[int] = []
    for token in _array_body(path, name).split(","):
        token = token.strip()
        if not token:
            continue
        if "u64::MAX" in token:
            values.append((1 << 64) - 1)
        else:
            values.append(int(token.replace("_", ""), 0))
    if not values:
        raise AssertionError(f"{path}: no limbs found for {name}")
    return values


def limbs_le_to_int(limbs: list[int]) -> int:
    """Little-endian radix-2^64 limbs to an integer."""
    return sum(limb << (64 * i) for i, limb in enumerate(limbs))


def fields_from_data(data: list[int], seed_len: int, param_len: int,
                     count: int) -> list[int]:
    """Split a big-endian ``EC_CURVE_DATA`` payload into its integer fields."""
    raw = bytes(data)
    if len(raw) < seed_len + count * param_len:
        raise AssertionError(
            f"curve data has {len(raw)} bytes, need "
            f"{seed_len + count * param_len}")
    return [
        int.from_bytes(raw[seed_len + i * param_len:
                           seed_len + (i + 1) * param_len], "big")
        for i in range(count)
    ]


def p256_curve_data_fields() -> dict[str, int]:
    data = parse_hex_bytes(CURVE_DATA_RS, "_EC_X9_62_PRIME_256V1_DATA")
    p, a, b, gx, gy, n = fields_from_data(data, 20, 32, 6)
    return {"p": p, "a": a, "b": b, "gx": gx, "gy": gy, "n": n}


def p384_curve_data_fields() -> dict[str, int]:
    data = parse_hex_bytes(CURVE_DATA_RS, "_EC_NIST_PRIME_384_DATA")
    p, a, b, gx, gy, n = fields_from_data(data, 20, 48, 6)
    return {"p": p, "a": a, "b": b, "gx": gx, "gy": gy, "n": n}


def parse_p_lo() -> int:
    """Read the little-endian ``P_LO`` limbs (``p = 2^255 - 19``)."""
    body = _array_body(CURVE25519_RS, "P_LO")
    limbs: list[int] = []
    for token in body.split(","):
        token = token.strip()
        if not token:
            continue
        if "u64::MAX" in token:
            limbs.append((1 << 64) - 1)
        else:
            limbs.append(int(token.replace("_", ""), 16))
    if len(limbs) != 4:
        raise AssertionError(f"{CURVE25519_RS}: P_LO is not four limbs")
    return limbs_le_to_int(limbs)


def field_diff(expected: dict[str, int],
               actual: dict[str, int]) -> list[str]:
    """Return the field names that differ (missing fields count as a mismatch)."""
    differences: list[str] = []
    for name, value in expected.items():
        if name not in actual:
            differences.append(f"{name} (absent from crate)")
        elif actual[name] != value:
            differences.append(
                f"{name} (expected 0x{value:x}, crate 0x{actual[name]:x})")
    return differences


class ECConstantsTest(unittest.TestCase):
    """Compare standards-derived EC parameters against the crate's literals."""

    def assert_fields_match(self, curve: str, expected: dict[str, int],
                            actual: dict[str, int]) -> None:
        differences = field_diff(expected, actual)
        if differences:
            self.fail(f"{curve} MISMATCH: " + "; ".join(differences))

    # -- Domain-parameter identity ---------------------------------------

    def test_p256_constants_match(self) -> None:
        self.assert_fields_match("P-256 (curve_data)",
                                 P256_STD, p256_curve_data_fields())
        # Cross-check the independent limb form in p256.rs.
        self.assert_fields_match(
            "P-256 (p256.rs limbs)",
            {"p": R.P256_P, "n": R.P256_N},
            {
                "p": limbs_le_to_int(parse_limbs(P256_RS, "FIELD_MODULUS")),
                "n": limbs_le_to_int(parse_limbs(P256_RS, "ORDER_MODULUS")),
            },
        )

    def test_p384_constants_match(self) -> None:
        self.assert_fields_match("P-384 (curve_data)",
                                 P384_STD, p384_curve_data_fields())
        # The Solinas constant c = 2^384 - p in p384.rs must match.
        solinas = limbs_le_to_int(parse_limbs(P384_RS, "C_LIMBS"))
        self.assert_fields_match(
            "P-384 (p384.rs C_LIMBS)",
            {"2^384 - p": (1 << 384) - R.P384_P},
            {"2^384 - p": solinas},
        )

    def test_p256_base_on_curve(self) -> None:
        generator = R.P256.generator
        self.assertTrue(
            R.P256.is_on_curve(generator),
            "P-256 generator is not on y^2 = x^3 + a*x + b mod p")

    def test_p384_base_on_curve(self) -> None:
        generator = R.P384.generator
        self.assertTrue(
            R.P384.is_on_curve(generator),
            "P-384 generator is not on y^2 = x^3 + a*x + b mod p")

    def test_p256_order(self) -> None:
        # [n]G must be the point at infinity.
        self.assertIsNone(
            R.P256.mul(R.P256_N, R.P256.generator),
            "P-256 [n]G is not the point at infinity")

    def test_p384_order(self) -> None:
        self.assertIsNone(
            R.P384.mul(R.P384_N, R.P384.generator),
            "P-384 [n]G is not the point at infinity")

    # -- X25519 constants -------------------------------------------------

    def test_x25519_constants_match(self) -> None:
        # p = 2^255 - 19, encoded as the little-endian P_LO limbs.
        self.assert_fields_match(
            "X25519 p", {"p": R.X25519_P}, {"p": parse_p_lo()})

        # The crate's doubling multiplier is 121666 on BB.  RFC 7748 a24 is
        # 121665 on AA; AA = BB + E, so the two forms are identical.
        text = CURVE25519_RS.read_text(encoding="utf-8")
        self.assertIn("121666", text,
                      "X25519 a24 multiplier 121666 not found in curve25519.rs")
        self.assert_fields_match(
            "X25519 a24",
            {"a24": R.X25519_A24, "A": R.X25519_A},
            {"a24": 121666 - 1, "A": 4 * R.X25519_A24 + 2},
        )
        self.assertEqual(4 * R.X25519_A24 + 2, R.X25519_A,
                         "RFC relation A = 4*a24 + 2 is broken")

        # base u = 9 is the RFC public input (§6.1), not a stored constant:
        # N/A: caller-supplied.  It is exercised by the functional tests below.

    # -- X25519 functional behaviour --------------------------------------

    def test_x25519_scalar_one_identity(self) -> None:
        # The raw ladder with scalar 1 is the group identity, so [1]P = P.
        base = R.X25519_BASE_U
        self.assertEqual(R.montgomery_ladder(1, base), base,
                         "ladder(scalar=1, u=9) did not return the base u")

        # The public X25519 clamps, so scalar bytes 0x01 become 2^254.
        one = (1).to_bytes(32, "little")
        self.assertEqual(R.decode_scalar(one), 1 << 254,
                         "clamping 0x01 did not yield 2^254")
        self.assertEqual(
            R.x25519_base(one),
            R.montgomery_ladder(1 << 254, base).to_bytes(32, "little"),
            "clamped scalar path disagrees with the raw ladder")

    def test_x25519_commutativity(self) -> None:
        base = R.X25519_BASE_U.to_bytes(32, "little")
        scalars = [
            bytes(range(32)),
            bytes([0x5A]) * 32,
            bytes([(i * 7 + 3) & 0xFF for i in range(32)]),
            bytes([(i * 11 + 1) & 0xFF for i in range(32)]),
        ]
        for i in range(len(scalars)):
            for j in range(i + 1, len(scalars)):
                a, b = scalars[i], scalars[j]
                left = R.x25519(a, R.x25519(b, base))
                right = R.x25519(b, R.x25519(a, base))
                with self.subTest(pair=(i, j)):
                    self.assertEqual(
                        left, right,
                        f"X25519 commutativity failed for scalar pair ({i}, {j})")
                    self.assertNotEqual(left, b"\x00" * 32,
                                        "commutative result was all-zero")

    def test_x25519_rfc7748_kat(self) -> None:
        # Independently fetched from RFC 7748 (rfc-editor.org) on 2026-12-01.
        # §5.2 vectors.
        kat = [
            ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
             "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
             "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
            ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
             "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
             "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
        ]
        for k_hex, u_hex, out_hex in kat:
            with self.subTest(k=k_hex[:8]):
                self.assertEqual(
                    R.x25519(bytes.fromhex(k_hex), bytes.fromhex(u_hex)).hex(),
                    out_hex,
                    "X25519 RFC 7748 §5.2 vector disagrees")

        # §6.1 Diffie-Hellman exchange.
        alice_sk = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        alice_pk = bytes.fromhex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        bob_sk = bytes.fromhex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        bob_pk = bytes.fromhex(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        shared = bytes.fromhex(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        self.assertEqual(R.x25519_base(alice_sk), alice_pk,
                         "alice public key disagrees with RFC 7748 §6.1")
        self.assertEqual(R.x25519_base(bob_sk), bob_pk,
                         "bob public key disagrees with RFC 7748 §6.1")
        self.assertEqual(R.x25519(alice_sk, bob_pk), shared,
                         "alice shared secret disagrees with RFC 7748 §6.1")
        self.assertEqual(R.x25519(bob_sk, alice_pk), shared,
                         "bob shared secret disagrees with RFC 7748 §6.1")

    # -- Mutation controls ------------------------------------------------

    def test_mutation_controls(self) -> None:
        """One independently-generated constant per curve must be detectable."""
        controls = [
            ("P-256", "b", {"p": R.P256_P, "b": R.P256_B}),
            ("P-384", "gx", {"p": R.P384_P, "gx": R.P384_GX}),
            ("X25519", "p", {"p": R.X25519_P}),
        ]
        for curve, field, table in controls:
            with self.subTest(curve=curve, field=field):
                self.assertEqual(field_diff(table, dict(table)), [],
                                 f"{curve}: identical tables reported unequal")
                mutated = dict(table)
                mutated[field] ^= 1
                detected = field_diff(mutated, dict(table))
                self.assertEqual(
                    len(detected), 1,
                    f"{curve}: mutation of {field} was not detected exactly")
                self.assertIn(field, detected[0],
                              f"{curve}: mutation reported under the wrong field")


if __name__ == "__main__":
    unittest.main()
