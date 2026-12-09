"""Differential and property tests for the independent ML-DSA reference model.

Standard-library ``unittest`` only.  These tests validate the *reference model*
and the *identity of the constants embedded in the Rust crate*; they do not
build, run, or otherwise exercise the Rust code.

Run from the repository root:

    python3 -m unittest forensics.reference.test_mldsa_ref -v

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import random
import re
import unittest
from pathlib import Path

from forensics.reference import mldsa_ref as R

REPO_ROOT = Path(__file__).resolve().parents[2]
TABLES_RS = REPO_ROOT / "src" / "ml_dsa" / "tables.rs"
NTT_RS = REPO_ROOT / "src" / "ml_dsa" / "ntt.rs"


def parse_zeta_table() -> tuple[list[int], Path]:
    """Extract the ``ZETAS_MONTGOMERY`` ``[u32; 256]`` literal from source.

    The authority keeps the table in ``src/ml_dsa/tables.rs`` and ``ntt.rs``
    imports it; the parser reads ``tables.rs`` and falls back to ``ntt.rs``.
    """
    for path in (TABLES_RS, NTT_RS):
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        match = re.search(
            r"ZETAS_MONTGOMERY\s*:\s*\[u32;\s*(\d+)\]\s*=\s*\[(.*?)\];",
            text,
            re.S,
        )
        if match is None:
            continue
        declared = int(match.group(1))
        values = [int(v, 10) for v in re.findall(r"\d+", match.group(2))]
        if len(values) != declared:
            raise AssertionError(
                f"{path}: declared {declared} entries but parsed {len(values)}"
            )
        return values, path
    raise AssertionError("cannot find ZETAS_MONTGOMERY initialiser in source")


def table_mismatches(expected: list[int], actual: list[int]) -> list[tuple[int, int, int]]:
    """Return ``(index, expected, actual)`` for every position that differs."""
    return [
        (i, e, a)
        for i, (e, a) in enumerate(zip(expected, actual))
        if e != a
    ]


class ConstantIdentity(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(R.Q, 8380417)
        self.assertEqual(R.Q, (1 << 23) - (1 << 13) + 1)
        self.assertEqual(R.N, 256)
        self.assertEqual(R.ROOT, 1753)
        self.assertEqual(R.D_BITS, 13)

        # Montgomery constants, derived independently.
        self.assertEqual(R.R, (1 << 32) % R.Q)
        self.assertEqual(R.R, 4193792)
        self.assertEqual(R.R2, 2365951)
        self.assertEqual(R.QINV, pow(R.Q, -1, 1 << 32))
        self.assertEqual(R.QINV, 58728449)
        self.assertEqual((R.Q * R.QINV) % (1 << 32), 1)
        self.assertEqual(R.Q_NEG_INV, (1 << 32) - R.QINV)
        self.assertEqual(R.Q_NEG_INV, 4236238847)

        # Inverse-NTT scaling constant: f = R^2 / n mod q = 41978.
        self.assertEqual(R.DEGREE_INV, pow(R.N, -1, R.Q))
        self.assertEqual(R.DEGREE_INV_MONT, (R.R2 * R.DEGREE_INV) % R.Q)
        self.assertEqual(R.DEGREE_INV_MONT, 41978)

        # Decomposition parameters and hint capacity per FIPS 204.
        self.assertEqual(R.GAMMA1_2POW19, 1 << 19)
        self.assertEqual(R.GAMMA1_2POW17, 1 << 17)
        self.assertEqual(R.GAMMA2_Q_MINUS1_DIV32, (R.Q - 1) // 32)
        self.assertEqual(R.GAMMA2_Q_MINUS1_DIV88, (R.Q - 1) // 88)
        self.assertEqual(R.GAMMA2_Q_MINUS1_DIV32, 261888)
        self.assertEqual(R.GAMMA2_Q_MINUS1_DIV88, 95232)
        self.assertEqual(R.OMEGA, {"ML-DSA-44": 80, "ML-DSA-65": 55, "ML-DSA-87": 75})


class RootOfUnity(unittest.TestCase):
    def test_root_order(self):
        # ζ^256 ≡ -1 and ζ^512 ≡ 1, so ζ has exact order 512.
        self.assertEqual(pow(R.ROOT, 256, R.Q), R.Q - 1)
        self.assertEqual(pow(R.ROOT, 512, R.Q), 1)
        self.assertNotEqual(pow(R.ROOT, 256, R.Q), 1)
        # No proper divisor of 512 gives 1 -> order is exactly 512.
        for d in (1, 2, 4, 8, 16, 32, 64, 128, 256):
            self.assertNotEqual(pow(R.ROOT, d, R.Q), 1, f"order divides {d}")

    def test_zeta_generation(self):
        zetas = R.generate_zetas()
        mont = R.generate_zetas_montgomery()
        self.assertEqual(len(zetas), R.N)
        self.assertEqual(len(mont), R.N)
        self.assertEqual(zetas[0], 1)
        self.assertEqual(mont[0], R.R)
        # Montgomery-form generation via REDC of ζ·R² equals ζ·R mod q.
        for k in (0, 1, 2, 127, 255):
            self.assertEqual(mont[k], (zetas[k] * R.R) % R.Q)
            self.assertEqual(R.montgomery_reduce(zetas[k] * R.R2), (zetas[k] * R.R) % R.Q)


class Montgomery(unittest.TestCase):
    def test_montgomery_reduce(self):
        inv_r = pow(R.R, -1, R.Q)
        # Exhaustive over a small domain, and a large deterministic sample.
        for a in range(0, 1 << 16):
            self.assertEqual(R.montgomery_reduce(a), (a * inv_r) % R.Q)
        rnd = random.Random(0x4D4C4453)  # "MLDS"
        bound = R.Q * R.R
        for _ in range(20000):
            a = rnd.randrange(bound)
            self.assertEqual(R.montgomery_reduce(a), (a * inv_r) % R.Q)
        # R² reduces to R; and REDC is exact integer division by 2^32.
        self.assertEqual(R.montgomery_reduce(R.R2), R.R)

    def test_reduce_helpers(self):
        self.assertEqual(R.reduce_once(0), 0)
        self.assertEqual(R.reduce_once(R.Q - 1), R.Q - 1)
        self.assertEqual(R.reduce_once(R.Q), 0)
        self.assertEqual(R.reduce_once(2 * R.Q - 1), R.Q - 1)
        for a in (0, 1, 2, R.Q // 2, R.Q - 1):
            for b in (0, 1, 2, R.Q // 2, R.Q - 1):
                self.assertEqual(R.mod_sub(a, b), (a - b) % R.Q)


class Ntt(unittest.TestCase):
    def test_ntt_inverse_roundtrip(self):
        n = R.N
        vectors = [
            [0] * n,
            [1] * n,
            [i % R.Q for i in range(n)],
            [R.Q - 1] * n,
            [(7 * i + 3) % R.Q for i in range(n)],
        ]
        rnd = random.Random(0x4E5454)  # "NTT"
        for _ in range(2000):
            vectors.append([rnd.randrange(R.Q) for _ in range(n)])

        for idx, x in enumerate(vectors):
            back = R.inv_ntt(R.ntt(x))
            # Forward NTT is plain; the inverse leaves a net factor R.
            expected = [(xi * R.R) % R.Q for xi in x]
            self.assertEqual(
                back, expected, f"roundtrip mismatch for vector {idx}"
            )


class Decompose(unittest.TestCase):
    def _sample(self) -> list[int]:
        rnd = random.Random(0x4445434F)  # "DECO"
        xs = set(range(0, 4096)) | set(range(R.Q - 4096, R.Q))
        xs |= {0, 1, R.Q - 1, R.Q - 2}
        # Large deterministic stride sample across the whole range.
        xs |= set(range(0, R.Q, 97))
        for _ in range(4000):
            xs.add(rnd.randrange(R.Q))
        return sorted(xs)

    def test_decompose_bounds(self):
        sample = self._sample()
        for gamma2 in (R.GAMMA2_Q_MINUS1_DIV32, R.GAMMA2_Q_MINUS1_DIV88):
            alpha = 2 * gamma2
            m = (R.Q - 1) // alpha
            seen_min = None
            seen_max = None
            # x = gamma2 reaches +gamma2; x = q - gamma2 hits the
            # rp - r0 == q-1 edge case and reaches -gamma2.  Include both so
            # the extreme-bound assertions below are actually exercised.
            for x in sample + [gamma2, R.Q - gamma2]:
                r1, r0 = R.decompose(x, gamma2)
                # Reconstruction modulo q.
                self.assertEqual((r1 * alpha + r0) % R.Q, x % R.Q)
                # FIPS 204 bounds.
                self.assertGreaterEqual(r0, -gamma2)
                self.assertLessEqual(r0, gamma2)
                self.assertGreaterEqual(r1, 0)
                self.assertLess(r1, m)
                # LowBits/HighBits agree with Decompose.
                self.assertEqual(R.highbits(x, gamma2), r1)
                self.assertEqual(R.lowbits(x, gamma2), r0)
                seen_min = r0 if seen_min is None else min(seen_min, r0)
                seen_max = r0 if seen_max is None else max(seen_max, r0)
            # The sample must actually reach both extremes for a real bound check.
            self.assertEqual(seen_min, -gamma2)
            self.assertEqual(seen_max, gamma2)

    def test_power2round(self):
        alpha = 1 << R.D_BITS
        for x in self._sample():
            r1, r0 = R.power2round(x)
            self.assertEqual(r1 * alpha + r0, x)
            self.assertGreater(r0, -(alpha // 2))
            self.assertLessEqual(r0, alpha // 2)
            self.assertGreaterEqual(r1, 0)
            self.assertLess(r1, 1 << (23 - R.D_BITS))


class Hints(unittest.TestCase):
    def test_make_use_hint(self):
        rnd = random.Random(0x4849_4E54)  # "HINT"
        for gamma2 in (R.GAMMA2_Q_MINUS1_DIV32, R.GAMMA2_Q_MINUS1_DIV88):
            for _ in range(10000):
                r = rnd.randrange(R.Q)
                z = rnd.randint(-gamma2, gamma2)
                h = R.make_hint(z, r, gamma2)
                self.assertIn(h, (0, 1))
                # FIPS 204 correctness identity: the hint applied at r+z
                # recovers the high bits of r.
                self.assertEqual(
                    R.use_hint(h, (r + z) % R.Q, gamma2),
                    R.highbits(r, gamma2),
                )
        # Boundary cases: z at +/-gamma2, and hint == 0 returns r1 unchanged.
        for gamma2 in (R.GAMMA2_Q_MINUS1_DIV32, R.GAMMA2_Q_MINUS1_DIV88):
            for z in (-gamma2, gamma2, 0):
                for r in (0, 1, R.Q - 1, gamma2, R.Q - gamma2, R.Q // 2):
                    h = R.make_hint(z, r, gamma2)
                    self.assertEqual(
                        R.use_hint(h, (r + z) % R.Q, gamma2),
                        R.highbits(r, gamma2),
                    )
            self.assertEqual(R.use_hint(0, 12345, gamma2), R.highbits(12345, gamma2))


class ZetaTableMatchesRust(unittest.TestCase):
    def test_zeta_table_matches_rust(self):
        actual, path = parse_zeta_table()
        expected = R.generate_zetas_montgomery()
        self.assertEqual(len(actual), R.N, f"{path}: wrong table length")
        bad = table_mismatches(expected, actual)
        if bad:
            i, e, a = bad[0]
            self.fail(
                f"{path}: zeta table MISMATCH at index {i}: "
                f"expected {e}, actual {a} (total {len(bad)} mismatches)"
            )

    def test_zeta_mutation_control(self):
        # A comparator that never fires would make the differential vacuous.
        expected = R.generate_zetas_montgomery()
        mutated = list(expected)
        index = 100
        mutated[index] = (mutated[index] + 1) % R.Q
        bad = table_mismatches(expected, mutated)
        self.assertEqual(len(bad), 1)
        self.assertEqual(bad[0][0], index)
        self.assertEqual(bad[0][1], expected[index])
        self.assertEqual(bad[0][2], mutated[index])


if __name__ == "__main__":
    unittest.main()
