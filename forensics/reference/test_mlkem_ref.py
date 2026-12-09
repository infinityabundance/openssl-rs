"""Differential and property tests for the independent ML-KEM reference model.

Standard-library ``unittest`` only.  These tests validate the *reference model*
and the *identity of the constants embedded in the Rust crate*; they do not
build, run, or otherwise exercise the Rust code.

Run from the repository root:

    python3 -m unittest forensics.reference.test_mlkem_ref -v

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import random
import re
import unittest
from pathlib import Path

from forensics.reference import mlkem_ref as R

REPO_ROOT = Path(__file__).resolve().parents[2]
TABLES_RS = REPO_ROOT / "src" / "ml_kem" / "tables.rs"
MOD_RS = REPO_ROOT / "src" / "ml_kem" / "mod.rs"


def parse_rust_u16_array(name: str) -> list[int]:
    """Extract a 128-entry ``[u16; 128]`` initialiser literal from tables.rs."""
    text = TABLES_RS.read_text(encoding="utf-8")
    match = re.search(
        rf"{re.escape(name)}\s*:\s*\[u16;\s*(\d+)\]\s*=\s*\[(.*?)\];",
        text,
        re.S,
    )
    if match is None:
        raise AssertionError(f"{TABLES_RS}: cannot find {name} initialiser")
    declared = int(match.group(1))
    values = [int(v, 10) for v in re.findall(r"\d+", match.group(2))]
    if len(values) != declared:
        raise AssertionError(
            f"{name}: declared {declared} entries but parsed {len(values)}"
        )
    return values


def compare_tables(name: str, expected: list[int], actual: list[int]) -> None:
    """Assert element-for-element equality, naming the first mismatch."""
    if len(expected) != len(actual):
        raise AssertionError(
            f"{name}: length {len(expected)} != {len(actual)}"
        )
    for i, (e, a) in enumerate(zip(expected, actual)):
        if e != a:
            raise AssertionError(
                f"{name}: MISMATCH at index {i}: expected {e}, actual {a}"
            )


class TestRoots(unittest.TestCase):
    def test_root_order(self):
        self.assertEqual(R.ROOT, 17)
        self.assertEqual(R.Q, 3329)
        self.assertEqual(R.N, 256)
        # 17 has exact multiplicative order 256 modulo 3329:
        self.assertEqual(pow(R.ROOT, 128, R.Q), R.Q - 1)  # 17^128 ≡ -1
        self.assertEqual(pow(R.ROOT, 256, R.Q), 1)        # 17^256 ≡ 1
        self.assertEqual(R.root_order(), 256)             # exact order
        # 256 is a power of two, so excluding all divisors reduces to ^128 ≠ 1.
        for k in (1, 2, 4, 8, 16, 32, 64):
            self.assertNotEqual(pow(R.ROOT, k, R.Q), 1)
        self.assertEqual(R.INV128, 3303)
        self.assertEqual(R.INV_DEGREE, 3303)              # source INVERSE_DEGREE
        self.assertEqual((128 * R.INV128) % R.Q, 1)

    def test_use_order_is_permutation(self):
        seq = R.use_order_indices()
        self.assertEqual(len(seq), 128)
        self.assertEqual(sorted(seq), list(range(128)))
        self.assertEqual(seq[0], 0)
        self.assertEqual(seq[1], 64)
        self.assertEqual(seq[-1], 1)
        self.assertEqual(
            sorted(R.zetas_inverse_use_order()),
            sorted(R.zetas_inverse_natural()),
        )

    def test_bitrev7(self):
        self.assertEqual(R.bitrev7(0), 0)
        self.assertEqual(R.bitrev7(1), 64)
        self.assertEqual(R.bitrev7(2), 32)
        self.assertEqual(R.bitrev7(64), 1)
        self.assertEqual(R.bitrev7(127), 127)
        for i in range(128):
            self.assertTrue(0 <= R.bitrev7(i) < 128)
            self.assertEqual(R.bitrev7(R.bitrev7(i)), i)


class TestNTT(unittest.TestCase):
    def test_ntt_inverse_roundtrip(self):
        rng = random.Random(0x4D4C4B454D)  # deterministic seed
        vectors = [
            [0] * R.N,
            [R.Q - 1] * R.N,
            [1] * R.N,
            list(range(R.N)),
            [(i * 7 + 3) % R.Q for i in range(R.N)],
        ]
        for _ in range(2000):
            vectors.append([rng.randrange(R.Q) for _ in range(R.N)])
        for x in vectors:
            y = R.ntt(x)
            self.assertEqual(len(y), R.N)
            self.assertTrue(all(0 <= v < R.Q for v in y))
            back = R.inv_ntt(y)
            self.assertEqual(back, [v % R.Q for v in x])

    def test_ntt_is_linear_additive(self):
        # A cheap structural sanity check independent of the roundtrip.
        rng = random.Random(1234)
        a = [rng.randrange(R.Q) for _ in range(R.N)]
        b = [rng.randrange(R.Q) for _ in range(R.N)]
        left = R.ntt([(u + v) % R.Q for u, v in zip(a, b)])
        right = [ (u + v) % R.Q for u, v in zip(R.ntt(a), R.ntt(b)) ]
        self.assertEqual(left, right)


class TestReductions(unittest.TestCase):
    def test_barrett_exhaustive(self):
        # Exhaustive over eight full residue cycles: every residue, every
        # representative up to 8q.
        for x in range(0, R.Q * 8 + 1):
            self.assertEqual(R.barrett_reduce(x), x % R.Q,
                             f"barrett_reduce({x})")
        # Exhaustive signed range: centred reduction is mathematically correct.
        for x in range(-R.Q * 8, R.Q * 8 + 1):
            c = R.centred_reduce(x)
            self.assertTrue(-R.Q // 2 <= c <= R.Q // 2)
            self.assertEqual((c - x) % R.Q, 0)
        # Randomized over the full signed 16-bit range.
        rng = random.Random(0xB17)
        for _ in range(20000):
            x = rng.randrange(-32768, 32768)
            c = R.centred_reduce(x)
            self.assertTrue(-R.Q // 2 <= c <= R.Q // 2)
            self.assertEqual((c - x) % R.Q, 0)
            # Lift into the algorithm's valid nonnegative domain and re-check.
            lift = x % R.Q
            self.assertEqual(R.barrett_reduce(lift), x % R.Q)
        # Randomized large positives over the full stated domain.

    def test_barrett_full_domain(self):
        rng = random.Random(0xB0B)
        hi = R.Q + 2 * R.Q * R.Q  # exclusive upper bound
        for _ in range(20000):
            x = rng.randrange(0, hi)
            self.assertEqual(R.barrett_reduce(x), x % R.Q)
        for x in (hi - 1, hi - 2, R.Q * R.Q, 2 * R.Q * R.Q):
            self.assertEqual(R.barrett_reduce(x), x % R.Q)

    def test_montgomery_reduce(self):
        self.assertEqual(R.QINV, pow(3329, -1, 1 << 16))
        self.assertEqual(R.QINV, 62209)
        rng = random.Random(0x3A9)
        sample = [rng.randrange(-R.Q * R.MONT_R, R.Q * R.MONT_R)
                  for _ in range(50000)]
        sample += [0, 1, -1, R.Q, -R.Q, R.MONT_R, -R.MONT_R]
        for a in sample:
            m = (a * R.QINV) & (R.MONT_R - 1)
            diff = a - m * R.Q
            # Exact integer division: diff is a multiple of R.
            self.assertEqual(diff % R.MONT_R, 0, f"a={a}")
            t = R.montgomery_reduce(a)
            self.assertEqual(t, diff // R.MONT_R)
            # R^{-1} semantics: t·R ≡ a (mod q).
            self.assertEqual((t * R.MONT_R - a) % R.Q, 0, f"a={a}")
            # Inputs in [0, q·R) give a representative with |t| < q.
            if 0 <= a < R.Q * R.MONT_R:
                self.assertLess(abs(t), R.Q)


class TestCompression(unittest.TestCase):
    def test_compress_roundtrip_bounds(self):
        wrong_exceeds = {}
        for d in R.D_WIDTHS:
            bound = (R.Q + (1 << (d + 1)) - 1) // (1 << (d + 1))  # ceil(q/2^{d+1})
            max_err = 0
            max_wrong = 0
            for x in range(R.Q):
                y = R.compress(x, d)
                self.assertTrue(0 <= y < (1 << d), f"d={d} x={x} y={y}")
                rec = R.decompress(y, d)
                self.assertTrue(0 <= rec < R.Q)
                # FIPS 203 measures the error modulo q (centred representative).
                err = abs(R.centred_reduce(rec - x))
                max_err = max(max_err, err)
                self.assertLessEqual(err, bound,
                                     f"d={d} x={x} centred roundtrip error {err} > {bound}")
                # Truncating instead of rounding is a plausible bug.
                wrec = R.decompress(R.compress_truncate(x, d), d)
                max_wrong = max(max_wrong, abs(R.centred_reduce(wrec - x)))
            self.assertLessEqual(max_err, bound)
            wrong_exceeds[d] = max_wrong > bound
        # The bound is not vacuous: truncation violates it for at least one d.
        self.assertTrue(any(wrong_exceeds.values()),
                        f"truncation never exceeded the bound: {wrong_exceeds}")

    def test_compress_edges_and_parameter_widths(self):
        for d in R.D_WIDTHS:
            self.assertEqual(R.compress(0, d), 0)
            self.assertEqual(R.decompress(0, d), 0)
            # Every output stays inside its declared codomain.
            for x in (0, 1, R.Q // 2, R.Q - 1):
                self.assertTrue(0 <= R.compress(x, d) < (1 << d))
                self.assertTrue(0 <= R.decompress(R.compress(x, d), d) < R.Q)
        # Parameter-set widths from source: du,dv ∈ {10,4} and {11,5}.
        for name, p in R.PARAM_SETS.items():
            for width in (p["du"], p["dv"]):
                self.assertIn(width, (4, 5, 10, 11), name)


class TestSourceConstants(unittest.TestCase):
    def test_source_constants(self):
        tables = TABLES_RS.read_text(encoding="utf-8")
        mod = MOD_RS.read_text(encoding="utf-8")
        self.assertRegex(tables, r"ML_KEM_PRIME:\s*u32\s*=\s*3329")
        self.assertRegex(mod, r"ML_KEM_DEGREE:\s*usize\s*=\s*256")
        self.assertRegex(mod, r"INVERSE_DEGREE:\s*u16\s*=\s*\(ML_KEM_PRIME - 2 \* 13\)")
        self.assertRegex(mod, r"BARRETT_SHIFT:\s*u32\s*=\s*2 \* LOG2PRIME")
        self.assertRegex(mod, r"LOG2PRIME:\s*u32\s*=\s*12")
        self.assertRegex(mod, r"KHALFPRIME:\s*u16\s*=\s*\(\(ML_KEM_PRIME - 1\) / 2\)")
        # Definitions resolve to the reference values.
        self.assertEqual(R.Q, 3329)
        self.assertEqual(R.N, 256)
        self.assertEqual(R.INV_DEGREE, (3329 - 2 * 13))
        self.assertEqual(R.BARRETT_SHIFT, 24)
        self.assertEqual(R.KBARRETT_MULTIPLIER, 5039)
        self.assertEqual(R.KHALFPRIME, 1664)
        self.assertEqual(R.KBARRETT_MULTIPLIER, (1 << 24) // 3329)


class TestZetaTableIdentity(unittest.TestCase):
    """The drift detector: Rust literals vs independent generation."""

    def test_zeta_table_matches_rust(self):
        compare_tables(
            "KNTT_ROOTS",
            R.zetas_forward(),
            parse_rust_u16_array("KNTT_ROOTS"),
        )
        compare_tables(
            "KINVERSE_NTT_ROOTS (use-order)",
            R.zetas_inverse_use_order(),
            parse_rust_u16_array("KINVERSE_NTT_ROOTS"),
        )
        compare_tables(
            "KMOD_ROOTS",
            R.zetas_mod(),
            parse_rust_u16_array("KMOD_ROOTS"),
        )

    def test_zeta_mutation_control(self):
        # Prove the comparison routine is sensitive: flip one value and the
        # comparator must report a mismatch at that index.
        for name, gen in (
            ("KNTT_ROOTS", R.zetas_forward()),
            ("KMOD_ROOTS", R.zetas_mod()),
            ("KINVERSE_NTT_ROOTS", R.zetas_inverse_use_order()),
        ):
            actual = parse_rust_u16_array(name)
            compare_tables(name, gen, actual)  # baseline: matches
            mutated = list(gen)
            bad_index = 7
            mutated[bad_index] = (mutated[bad_index] + 1) % R.Q
            with self.assertRaises(AssertionError) as ctx:
                compare_tables(f"{name} (mutated)", mutated, actual)
            self.assertIn(f"index {bad_index}", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
