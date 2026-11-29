#!/usr/bin/env python3
"""Controls for `forensics/tools/ring_identity.py`.

A decision procedure is only trustworthy if it rejects the nearby false
statement and refuses what it cannot decide. These controls cover both.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import ring_identity as ri  # noqa: E402


class Identities(unittest.TestCase):
    def test_the_residual_connection_is_a_polynomial_identity(self) -> None:
        left, right = ri.check("m*(x*(2-m*x))", "(m*x)*(2-m*x)")
        self.assertEqual(left, right)

    def test_the_wrong_constant_is_not_an_identity(self) -> None:
        left, right = ri.check("m*(x*(3-m*x))", "(m*x)*(2-m*x)")
        self.assertNotEqual(left, right)

    def test_commutativity_and_expansion(self) -> None:
        self.assertEqual(*ri.check("m*x", "x*m"))
        self.assertEqual(*ri.check("(m+x)*(m+x)", "m*m + 2*m*x + x*x"))

    def test_division_is_outside_the_class(self) -> None:
        with self.assertRaises(ri.Refusal) as raised:
            ri.normalise("m/x")
        self.assertEqual(raised.exception.code, ri.RI_OUTSIDE_POLYNOMIAL_CLASS)

    def test_modulus_is_outside_the_class(self) -> None:
        with self.assertRaises(ri.Refusal):
            ri.normalise("(m*x) % 2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
