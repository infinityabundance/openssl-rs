#!/usr/bin/env python3
"""Controls for `forensics/tools/p256_spec_check.py`.

The specification's constants must be checkable without the implementation, and
a wrong constant must be detectable. These controls use the checker's own
functions on the committed constants and on one deliberately corrupted constant.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import p256_spec_check as spec  # noqa: E402


class Constants(unittest.TestCase):
    def test_the_committed_constants_pass_every_check(self) -> None:
        self.assertEqual(spec.main(), 0)

    def test_a_corrupted_b_puts_g_off_the_curve(self) -> None:
        original = spec.B
        try:
            spec.B = (original + 1) % spec.P
            self.assertFalse(spec.on_curve((spec.GX, spec.GY)))
        finally:
            spec.B = original
        self.assertTrue(spec.on_curve((spec.GX, spec.GY)))

    def test_order_times_g_is_the_identity(self) -> None:
        self.assertIsNone(spec.multiply(spec.N, (spec.GX, spec.GY)))

    def test_group_law_is_associative_on_a_small_multiple(self) -> None:
        two = spec.multiply(2, (spec.GX, spec.GY))
        three = spec.multiply(3, (spec.GX, spec.GY))
        self.assertEqual(spec.add(two, (spec.GX, spec.GY)), three)


if __name__ == "__main__":
    unittest.main(verbosity=2)
