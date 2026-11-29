#!/usr/bin/env python3
"""Controls for the independent ECDSA reference model."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import p256_ecdsa_model as model  # noqa: E402


class Model(unittest.TestCase):
    def setUp(self) -> None:
        self.private = 0x519B423D715F8B581F4FA8EE59F4771A5B44C8130B4E3EACCA54A56DDA72B464
        self.public = model.public_key(self.private)
        self.message = b"model"
        self.signature = model.sign(self.private, self.message, 0xABCDEF)

    def test_round_trip(self) -> None:
        self.assertTrue(model.verify(self.public, self.message, self.signature))

    def test_tamper_is_rejected(self) -> None:
        r, s = self.signature
        self.assertFalse(model.verify(self.public, self.message, (r, s ^ 1)))

    def test_range_rules(self) -> None:
        r, s = self.signature
        self.assertFalse(model.verify(self.public, self.message, (0, s)))
        self.assertFalse(model.verify(self.public, self.message, (r, 0)))
        self.assertFalse(model.verify(self.public, self.message, (r, model.N)))

    def test_signing_rejects_an_out_of_range_private_key(self) -> None:
        with self.assertRaises(ValueError):
            model.sign(0, b"m", 0x1234)
        with self.assertRaises(ValueError):
            model.sign(model.N, b"m", 0x1234)

    def test_verification_rejects_noncanonical_coordinates(self) -> None:
        r, s = self.signature
        qx, qy = self.public
        self.assertFalse(model.verify((qx + model.P, qy), self.message, (r, s)))
        self.assertFalse(model.verify((qx, qy - model.P), self.message, (r, s)))

    def test_verification_rejects_infinity(self) -> None:
        r, s = self.signature
        self.assertFalse(model.verify(None, self.message, (r, s)))

    def test_out_of_range_private_key(self) -> None:
        with self.assertRaises(ValueError):
            model.public_key(0)
        with self.assertRaises(ValueError):
            model.public_key(model.N)


if __name__ == "__main__":
    unittest.main(verbosity=2)
