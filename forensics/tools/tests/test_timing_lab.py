#!/usr/bin/env python3
"""Controls for `forensics/tools/timing_lab.py` (FRC-3, in-house harness).

The harness is only useful if its detector fires on a deliberately
data-dependent loop and stays quiet on a fixed-cost loop, over a small
deterministic sample, and if its refusals (low sample count, loaded machine,
bad trim) are real.  These controls call the library directly — no subprocess,
no real `/proc` — and keep the whole module under ten seconds.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import timing_lab as lab  # noqa: E402

BAND = 4.5
SAMPLES = 64
SEED = 1
WARMUP = 5


class DetectorControls(unittest.TestCase):
    def test_negative_control_exceeds_the_band(self) -> None:
        summary = lab.summarize(
            lab.run_control("negative", SAMPLES, seed=SEED, warmup=WARMUP),
            band=BAND,
            min_samples=10,
            trim_fraction=0.05,
        )
        self.assertEqual(summary["verdict"], "LEAK")
        self.assertGreaterEqual(abs(summary["t"]), BAND)

    def test_positive_control_stays_below_the_band(self) -> None:
        summary = lab.summarize(
            lab.run_control("positive", SAMPLES, seed=SEED, warmup=WARMUP),
            band=BAND,
            min_samples=10,
            trim_fraction=0.05,
        )
        self.assertEqual(summary["verdict"], "CLEAN")
        self.assertLess(abs(summary["t"]), BAND)


class RefusalControls(unittest.TestCase):
    def test_few_samples_refuses_to_report(self) -> None:
        summary = lab.summarize(
            lab.run_control("negative", 20, seed=SEED, warmup=0),
            band=BAND,
            min_samples=30,
            trim_fraction=0.0,
        )
        self.assertEqual(summary["verdict"], "REFUSED")

    def test_loaded_machine_refuses(self) -> None:
        ok, refusal = lab.check_load({"some_avg10": 0.9}, threshold=0.5)
        self.assertFalse(ok)
        self.assertIsNotNone(refusal)
        self.assertEqual(refusal.code, lab.LAB_LOADED)

    def test_quiet_machine_is_accepted(self) -> None:
        ok, refusal = lab.check_load({"some_avg10": 0.1}, threshold=0.5)
        self.assertTrue(ok)
        self.assertIsNone(refusal)

    def test_unreadable_pressure_refuses(self) -> None:
        ok, refusal = lab.check_load(None, threshold=0.5)
        self.assertFalse(ok)
        self.assertEqual(refusal.code, lab.LAB_LOADED)

    def test_bad_trim_fraction_refuses(self) -> None:
        with self.assertRaises(lab.Refusal) as caught:
            lab.trim([1.0, 2.0], 0.6)
        self.assertEqual(caught.exception.code, lab.LAB_BAD_TRIM)


class ParsingControls(unittest.TestCase):
    def test_pressure_line_parsed(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("some avg10=0.01 avg60=0.02 avg300=0.03 total=42\n")
            handle.write("full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
            path = handle.name
        self.addCleanup(lambda: Path(path).unlink(missing_ok=True))
        pressure = lab.read_cpu_pressure(path)
        self.assertEqual(pressure["some_avg10"], 0.01)
        self.assertEqual(pressure["some_avg60"], 0.02)
        self.assertEqual(pressure["full_avg10"], 0.0)

    def test_sha256_file_matches_stdlib(self) -> None:
        with tempfile.NamedTemporaryFile("wb", delete=False) as handle:
            handle.write(b"control\n")
            path = handle.name
        self.addCleanup(lambda: Path(path).unlink(missing_ok=True))
        self.assertEqual(lab.sha256_file(Path(path)), hashlib.sha256(b"control\n").hexdigest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
