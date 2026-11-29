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

# Subprocess subjects for the integrity controls.  They are run as real
# subprocesses so the exit-status and stdout-verification seams are exercised
# through the same path the CLI uses.
SUBJECT_EXIT = "sh -c 'echo boom >&2; exit 3'"
SUBJECT_HELLO = "python3 -c 'import sys; sys.stdout.write(\"hello\")'"
SUBJECT_LEAKY = (
    "python3 -c 'import sys; b=sys.stdin.buffer.read(1); n=b[0]; "
    "s=sum(range(n * 4000))'"
)


def _build_document(
    command,
    *,
    expect_stdout=None,
    subject_samples=8,
    length=1,
    warmup=0,
    trim_fraction=0.0,
    min_samples=2,
):
    return lab.build_document(
        command=command,
        length=length,
        subject_samples=subject_samples,
        control_samples=4,
        seed=SEED,
        warmup=warmup,
        trim_fraction=trim_fraction,
        band=BAND,
        min_samples=min_samples,
        cpu_pressure_threshold=0.5,
        expect_sha256=None,
        expect_stdout=expect_stdout,
        pressure={"some_avg10": 0.0},
        mem_available_gib=None,
    )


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
        self.assertEqual(summary["verdict"], "NO_LEAK_DETECTED")
        self.assertLess(abs(summary["t"]), BAND)


class RefusalControls(unittest.TestCase):
    def test_few_samples_is_inconclusive(self) -> None:
        summary = lab.summarize(
            lab.run_control("negative", 20, seed=SEED, warmup=0),
            band=BAND,
            min_samples=30,
            trim_fraction=0.0,
        )
        self.assertEqual(summary["verdict"], "INCONCLUSIVE")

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


class SubjectIntegrityControls(unittest.TestCase):
    def test_subject_nonzero_exit_refuses(self) -> None:
        with self.assertRaises(lab.Refusal) as caught:
            _build_document(SUBJECT_EXIT)
        self.assertEqual(caught.exception.code, lab.LAB_SUBJECT_FAILED)
        self.assertIn("3", caught.exception.detail)
        self.assertIn("boom", caught.exception.detail)

    def test_expected_output_mismatch_refuses(self) -> None:
        wrong = hashlib.sha256(b"goodbye").hexdigest()
        with self.assertRaises(lab.Refusal) as caught:
            _build_document(SUBJECT_HELLO, expect_stdout=wrong)
        self.assertEqual(caught.exception.code, lab.LAB_OUTPUT_MISMATCH)

    def test_expected_output_match_proceeds(self) -> None:
        right = hashlib.sha256(b"hello").hexdigest()
        document = _build_document(SUBJECT_HELLO, expect_stdout=right)
        self.assertIn("verdict", document["subject"])

    def test_deliberate_leak_in_subject_is_leak(self) -> None:
        document = _build_document(
            SUBJECT_LEAKY,
            subject_samples=SAMPLES,
            length=1,
            warmup=WARMUP,
            trim_fraction=0.05,
            min_samples=10,
        )
        self.assertEqual(document["subject"]["verdict"], "LEAK")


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
