#!/usr/bin/env python3
"""Controls for forensics/tools/adversarial_lab.py (FRC-9 Adversarial Soundness Laboratory).

What is proved here, and what is not
------------------------------------
* For two classes (specification attacks, evidence omission) -- and a third
  (proof substitution) as a cross-check -- a seeded defect is detected and an
  unmutated subject passes, so the laboratory's detectors are not hard-wired to
  a verdict.
* Every detector-backed class fires on its defective control and reports its
  positive control clean; every absent-instrument class records
  ``INSTRUMENT_ABSENT`` with the exact missing tool and is not counted as passed.
* The result document is deterministic: two runs serialise to identical bytes,
  the summary is exactly 12 classes / 8 fired / 4 absent / 0 findings, and the
  verdict logic refuses a deliberately non-firing detector.

These are controls on the laboratory, not evidence that any external instrument
(ctgrind, dudect, a machine-code prover, TSan) ran or that the crate is sound.

Run directly or with
``python3 -m unittest forensics.tools.tests.test_adversarial_lab``.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "forensics" / "tools"
sys.path.insert(0, str(TOOLS))

import adversarial_lab as lab  # noqa: E402


class AdversarialLabControls(unittest.TestCase):
    def test_specification_attacks_seeded_defect_detected_and_unmutated_passes(self):
        positive = lab.positive_subject(1)
        defective = lab.defective_subject(1)
        self.assertEqual(lab._spec_detector(positive), [])
        findings = lab._spec_detector(defective)
        self.assertTrue(findings)
        self.assertTrue(any("FR_REFUSED_SPECIFICATION_RESTATES_IMPLEMENTATION" in f
                            for f in findings))

    def test_evidence_omission_seeded_defect_detected_and_unmutated_passes(self):
        positive = lab.positive_subject(8)
        defective = lab.defective_subject(8)
        self.assertEqual(lab._evidence_omission_detector(positive), [])
        findings = lab._evidence_omission_detector(defective)
        self.assertTrue(findings)
        self.assertTrue(any("MISSING" in f for f in findings))

    def test_proof_substitution_digest_mismatch(self):
        positive = lab.positive_subject(4)
        defective = lab.defective_subject(4)
        self.assertEqual(lab._proof_substitution_detector(positive), [])
        findings = lab._proof_substitution_detector(defective)
        self.assertTrue(findings)
        self.assertTrue(any("DIGEST_MISMATCH" in f for f in findings))

    def test_every_detector_class_fires_and_every_absent_class_is_absent(self):
        detector_classes = set(lab.DETECTORS)
        absent_classes = {c.number for c in lab.CLASSES if c.missing_tool is not None}
        self.assertEqual(detector_classes | absent_classes, set(lab.CLASS_BY_NUMBER))
        self.assertEqual(len(detector_classes & absent_classes), 0)

        document = lab.run_experiments()
        for row in document["classes"]:
            if row["number"] in absent_classes:
                self.assertEqual(row["outcome"], "INSTRUMENT_ABSENT")
                self.assertIsNotNone(row["missing_tool"])
                self.assertNotEqual(row["pass_fail"], "PASS")
            else:
                self.assertEqual(row["outcome"], "PASS")
                self.assertEqual(row["positive_control"], "CLEAN")
                self.assertEqual(row["defective_control"], "DETECTED")

    def test_result_document_is_deterministic_and_shaped(self):
        first = json.dumps(lab.run_experiments(), indent=2, sort_keys=True)
        second = json.dumps(lab.run_experiments(), indent=2, sort_keys=True)
        self.assertEqual(first, second)
        document = json.loads(first)
        self.assertEqual(document["summary"],
                         {"classes": 12, "detector_fired": 8,
                          "instrument_absent": 4, "findings": 0})
        self.assertEqual(document["schema"], lab.SCHEMA)
        self.assertEqual(document["base_commit"], lab._candidate_identity()["commit"])

    def test_a_non_firing_detector_is_reported_not_skipped(self):
        result = lab._evaluate(lambda _subject: [], lab.positive_subject(1),
                               lab.defective_subject(1))
        self.assertEqual(result["outcome"], "FINDING")
        self.assertEqual(result["defective_control"], "NOT_DETECTED")


if __name__ == "__main__":
    unittest.main()
