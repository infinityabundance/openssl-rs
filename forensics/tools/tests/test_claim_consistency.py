#!/usr/bin/env python3
"""Controls for the graduation-claim consistency check.

Behaviours proven against in-memory fixtures so no repository document is
touched:

* a graduation claim with no receipt is a finding;
* a graduation claim citing a receipt whose ``safe_compatible`` is ``false`` is
  a finding;
* a ``true`` receipt is still a finding unless it is population-wide with the
  ``pass + fail + scoped == population`` invariant, bound to the current
  identity, and not superseded/refuted;
* refutation text (``not``/``retracted``/``no SAFE_COMPATIBLE``) is not a
  positive assertion and passes;
* headings, table column definitions, claim-algebra identifiers and bare
  quotations of the token are not assertions;
* a historical exemption is substring-scoped: a different graduation claim in
  the same file is still a finding;
* a stale or malformed exemption is itself rejected.

Run by name:

    python3 -m unittest forensics.tools.tests.test_claim_consistency -v
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import claim_consistency as cc  # noqa: E402


class ClaimConsistencyControls(unittest.TestCase):
    def test_graduation_with_no_receipt_fails(self):
        texts = {"docs/FIXTURE.md": "The family was graduated SAFE_COMPATIBLE.\n"}
        assertions = cc.scan(texts, cc.MemoryLookup())
        self.assertEqual(len(assertions), 1)
        self.assertIsNotNone(assertions[0].problem)
        self.assertIn("no graduation receipt", assertions[0].problem)

    def test_graduation_with_false_receipt_fails(self):
        texts = {
            "docs/FIXTURE.md": (
                "The family was graduated SAFE_COMPATIBLE; see receipt.\n"
                "Receipt: docs/CLOSURE-AB-RUN-1.md\n"
            ),
        }
        receipts = {
            "docs/CLOSURE-AB-RUN-1.md": (
                "verdict.safe_compatible: false\n"
            ),
        }
        assertions = cc.scan(texts, cc.MemoryLookup(md=receipts))
        self.assertEqual(len(assertions), 1)
        self.assertIsNotNone(assertions[0].problem)
        self.assertIn("safe_compatible='false'", assertions[0].problem)

    def test_refutation_text_passes(self):
        texts = {
            "docs/FIXTURE.md": (
                "SAFE_COMPATIBLE is not established; the graduation was "
                "retracted.\n"
            ),
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    @staticmethod
    def _admissible_receipt() -> str:
        """A receipt that records every admissibility fact."""
        return (
            "| verdict.safe_compatible | **`true`** |\n"
            "| exclusion_population | `streamed-population` |\n"
            "| population_wide | **true** |\n"
            "**Invariant:** `2,447 (pass) + 27 (fail) + 40 (scoped) = 2,514`\n"
            "source_commit: 4b7225d1a0b4091236d1d915a28ea041439fc9a7\n"
        )

    def _one_assertion(self, receipt: str, identity=None):
        texts = {
            "docs/FIXTURE.md": (
                "Graduated SAFE_COMPATIBLE.\n"
                "Receipt: docs/CLOSURE-AB-RUN-1.md\n"
            ),
        }
        receipts = {"docs/CLOSURE-AB-RUN-1.md": receipt}
        arguments = {"md": receipts}
        if identity is not None:
            arguments["identity"] = identity
        assertions = cc.scan(texts, cc.MemoryLookup(**arguments))
        self.assertEqual(len(assertions), 1)
        return assertions[0]

    def test_true_receipt_passes(self):
        assertion = self._one_assertion(self._admissible_receipt())
        self.assertIsNone(assertion.problem)

    def test_true_but_not_population_wide_fails(self):
        receipt = (
            "| verdict.safe_compatible | **`true`** |\n"
            "source_commit: 4b7225d1a0b4091236d1d915a28ea041439fc9a7\n"
        )
        assertion = self._one_assertion(receipt)
        self.assertIn("not population-wide", assertion.problem)

    def test_population_wide_without_invariant_fails(self):
        receipt = (
            "| verdict.safe_compatible | **`true`** |\n"
            "| exclusion_population | `streamed-population` |\n"
            "source_commit: 4b7225d1a0b4091236d1d915a28ea041439fc9a7\n"
        )
        assertion = self._one_assertion(receipt)
        self.assertIn("population invariant", assertion.problem)

    def test_population_invariant_must_hold(self):
        receipt = self._admissible_receipt().replace(
            "= 2,514", "= 2,515"
        )
        assertion = self._one_assertion(receipt)
        self.assertIn("does not hold", assertion.problem)

    def test_superseded_true_receipt_fails(self):
        receipt = "This run was refuted.\n" + self._admissible_receipt()
        assertion = self._one_assertion(receipt)
        self.assertIn("superseded/refuted", assertion.problem)

    def test_superseded_section_fails(self):
        padding = "".join(f"note {index}\n" for index in range(45))
        receipt = (
            self._admissible_receipt()
            + padding
            + "## Superseded\nThis record was withdrawn.\n"
        )
        assertion = self._one_assertion(receipt)
        self.assertIn("Superseded section", assertion.problem)

    def test_true_population_wide_current_receipt_passes(self):
        assertion = self._one_assertion(self._admissible_receipt())
        self.assertIsNone(assertion.problem)

    def test_true_population_wide_not_current_fails(self):
        identity = cc.RepoIdentity(
            head="deadbeef", ancestor_checker=lambda _commit: False
        )
        assertion = self._one_assertion(self._admissible_receipt(), identity)
        self.assertIn("not an ancestor-or-equal", assertion.problem)

    def test_json_receipt_passes_when_admissible(self):
        texts = {
            "docs/FIXTURE.md": (
                "Graduated SAFE_COMPATIBLE.\n"
                "Receipt: docs/receipt.json\n"
            ),
        }
        js = {
            "docs/receipt.json": json.dumps({
                "verdict": {"safe_compatible": True},
                "closure_discipline": {
                    "exclusion_population": "streamed-population",
                    "population": 2514,
                    "pass": 2447,
                    "fail": 27,
                    "scoped": 40,
                },
                "candidate_identity": {"libcrypto_so_3_sha256": "a" * 64},
                "source_commit":
                    "4b7225d1a0b4091236d1d915a28ea041439fc9a7",
            }),
        }
        assertions = cc.scan(texts, cc.MemoryLookup(js=js))
        self.assertEqual(len(assertions), 1)
        self.assertIsNone(assertions[0].problem)

    def test_historical_false_does_not_override_verdict(self):
        # Receipts narrate superseded runs before their own verdict row; the
        # authoritative `verdict.safe_compatible` row must win.
        text = (
            "A prior run had safe_compatible **`false`**.\n"
            "| verdict.safe_compatible | **`true`** |\n"
        )
        self.assertEqual(cc.extract_safe_compatible(text), "true")

    def test_no_safe_compatible_negation(self):
        texts = {
            "docs/FIXTURE.md": (
                "- **no `SAFE_COMPATIBLE`** graduation for any consumer family;\n"
                "- No `SAFE_COMPATIBLE` family graduation.\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_risk_acceptance_negation(self):
        texts = {
            "docs/FIXTURE.md": (
                "b85c was reclassified `RISK_ACCEPTED`, not issued "
                "SAFE_COMPATIBLE.\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_heading_is_not_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": "## SAFE_COMPATIBLE issued for ssh at b85c\n"
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_table_column_definition_is_not_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": (
                "| state | meaning |\n"
                "|---|---|\n"
                "| `SAFE_COMPATIBLE` | the closure is discharged |\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_claim_algebra_identifier_is_not_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": (
                "The code is `EG_SAFE_COMPATIBLE_CLOSURE_UNBOUND`, a "
                "graduation refusal.\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_quoted_token_without_verb_is_not_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": (
                "(`ESTABLISHED`, `SAFE_COMPATIBLE`) or a graduation modality.\n"
            )
        }
        self.assertEqual(cc.scan(texts, cc.MemoryLookup()), [])

    def test_quoted_token_with_adjacent_verb_is_an_assertion(self):
        texts = {
            "docs/FIXTURE.md": "The family was recorded `SAFE_COMPATIBLE`, graduated.\n"
        }
        assertions = cc.scan(texts, cc.MemoryLookup())
        self.assertEqual(len(assertions), 1)
        self.assertIsNotNone(assertions[0].problem)

    def test_exemption_is_substring_scoped(self):
        # The historical line is exempted; a different graduation claim in the
        # same file is not, because the exemption matches a substring only.
        qualifying = "issued for `ssh` at candidate b85c"
        texts = {
            "docs/FIXTURE.md": (
                "2026-11-17 — `SAFE_COMPATIBLE` issued for `ssh` at candidate "
                "b85c.\n"
                "The family was graduated SAFE_COMPATIBLE.\n"
            )
        }
        exemptions = ((
            "docs/FIXTURE.md",
            qualifying,
            "historical record",
            "docs/STATUS.md",
        ),)
        assertions = cc.scan(texts, cc.MemoryLookup(), exemptions=exemptions)
        self.assertEqual(len(assertions), 1)
        self.assertIn("graduated SAFE_COMPATIBLE", assertions[0].text)

    def test_exemption_verification_accepts_live_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "docs" / "NOTE.md").write_text(
                "b85c reconciled\n", encoding="utf-8"
            )
            (root / "docs" / "STATUS.md").write_text(
                "status\n", encoding="utf-8"
            )
            exemptions = ((
                "docs/NOTE.md", "b85c reconciled", "historical",
                "docs/STATUS.md",
            ),)
            self.assertEqual(cc.verify_exemptions(root, exemptions), [])

    def test_exemption_verification_rejects_stale_substring(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "docs" / "NOTE.md").write_text(
                "different text\n", encoding="utf-8"
            )
            (root / "docs" / "STATUS.md").write_text(
                "status\n", encoding="utf-8"
            )
            exemptions = ((
                "docs/NOTE.md", "absent text", "historical", "docs/STATUS.md",
            ),)
            problems = cc.verify_exemptions(root, exemptions)
            self.assertEqual(len(problems), 1)
            self.assertIn("stale", problems[0])

    def test_exemption_verification_rejects_missing_superseded_by(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "docs" / "NOTE.md").write_text(
                "b85c reconciled\n", encoding="utf-8"
            )
            exemptions = ((
                "docs/NOTE.md", "b85c reconciled", "historical",
                "docs/MISSING.md",
            ),)
            problems = cc.verify_exemptions(root, exemptions)
            self.assertEqual(len(problems), 1)
            self.assertIn("superseded_by", problems[0])

    def test_exemption_verification_rejects_empty_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "docs" / "NOTE.md").write_text(
                "b85c reconciled\n", encoding="utf-8"
            )
            (root / "docs" / "STATUS.md").write_text(
                "status\n", encoding="utf-8"
            )
            exemptions = ((
                "docs/NOTE.md", "b85c reconciled", " ", "docs/STATUS.md",
            ),)
            problems = cc.verify_exemptions(root, exemptions)
            self.assertEqual(len(problems), 1)
            self.assertIn("reason is empty", problems[0])


if __name__ == "__main__":
    unittest.main()
