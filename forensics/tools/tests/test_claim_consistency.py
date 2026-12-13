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

#: A fixed candidate/current digest and tree digest for the in-memory controls.
_DIGEST = "d" * 64
_TREE_DIGEST = "c" * 64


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
    def _current_identity(**overrides):
        """A current identity whose install and tree digests are established."""
        values = {
            "head": "test-head",
            "current_install_digest": _DIGEST,
            "current_build_relevant_digest": _TREE_DIGEST,
            "ancestor_checker": lambda _commit: True,
        }
        values.update(overrides)
        return cc.RepoIdentity(**values)

    @staticmethod
    def _admissible_receipt() -> str:
        """A receipt that records every admissibility fact, including identity."""
        return (
            "| verdict.safe_compatible | **`true`** |\n"
            "| exclusion_population | `streamed-population` |\n"
            "| population_wide | **true** |\n"
            "**Invariant:** `2,447 (pass) + 27 (fail) + 40 (scoped) = 2,514`\n"
            f"libcrypto_so_3_sha256: {_DIGEST}\n"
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
        if identity is None:
            identity = self._current_identity()
        assertions = cc.scan(
            texts, cc.MemoryLookup(md=receipts, identity=identity))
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
        # Ancestry is not qualification: an identity with no current digest does
        # not admit a source-commit-only receipt.
        identity = cc.RepoIdentity(
            head="deadbeef", ancestor_checker=lambda _commit: True
        )
        assertion = self._one_assertion(self._admissible_receipt(), identity)
        self.assertIn("ancestry is not qualification", assertion.problem)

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
                "candidate_identity": {"libcrypto_so_3_sha256": _DIGEST},
                "source_commit":
                    "4b7225d1a0b4091236d1d915a28ea041439fc9a7",
            }),
        }
        assertions = cc.scan(
            texts,
            cc.MemoryLookup(js=js, identity=self._current_identity()))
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

    # --- Exact identity or a verified equivalence witness (M4) ---

    def _source_only_receipt(self) -> str:
        """The admissible receipt with its exact candidate digest removed."""
        lines = [line for line in self._admissible_receipt().splitlines()
                 if "libcrypto_so_3_sha256" not in line]
        return "\n".join(lines) + "\n"

    def test_ancestor_commit_without_exact_digest_fails(self):
        # A source commit that is an ancestor of HEAD is provenance, not
        # qualification: with no exact digest the receipt is inadmissible.
        identity = cc.RepoIdentity(
            head="test-head", current_install_digest=None,
            current_build_relevant_digest=None,
            ancestor_checker=lambda _commit: True)
        assertion = self._one_assertion(self._source_only_receipt(), identity)
        self.assertIsNotNone(assertion.problem)
        self.assertIn("ancestry is not qualification", assertion.problem)

    def test_exact_digest_receipt_passes(self):
        assertion = self._one_assertion(self._admissible_receipt())
        self.assertIsNone(assertion.problem)

    def test_source_only_receipt_with_neither_identity_fails(self):
        # A current digest exists, but the receipt carries neither a candidate
        # digest nor an equivalence witness: inadmissible.
        assertion = self._one_assertion(self._source_only_receipt())
        self.assertIsNotNone(assertion.problem)
        self.assertIn("carries no equivalence witness", assertion.problem)

    def test_ancestry_is_recorded_but_never_admits(self):
        receipt = cc.Receipt(
            kind="json", safe_compatible="true", population_wide=True,
            invariant_found=True, invariant_holds=True,
            source_commit="4b7225d1a0b4091236d1d915a28ea041439fc9a7")
        identity = cc.RepoIdentity(
            head="test-head", current_install_digest=None,
            current_build_relevant_digest=None,
            ancestor_checker=lambda _commit: True)
        problem = receipt.admissibility_problem(identity)
        self.assertIsNotNone(problem)
        self.assertIn("ancestry is not qualification", problem)
        self.assertTrue(receipt.provenance_ancestor)

    @staticmethod
    def _witness_json(digest: str) -> str:
        return json.dumps({
            "verdict": {"safe_compatible": True},
            "closure_discipline": {
                "exclusion_population": "streamed-population",
                "population": 2514, "pass": 2447, "fail": 27, "scoped": 40,
            },
            "source_commit": "4b7225d1a0b4091236d1d915a28ea041439fc9a7",
            "equivalence_witness": {
                "build_relevant_digest": digest,
                "inputs": {"src/lib.rs": "e" * 64, "Cargo.toml": "f" * 64},
            },
        })

    def _witness_assertion(self, digest: str, current_tree: str):
        texts = {"docs/FIXTURE.md": (
            "Graduated SAFE_COMPATIBLE.\nReceipt: docs/receipt.json\n")}
        js = {"docs/receipt.json": self._witness_json(digest)}
        identity = cc.RepoIdentity(
            head="test-head", current_install_digest=None,
            current_build_relevant_digest=current_tree,
            ancestor_checker=lambda _commit: True)
        assertions = cc.scan(
            texts, cc.MemoryLookup(js=js, identity=identity))
        self.assertEqual(len(assertions), 1)
        return assertions[0]

    def test_equivalence_witness_passes_when_digest_matches(self):
        assertion = self._witness_assertion(_TREE_DIGEST, _TREE_DIGEST)
        self.assertIsNone(assertion.problem)

    def test_equivalence_witness_fails_when_digest_differs(self):
        assertion = self._witness_assertion("a" * 64, _TREE_DIGEST)
        self.assertIsNotNone(assertion.problem)
        self.assertIn("equivalence witness digest", assertion.problem)

    def test_equivalence_witness_without_named_inputs_fails(self):
        data = json.loads(self._witness_json(_TREE_DIGEST))
        data["equivalence_witness"]["inputs"] = {}
        texts = {"docs/FIXTURE.md": (
            "Graduated SAFE_COMPATIBLE.\nReceipt: docs/receipt.json\n")}
        identity = cc.RepoIdentity(
            head="test-head", current_install_digest=None,
            current_build_relevant_digest=_TREE_DIGEST,
            ancestor_checker=lambda _commit: True)
        assertions = cc.scan(
            texts,
            cc.MemoryLookup(js={"docs/receipt.json": json.dumps(data)},
                            identity=identity))
        self.assertEqual(len(assertions), 1)
        self.assertIn("names no build-relevant input digests",
                      assertions[0].problem)

    def test_markdown_equivalence_witness_matches(self):
        receipt = (
            "| verdict.safe_compatible | **`true`** |\n"
            "| exclusion_population | `streamed-population` |\n"
            "| population_wide | **true** |\n"
            "**Invariant:** `2,447 (pass) + 27 (fail) + 40 (scoped) = 2,514`\n"
            f"equivalence_witness.build_relevant_digest: {_TREE_DIGEST}\n"
            f"equivalence_witness.inputs.src/lib.rs: {'e' * 64}\n"
        )
        identity = self._current_identity(current_install_digest=None)
        assertion = self._one_assertion(receipt, identity)
        self.assertIsNone(assertion.problem)


if __name__ == "__main__":
    unittest.main()
