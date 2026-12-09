#!/usr/bin/env python3
"""Fixed-point policy for ``evidence_determinism.py``.

The tool has two questions that must use one policy: *is the committed artefact
what the generator produces?* and *does a second identical pass move it?*  The
first already blanks the declared non-evidence fields (`normalise`) -- a recorded
`inputs[].sha256` of a **compared** artefact, and the declared build-product
fields.  A second-pass movement confined to exactly those fields is a stale-input
ripple, not a broken fixed point: the inner artefact is compared directly, so the
binding is redundant rather than lost.

These tests pin both directions: a masked-field change is not an evidence move,
and everything else -- a content change, a key reordering, a whitespace change, a
non-JSON edit, a hash of a path that is *not* compared, and an artefact recording
its **own** digest -- still is.  The symmetry test is the regression that
motivated the change: the two checks must agree on the same field.

Run by name:

    python3 -m unittest forensics.tools.tests.test_evidence_determinism -v
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import evidence_determinism as ed  # noqa: E402

ARTEFACT = "forensics/phase7-obligations.json"
INPUT = "forensics/phase5-obligations.json"


def doc(**body) -> dict:
    return {
        "kind": "obligations",
        "inputs": [{"name": "phase5-ledger", "path": INPUT, "sha256": "a" * 64}],
        "body": {"counts": {"rows": 3, "open": 0}, **body},
    }


def text(value: dict, **dump_kwargs) -> str:
    return json.dumps(value, **dump_kwargs)


class MovedBetweenPassesTest(unittest.TestCase):
    def test_both_fixture_paths_are_compared(self) -> None:
        # The fixtures only exercise the masking rule if the input path is itself
        # compared; a path this tool does not compare is ordinary evidence.
        self.assertIn(ARTEFACT, ed.COMPARED)
        self.assertIn(INPUT, ed.COMPARED)

    def test_identical_documents_do_not_move(self) -> None:
        a = text(doc())
        self.assertEqual(ed.moved_between_passes({ARTEFACT: a}, {ARTEFACT: a}), ([], []))

    def test_masked_input_hash_movement_is_not_evidence_movement(self) -> None:
        before = doc()
        after = json.loads(text(before))
        after["inputs"][0]["sha256"] = "b" * 64
        moved, masked = ed.moved_between_passes(
            {ARTEFACT: text(before)}, {ARTEFACT: text(after)})
        self.assertEqual(moved, [])
        self.assertEqual(masked, [ARTEFACT])

    def test_build_product_input_hash_movement_is_masked(self) -> None:
        before = doc()
        before["inputs"] = [{"name": "crate-archive", "sha256": "c" * 64}]
        after = json.loads(text(before))
        after["inputs"][0]["sha256"] = "d" * 64
        moved, masked = ed.moved_between_passes(
            {ARTEFACT: text(before)}, {ARTEFACT: text(after)})
        self.assertEqual((moved, masked), ([], [ARTEFACT]))

    def test_hash_of_an_uncompared_path_is_evidence(self) -> None:
        before = doc()
        before["inputs"] = [{"name": "source", "path": "src/lib.rs", "sha256": "e" * 64}]
        after = json.loads(text(before))
        after["inputs"][0]["sha256"] = "f" * 64
        moved, masked = ed.moved_between_passes(
            {ARTEFACT: text(before)}, {ARTEFACT: text(after)})
        self.assertEqual((moved, masked), ([ARTEFACT], []))

    def test_self_recorded_digest_is_never_masked(self) -> None:
        # A self-hash would otherwise have its only instability masked, defeating
        # the "the inner artefact is compared directly" argument.
        before = doc()
        before["inputs"] = [{"name": "self", "path": ARTEFACT, "sha256": "1" * 64}]
        after = json.loads(text(before))
        after["inputs"][0]["sha256"] = "2" * 64
        moved, masked = ed.moved_between_passes(
            {ARTEFACT: text(before)}, {ARTEFACT: text(after)})
        self.assertEqual((moved, masked), ([ARTEFACT], []))

    def test_content_change_is_a_move(self) -> None:
        after = doc()
        after["body"]["counts"]["rows"] = 4
        moved, masked = ed.moved_between_passes(
            {ARTEFACT: text(doc())}, {ARTEFACT: text(after)})
        self.assertEqual((moved, masked), ([ARTEFACT], []))

    def test_key_order_change_is_a_move(self) -> None:
        before = '{"a": 1, "b": 2}'
        after = '{"b": 2, "a": 1}'
        moved, masked = ed.moved_between_passes({ARTEFACT: before}, {ARTEFACT: after})
        self.assertEqual((moved, masked), ([ARTEFACT], []))

    def test_whitespace_change_is_a_move(self) -> None:
        moved, masked = ed.moved_between_passes(
            {ARTEFACT: text(doc())}, {ARTEFACT: text(doc(), indent=2)})
        self.assertEqual((moved, masked), ([ARTEFACT], []))

    def test_unparseable_json_is_a_move(self) -> None:
        moved, masked = ed.moved_between_passes(
            {ARTEFACT: text(doc())}, {ARTEFACT: text(doc()) + "\n{"})
        self.assertEqual((moved, masked), ([ARTEFACT], []))

    def test_non_json_artefact_change_is_a_move(self) -> None:
        rel = "forensics/STATUS.md"
        moved, masked = ed.moved_between_passes({rel: "a\n"}, {rel: "a\nb\n"})
        self.assertEqual((moved, masked), ([rel], []))

    def test_policy_is_symmetric_with_artefact_differences(self) -> None:
        # The regression: a field `normalise` blanks must not be simultaneously
        # non-evidence for staleness and decisive for convergence.
        before = doc()
        after = json.loads(text(before))
        after["inputs"][0]["sha256"] = "9" * 64
        self.assertEqual(ed.artefact_differences(ARTEFACT, text(before), text(after),
                                                 set()), [])
        self.assertEqual(ed.moved_between_passes(
            {ARTEFACT: text(before)}, {ARTEFACT: text(after)}), ([], [ARTEFACT]))


if __name__ == "__main__":
    unittest.main()
