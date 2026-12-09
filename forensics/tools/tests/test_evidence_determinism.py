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
import itertools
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


class ConvergeTest(unittest.TestCase):
    """Bounded convergence: settle or refuse, never iterate forever."""

    def test_converges_in_two_passes(self) -> None:
        # One transition from the initial state reaches a fixed point, so the
        # search stops at pass 2. The determinism probe is two extra executions
        # from the same input; it costs calls, not passes.
        calls = {"n": 0}

        def generate(state: dict[str, str]) -> dict[str, str]:
            calls["n"] += 1
            return {ARTEFACT: '{"value": 1}'}

        outcome = ed.converge({ARTEFACT: '{"value": 0}'}, generate, max_passes=3)
        self.assertTrue(outcome.converged)
        self.assertFalse(outcome.bound_exceeded)
        self.assertEqual(outcome.passes_used, 2)
        self.assertEqual(outcome.nondeterministic, [])
        self.assertEqual([p for p, _m, _k in outcome.moves], [2])
        self.assertEqual(outcome.moves[0][1], [])  # zero evidence moves
        # probe (2 calls) + pass 2 (1 call); no third pass was needed.
        self.assertEqual(calls["n"], 3)

    def test_converges_in_three_passes(self) -> None:
        # A declared feedback edge: the value advances once and then settles, so
        # pass 2 moves and pass 3 is the fixed point.
        def generate(state: dict[str, str]) -> dict[str, str]:
            value = json.loads(state[ARTEFACT])["value"]
            return {ARTEFACT: json.dumps({"value": min(value + 1, 2)})}

        outcome = ed.converge({ARTEFACT: '{"value": 0}'}, generate, max_passes=3)
        self.assertTrue(outcome.converged)
        self.assertEqual(outcome.passes_used, 3)
        self.assertEqual({p: len(m) for p, m, _k in outcome.moves}, {2: 1, 3: 0})

    def test_no_fixed_point_within_bound_is_refused(self) -> None:
        def generate(state: dict[str, str]) -> dict[str, str]:
            value = json.loads(state[ARTEFACT])["value"]
            return {ARTEFACT: json.dumps({"value": value + 1})}

        outcome = ed.converge({ARTEFACT: '{"value": 0}'}, generate, max_passes=3)
        self.assertFalse(outcome.converged)
        self.assertTrue(outcome.bound_exceeded)
        self.assertEqual(outcome.nondeterministic, [])
        self.assertEqual(outcome.passes_used, 3)
        self.assertEqual([p for p, _m, _k in outcome.moves], [2, 3])
        self.assertEqual([len(m) for _p, m, _k in outcome.moves], [1, 1])

    def test_different_bytes_from_identical_inputs_is_nondeterministic(self) -> None:
        # The generator ignores its input and returns a fresh value each call: the
        # probe sees two different outputs from the same input and must refuse
        # before any iteration, not burn the pass budget on it.
        counter = itertools.count()

        def generate(state: dict[str, str]) -> dict[str, str]:
            return {ARTEFACT: json.dumps({"value": next(counter)})}

        outcome = ed.converge({ARTEFACT: '{"value": 0}'}, generate, max_passes=3)
        self.assertFalse(outcome.converged)
        self.assertFalse(outcome.bound_exceeded)  # refused at the probe, not the bound
        self.assertEqual(outcome.passes_used, 1)
        self.assertEqual(outcome.nondeterministic, [ARTEFACT])
        self.assertEqual(outcome.moves, [])

    def test_masked_field_only_moves_do_not_prevent_convergence(self) -> None:
        # Every pass rewrites a recorded hash of a *compared* artefact; the
        # bytes move but the normalised comparison does not. This must converge,
        # and must not be mistaken for nondeterminism at the probe.
        counter = itertools.count()

        def generate(state: dict[str, str]) -> dict[str, str]:
            return {ARTEFACT: json.dumps({
                "inputs": [{"name": "phase5-ledger", "path": INPUT,
                            "sha256": f"{next(counter):064d}"}],
                "body": {"rows": 3},
            })}

        outcome = ed.converge({ARTEFACT: text(doc())}, generate, max_passes=3)
        self.assertTrue(outcome.converged)
        self.assertEqual(outcome.passes_used, 2)
        self.assertEqual(outcome.probe_moved, [])
        self.assertEqual(outcome.probe_masked, [ARTEFACT])
        for _pass_no, moved, masked_only in outcome.moves:
            self.assertEqual(moved, [])
            self.assertEqual(masked_only, [ARTEFACT])

    def test_max_passes_below_two_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ed.converge({}, lambda state: state, max_passes=1)


if __name__ == "__main__":
    unittest.main()
