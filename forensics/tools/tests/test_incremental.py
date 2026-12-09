#!/usr/bin/env python3
"""Synthetic suite for ``incremental.py``.

An edge map is ``node -> dependencies``.  Changing a leaf invalidates every
transitive dependent; the plan orders dependencies before dependents and
reports strongly connected components instead of looping.  The graphs here are
synthetic so each shape (chain, diamond, cycle, self-loop, disconnected) is
unambiguous.

Run by name: ``python3 -m unittest forensics.tools.tests.test_incremental -v``
"""

from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import incremental as inc  # noqa: E402


def _positions(order: tuple[str, ...]) -> dict[str, int]:
    return {node: index for index, node in enumerate(order)}


class Closure(unittest.TestCase):
    def test_chain(self) -> None:
        edges = {"c": ["b"], "b": ["a"], "a": []}
        plan = inc.affected_plan(edges, ["a"])
        self.assertEqual(plan.changed, ("a",))
        self.assertEqual(plan.affected, ("a", "b", "c"))
        self.assertEqual(plan.must_reverify, ("b", "c"))
        self.assertEqual(plan.order, ("a", "b", "c"))
        self.assertEqual(plan.cycles, ())
        self.assertEqual(inc.reverse_closure(edges, ["a"]), frozenset({"a", "b", "c"}))

    def test_changed_middle_leaf(self) -> None:
        edges = {"c": ["b"], "b": ["a"], "a": []}
        plan = inc.affected_plan(edges, ["b"])
        self.assertEqual(plan.affected, ("b", "c"))
        self.assertEqual(plan.must_reverify, ("c",))
        self.assertEqual(plan.order, ("b", "c"))

    def test_unrelated_nodes_stay_out(self) -> None:
        edges = {"c": ["b"], "b": ["a"], "a": [], "z": ["y"], "y": []}
        plan = inc.affected_plan(edges, ["a"])
        self.assertEqual(plan.affected, ("a", "b", "c"))
        self.assertNotIn("y", plan.affected)
        self.assertNotIn("z", plan.affected)

    def test_diamond_orders_every_dependency_first(self) -> None:
        # d depends on b and c; both depend on a.
        edges = {"d": ["b", "c"], "b": ["a"], "c": ["a"], "a": []}
        plan = inc.affected_plan(edges, ["a"])
        self.assertEqual(plan.affected, ("a", "b", "c", "d"))
        positions = _positions(plan.order)
        self.assertLess(positions["a"], positions["b"])
        self.assertLess(positions["a"], positions["c"])
        self.assertLess(positions["b"], positions["d"])
        self.assertLess(positions["c"], positions["d"])
        self.assertEqual(plan.cycles, ())

    def test_changed_leaf_absent_from_edges(self) -> None:
        plan = inc.affected_plan({"b": ["a"]}, ["not-in-graph"])
        self.assertEqual(plan.affected, ("not-in-graph",))
        self.assertEqual(plan.must_reverify, ())
        self.assertEqual(plan.order, ("not-in-graph",))
        self.assertEqual(plan.cycles, ())

    def test_empty_change_set(self) -> None:
        plan = inc.affected_plan({"b": ["a"], "a": []}, [])
        self.assertEqual(plan.affected, ())
        self.assertEqual(plan.order, ())
        self.assertEqual(plan.cycles, ())


class Cycles(unittest.TestCase):
    def test_two_node_cycle_terminates_and_is_reported(self) -> None:
        edges = {"a": ["b"], "b": ["a"], "c": ["b"]}
        plan = inc.affected_plan(edges, ["a"])
        self.assertEqual(plan.affected, ("a", "b", "c"))
        self.assertEqual(plan.cycles, (("a", "b"),))
        self.assertEqual(sorted(plan.order), ["a", "b", "c"])
        # 'c' depends on the {a, b} component, so it follows it.
        positions = _positions(plan.order)
        self.assertLess(positions["b"], positions["c"])

    def test_self_loop_is_reported(self) -> None:
        edges = {"a": ["a"], "b": ["a"]}
        plan = inc.affected_plan(edges, ["a"])
        self.assertEqual(plan.affected, ("a", "b"))
        self.assertEqual(plan.cycles, (("a",),))
        self.assertEqual(sorted(plan.order), ["a", "b"])

    def test_three_node_cycle_and_tail(self) -> None:
        edges = {"a": ["c"], "b": ["a"], "c": ["b"], "d": ["c"]}
        plan = inc.affected_plan(edges, ["a"])
        self.assertEqual(plan.affected, ("a", "b", "c", "d"))
        self.assertEqual(plan.cycles, (("a", "b", "c"),))
        self.assertEqual(plan.order[-1], "d")

    def test_long_cycle_terminates(self) -> None:
        size = 2000
        nodes = [f"n{i:04d}" for i in range(size)]
        edges = {nodes[i]: [nodes[(i + 1) % size]] for i in range(size)}
        plan = inc.affected_plan(edges, [nodes[0]])
        self.assertEqual(len(plan.affected), size)
        self.assertEqual(len(plan.cycles), 1)
        self.assertEqual(len(plan.cycles[0]), size)
        self.assertEqual(len(plan.order), size)


class Determinism(unittest.TestCase):
    def test_shuffled_inputs_give_identical_plans(self) -> None:
        edges = {
            "e": ["d", "c"],
            "d": ["b"],
            "c": ["a", "b"],
            "b": ["a"],
            "a": [],
        }
        first = inc.affected_plan(edges, ["a"])
        items = list(edges.items())
        for seed in range(5):
            random.Random(seed).shuffle(items)
            shuffled = dict(items)
            self.assertEqual(inc.affected_plan(shuffled, ["a"]), first)

    def test_order_is_a_strict_topological_order_without_cycles(self) -> None:
        edges = {
            "f": ["e", "d"],
            "e": ["c"],
            "d": ["c", "b"],
            "c": ["a"],
            "b": ["a"],
            "a": [],
        }
        plan = inc.affected_plan(edges, ["a"])
        positions = _positions(plan.order)
        for node, dependencies in edges.items():
            for dependency in dependencies:
                self.assertLess(positions[dependency], positions[node])

    def test_validation_rejects_malformed_edges(self) -> None:
        with self.assertRaises(TypeError):
            inc.affected_plan(["not", "a", "mapping"], ["a"])  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            inc.affected_plan({"a": "bc"}, ["a"])
        with self.assertRaises(ValueError):
            inc.affected_plan({"": []}, [""])


if __name__ == "__main__":
    unittest.main()
