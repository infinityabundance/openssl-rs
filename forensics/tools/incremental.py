#!/usr/bin/env python3
"""Incremental re-verification plan over a dependency edge map.

The edge map is the existing freeze/evidence graph in its natural direction:
``edges[node]`` lists the nodes ``node`` *depends on*.  Given the leaves whose
content changed, the plan is the reverse transitive closure -- every node that
transitively depends on a changed leaf -- plus a deterministic order in which
those nodes must be re-verified (dependencies before dependents) and the
strongly connected components that make a strict order impossible.

Cycles are data, not an error: the closure is a graph search with a visited
set, so it always terminates, and every non-trivial SCC (or self-loop) is
reported.  Nothing here reads the repository: the caller supplies the edges.
A consumer maps changed *paths* to changed *leaves* and then reads the plan.

Run by name: ``python3 -m unittest forensics.tools.tests.test_incremental``
"""

from __future__ import annotations

import dataclasses
from collections import deque
from typing import Iterable, Mapping


@dataclasses.dataclass(frozen=True)
class AffectedPlan:
    """Deterministic consequence of a set of changed leaves.

    ``affected``
        Changed leaves plus every transitive dependent (sorted).
    ``must_reverify``
        ``affected`` minus the changed leaves themselves: the facts whose
        inputs moved and that therefore cannot be trusted without a re-check.
    ``order``
        Dependencies before dependents.  Members of a cycle are grouped and
        sorted, so the order is total and stable but not a strict topological
        order inside a strongly connected component.
    ``cycles``
        Each non-trivial SCC and each self-loop, with sorted members.  A node
        in ``cycles`` is still present exactly once in ``order``.
    """

    changed: tuple[str, ...]
    affected: tuple[str, ...]
    must_reverify: tuple[str, ...]
    order: tuple[str, ...]
    cycles: tuple[tuple[str, ...], ...]

    def to_json(self) -> dict[str, object]:
        return {
            "changed": list(self.changed),
            "affected": list(self.affected),
            "must_reverify": list(self.must_reverify),
            "order": list(self.order),
            "cycles": [list(cycle) for cycle in self.cycles],
        }


def normalise_edges(
    edges: Mapping[str, Iterable[str]],
) -> dict[str, tuple[str, ...]]:
    """Return ``node -> sorted unique dependencies``; reject malformed input."""
    if not isinstance(edges, Mapping):
        raise TypeError("edges must be a mapping of node -> dependencies")
    normalised: dict[str, tuple[str, ...]] = {}
    for node, dependencies in edges.items():
        if not isinstance(node, str) or not node:
            raise ValueError(f"node must be a non-empty string: {node!r}")
        if isinstance(dependencies, (str, bytes)):
            raise TypeError(f"dependencies of {node!r} must be an iterable of nodes")
        unique = set()
        for dependency in dependencies:
            if not isinstance(dependency, str) or not dependency:
                raise ValueError(
                    f"dependency of {node!r} must be a non-empty string: "
                    f"{dependency!r}"
                )
            unique.add(dependency)
        normalised[node] = tuple(sorted(unique))
    return normalised


def reverse_closure(
    edges: Mapping[str, Iterable[str]], changed: Iterable[str]
) -> frozenset[str]:
    """Every node that transitively depends on a changed leaf (incl. leaves)."""
    normalised = normalise_edges(edges)
    if isinstance(changed, (str, bytes)):
        raise TypeError("changed must be an iterable of leaf nodes, not a string")
    reverse: dict[str, set[str]] = {}
    for node, dependencies in normalised.items():
        for dependency in dependencies:
            reverse.setdefault(dependency, set()).add(node)
    reached = set(changed)
    queue = deque(sorted(reached))
    while queue:
        node = queue.popleft()
        for dependent in sorted(reverse.get(node, ())):
            if dependent not in reached:
                reached.add(dependent)
                queue.append(dependent)
    return frozenset(reached)


def affected_plan(
    edges: Mapping[str, Iterable[str]], changed: Iterable[str]
) -> AffectedPlan:
    """Build the affected closure, re-verification set, order and cycles."""
    normalised = normalise_edges(edges)
    if isinstance(changed, (str, bytes)):
        raise TypeError("changed must be an iterable of leaf nodes, not a string")
    changed_set = set(changed)
    for leaf in changed_set:
        if not isinstance(leaf, str) or not leaf:
            raise ValueError(f"changed leaf must be a non-empty string: {leaf!r}")

    reverse: dict[str, set[str]] = {}
    for node, dependencies in normalised.items():
        for dependency in dependencies:
            reverse.setdefault(dependency, set()).add(node)

    affected = set(changed_set)
    queue = deque(sorted(changed_set))
    while queue:
        node = queue.popleft()
        for dependent in sorted(reverse.get(node, ())):
            if dependent not in affected:
                affected.add(dependent)
                queue.append(dependent)

    order, cycles = _scc_order(normalised, affected)
    return AffectedPlan(
        changed=tuple(sorted(changed_set)),
        affected=tuple(sorted(affected)),
        must_reverify=tuple(sorted(affected - changed_set)),
        order=order,
        cycles=cycles,
    )


def _scc_order(
    edges: Mapping[str, tuple[str, ...]], affected: set[str]
) -> tuple[tuple[str, ...], tuple[tuple[str, ...], ...]]:
    """Kosaraju (iterative): SCCs, dependencies-first order, reported cycles."""
    nodes = sorted(affected)
    adjacency = {
        node: [dependency for dependency in edges.get(node, ()) if dependency in affected]
        for node in nodes
    }

    finish: list[str] = []
    visited: set[str] = set()
    for start in nodes:
        if start in visited:
            continue
        visited.add(start)
        stack: list[tuple[str, Iterable[str]]] = [(start, iter(adjacency[start]))]
        while stack:
            node, successors = stack[-1]
            advanced = False
            for successor in successors:
                if successor not in visited:
                    visited.add(successor)
                    stack.append((successor, iter(adjacency[successor])))
                    advanced = True
                    break
            if not advanced:
                stack.pop()
                finish.append(node)

    reverse: dict[str, list[str]] = {node: [] for node in nodes}
    for node in nodes:
        for dependency in adjacency[node]:
            reverse[dependency].append(node)
    for node in nodes:
        reverse[node].sort()

    assigned: set[str] = set()
    components: list[list[str]] = []
    for start in reversed(finish):
        if start in assigned:
            continue
        component: list[str] = []
        stack = [start]
        assigned.add(start)
        while stack:
            node = stack.pop()
            component.append(node)
            for dependent in reverse[node]:
                if dependent not in assigned:
                    assigned.add(dependent)
                    stack.append(dependent)
        components.append(component)

    cycles: list[tuple[str, ...]] = []
    for component in components:
        if len(component) > 1:
            cycles.append(tuple(sorted(component)))
        elif component[0] in adjacency[component[0]]:
            cycles.append((component[0],))
    cycles.sort()

    # Kosaraju discovers SCCs in topological order of the graph (dependents
    # first for this edge direction); reverse it so dependencies come first.
    ordered: list[str] = []
    for component in reversed(components):
        ordered.extend(sorted(component))
    return tuple(ordered), tuple(cycles)
