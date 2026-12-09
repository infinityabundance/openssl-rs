#!/usr/bin/env python3
"""Structural test: the freeze order is topological over derivation edges.

``freeze_all.GENERATORS`` declares the order in which the record producers
run.  That order is only meaningful if every producer of a record runs before
every producer that consumes it: the consumers pin the producers' digests, so
a consumer scheduled first writes a record describing bytes that are about to
change (the evidence cascade).

The order used to be checked only against the hand-written ``requires`` list.
That list is a declaration, not a measurement.  This test measures it:

1. ``PRODUCED`` maps each generator to the record files it writes.
2. Those records are copied to a temporary tree and read with the real
   ``evidence_graph.build_graph``/``classified_edges``, so the edges are the
   ones the corpus actually contains.
3. For every edge the consumer is the source and the producer the target.
   A ``derivation`` edge must have ``position[producer] < position[consumer]``.
   A cross-generator ``coverage`` edge must satisfy the same order or be named
   in ``EXEMPT_EDGES``.  A cross-generator ``unclassified`` edge must always be
   named in ``EXEMPT_EDGES``: an edge the classifier cannot place is not
   silently treated as harmless.

Exemptions are per-edge and carry a reason.  There is no blanket skip: a stale
exemption (one that names an edge the graph no longer produces) fails the test,
and every unclassified cross-generator edge must be enumerated.

The synthetic controls prove the checker is not vacuous: a deliberately
reversed pair and an unexempted unclassified edge both fail.

Run by name (the real-registry test reads only ~22 MB of generator output):

    python3 -m unittest forensics.tools.tests.test_freeze_order -v
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import evidence_graph as eg  # noqa: E402
import freeze_all as fa  # noqa: E402

#: Generator id -> the record files that producer writes.  A directory glob is
#: used where the producer owns the whole directory.  Two entries are empty on
#: purpose: CBOM and RENDER write documentation, not evidence JSON, so they are
#: graph nodes neither as producers nor as consumers.
#:
#: ``evidence/b4/BUNDLE/**`` is deliberately *not* listed.  Those files are
#: byte-identical payload copies of A5/A9/A17/A10/B1 records placed in the
#: bundle; they are the artefact under test, not records B4 derives.  Counting
#: them as B4 output would create spurious digest edges from upstream records
#: to their own copies.
PRODUCED: dict[str, tuple[str, ...]] = {
    "UNSAFE": ("evidence/etp-t4/SAFETY-SITES.json",),
    "TRACE": ("evidence/etp-t1/TRACEABILITY.json",),
    "A15": ("evidence/a15/*.json",),
    "A17": ("evidence/a17/*.json",),
    "A5": ("evidence/a5/*.json",),
    "A9": ("evidence/a9/*.json", "evidence/a9/STATEMENTS/*.json"),
    "B2": ("evidence/b2/*.json",),
    "A19": ("evidence/a19/*.json",),
    "A20": ("evidence/a20/*.json",),
    "A21": ("evidence/a21/*.json",),
    "B4": ("evidence/b4/*.json",),
    "A22": ("evidence/a22/*.json",),
    "A26": ("evidence/a26/*.json",),
    "B8": ("evidence/b8/*.json",),
    "FRC": (
        "evidence/frc/FRONTIER-GAPS.json",
        "evidence/frc/SPECIFICATION-HIERARCHY.json",
    ),
    "A13": ("evidence/a13/*.json",),
    "A16": ("evidence/a16/*.json",),
    "A11": ("evidence/a11/*.json",),
    "CBOM": (),
    "RENDER": (),
}

#: Cross-generator edges the order cannot represent, each with its reason.
#: Entries are exact ``(consumer_record, producer_record)`` pairs, and the test
#: fails if the graph stops producing one (a stale exemption is not a licence).
EXEMPT_EDGES: dict[tuple[str, str], str] = {
    (
        "evidence/a16/INVENTORY.json",
        "evidence/a11/SCAN.json",
    ): "A16 population.excluded.paths excludes the A11 cut; an exclusion is "
       "not a dependency (A16 is written before A11 and omits it by decision)",
    (
        "evidence/a16/INVENTORY.json",
        "evidence/a11/CONTROLS.json",
    ): "A16 population.excluded.paths excludes the A11 cut",
    (
        "evidence/a16/INVENTORY.json",
        "evidence/a11/DIFFERENTIAL.json",
    ): "A16 population.excluded.paths excludes the A11 cut",
    (
        "evidence/a19/EVENTS.json",
        "evidence/a11/SCAN.json",
    ): "A19 EVENTS records old/new bound digests of A11 SCAN versions at "
       "pinned commits; the values are literals, not read at regeneration",
    (
        "evidence/a19/EVENTS.json",
        "evidence/a16/INVENTORY.json",
    ): "A19 EVENTS records old/new bound digests of A16 INVENTORY versions at "
       "pinned commits; the values are literals, not read at regeneration",
    (
        "evidence/a21/SUMMARY.json",
        "evidence/a20/DECISION.json",
    ): "A21's summary carries A20's decision as a content digest "
       "(decisionDigest = sha256 of DECISION.json). The field is a digest "
       "reference into A20's bytes, not a second producer-ordering constraint: "
       "the order it reflects is declared by 'A21 requires A20' and asserted by "
       "test_a21_digest_reference_is_ordered_by_the_registry, so the "
       "unclassified field is exempted rather than treated as an ordering edge",
    (
        "evidence/a21/RECONSTRUCTION.json",
        "evidence/a20/DECISION.json",
    ): "A21's reconstruction records the same decisionDigest reference to A20's "
       "decision; the order (A20 before A21) is declared by 'A21 requires A20' "
       "and asserted by test_a21_digest_reference_is_ordered_by_the_registry",
}


def _owner_map() -> tuple[dict[str, str], list[str]]:
    """Build ``record path -> generator id``; report declared-but-absent globs."""
    owner: dict[str, str] = {}
    missing: list[str] = []
    for generator_id, patterns in PRODUCED.items():
        for pattern in patterns:
            matches = sorted(fa.REPO_ROOT.glob(pattern))
            if not matches:
                missing.append(f"{generator_id}: {pattern}")
            for path in matches:
                relative = path.relative_to(fa.REPO_ROOT).as_posix()
                if relative in owner:
                    raise AssertionError(
                        f"{relative} is claimed by {owner[relative]} and "
                        f"{generator_id}"
                    )
                owner[relative] = generator_id
    return owner, missing


def _classified_edges(owner: dict[str, str]) -> dict[str, set[tuple[str, str]]]:
    """Read the real edges among the produced records, via ``evidence_graph``.

    Only the produced records are materialised in the temporary tree, so a
    digest or path reference to any other record does not resolve: the
    subgraph is bounded to the records this test orders, and an edge leaving it
    is out of scope by construction (it has no generator).
    """
    with tempfile.TemporaryDirectory(prefix="freeze-order-") as temporary:
        root = Path(temporary)
        for relative in owner:
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fa.REPO_ROOT / relative, target)
        graph = eg.build_graph(root, digest_census=False, keep_fields=True)
        return eg.classified_edges(graph)


def order_violations(
    order: list[str],
    owner: dict[str, str],
    classified: dict[str, set[tuple[str, str]]],
    exempt: dict[tuple[str, str], str],
) -> list[tuple[str, str, str, str]]:
    """Return ``(class, consumer record, producer record, reason)`` violations.

    An edge ``(source, target)`` means the source record consumes the target,
    so the target's generator must run first.  ``unclassified`` is never
    treated as benign: a cross-generator unclassified edge must be exempted
    explicitly.
    """
    position = {generator_id: index for index, generator_id in enumerate(order)}
    problems: list[tuple[str, str, str, str]] = []
    for edge_class, edges in classified.items():
        for source, target in sorted(edges):
            consumer = owner.get(source)
            producer = owner.get(target)
            if consumer is None or producer is None or consumer == producer:
                continue
            if (source, target) in exempt:
                continue
            if consumer not in position or producer not in position:
                problems.append(
                    (edge_class, source, target, "generator missing from the order")
                )
            elif edge_class == "unclassified":
                problems.append(
                    (edge_class, source, target,
                     "unclassified cross-generator edge is not exempt")
                )
            elif position[producer] >= position[consumer]:
                problems.append(
                    (edge_class, source, target,
                     f"{producer} must precede {consumer}")
                )
    return problems


class RealRegistry(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.owner, cls.missing = _owner_map()
        cls.classified = _classified_edges(cls.owner)
        cls.order = [generator.id for generator in fa.GENERATORS]

    def test_map_covers_every_registry_generator(self) -> None:
        registry = {generator.id for generator in fa.GENERATORS}
        self.assertEqual(
            set(PRODUCED),
            registry,
            "a generator was added or renamed without a PRODUCED entry, or a "
            "PRODUCED entry names no generator",
        )

    def test_every_declared_output_exists_and_has_one_owner(self) -> None:
        # _owner_map already refuses a double claim; a glob that matches
        # nothing would silently shrink the checked subgraph.
        self.assertEqual(self.missing, [])
        self.assertTrue(self.owner, "no produced records were found")

    def test_derivation_edges_are_topological(self) -> None:
        problems = order_violations(self.order, self.owner, self.classified, EXEMPT_EDGES)
        self.assertEqual(problems, [], "\n".join(map(str, problems)))

        # The assertion must not pass because there was nothing to check.
        cross_derivation = [
            edge
            for edge in self.classified["derivation"]
            if (consumer := self.owner.get(edge[0]))
            and (producer := self.owner.get(edge[1]))
            and consumer != producer
        ]
        self.assertGreaterEqual(len(cross_derivation), 20)
        for edge in (
            ("evidence/a9/STATEMENTS.json", "evidence/a5/ADMISSION.json"),
            ("evidence/b2/TOKENS.json", "evidence/a9/STATEMENTS/a5-admission.json"),
            ("evidence/a19/PROPAGATION.json", "evidence/etp-t1/TRACEABILITY.json"),
        ):
            self.assertIn(edge, self.classified["derivation"])

    def test_exemptions_are_live(self) -> None:
        observed = {
            edge
            for edges in self.classified.values()
            for edge in edges
        }
        stale = sorted(set(EXEMPT_EDGES) - observed)
        self.assertEqual(stale, [], f"stale exemptions: {stale}")

    def test_every_unclassified_cross_generator_edge_is_exempt(self) -> None:
        unclassified = [
            edge
            for edge in self.classified["unclassified"]
            if (consumer := self.owner.get(edge[0]))
            and (producer := self.owner.get(edge[1]))
            and consumer != producer
        ]
        for edge in unclassified:
            self.assertIn(
                edge,
                EXEMPT_EDGES,
                f"unclassified cross-generator edge needs an explicit exemption: {edge}",
            )

    def test_a21_digest_reference_is_ordered_by_the_registry(self) -> None:
        # The A21 records reference A20's decision by content digest. That edge
        # is exempted from the generic classifier walk only because the field
        # (``decisionDigest``) has no classification rule; the order it implies
        # is real, so it is asserted here rather than assumed: A21 describes
        # A20's decision and must therefore run after A20.
        order = [generator.id for generator in fa.GENERATORS]
        self.assertLess(order.index("A20"), order.index("A21"))
        a21 = next(generator for generator in fa.GENERATORS if generator.id == "A21")
        self.assertIn("A20", a21.requires)


class SyntheticControl(unittest.TestCase):
    """Prove the checker fails on a deliberately wrong registry/order."""

    OWNER = {"evidence/p/p.json": "P", "evidence/c/c.json": "C"}
    EDGES = {("evidence/c/c.json", "evidence/p/p.json")}  # C consumes P

    def test_correct_order_has_no_violation(self) -> None:
        problems = order_violations(
            ["P", "C"], self.OWNER, {"derivation": self.EDGES}, {}
        )
        self.assertEqual(problems, [])

    def test_reversed_pair_fails(self) -> None:
        problems = order_violations(
            ["C", "P"], self.OWNER, {"derivation": self.EDGES}, {}
        )
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0][:3],
                         ("derivation", "evidence/c/c.json", "evidence/p/p.json"))

    def test_coverage_edge_is_also_ordered(self) -> None:
        problems = order_violations(
            ["C", "P"], self.OWNER, {"coverage": self.EDGES}, {}
        )
        self.assertEqual(len(problems), 1)

    def test_unclassified_edge_needs_an_exemption(self) -> None:
        problems = order_violations(
            ["P", "C"], self.OWNER, {"unclassified": self.EDGES}, {}
        )
        self.assertEqual(len(problems), 1, "an unclassified edge was skipped")
        exempt = {("evidence/c/c.json", "evidence/p/p.json"): "reason"}
        self.assertEqual(
            order_violations(["P", "C"], self.OWNER, {"unclassified": self.EDGES}, exempt),
            [],
        )

    def test_same_generator_edge_is_not_an_order_constraint(self) -> None:
        owner = {"evidence/p/a.json": "P", "evidence/p/b.json": "P"}
        edges = {("evidence/p/a.json", "evidence/p/b.json")}
        self.assertEqual(
            order_violations(["P"], owner, {"derivation": edges}, {}), []
        )

    def test_generator_missing_from_order_fails(self) -> None:
        problems = order_violations(
            ["P"], self.OWNER, {"derivation": self.EDGES}, {}
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("missing from the order", problems[0][3])


if __name__ == "__main__":
    unittest.main()
