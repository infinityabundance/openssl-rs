#!/usr/bin/env python3
"""Deterministic, relation-aware impact propagation over the Campaign-B graph.

Standard library only.

An edge from A to B means "A depends on B". The edge's `relation` says *how*,
and the report does not treat every relation identically:

  * SECURITY_DEPENDENCE / COMPUTATIONAL_REDUCTION propagate to CLAIMS.
  * ATTACK_IMPLICATION records an attack path or capability. It is reported
    separately and is NOT automatic claim invalidation.
  * OPERATIONAL_DEPENDENCY propagates to operations.
  * IMPLEMENTATION_DEPENDENCY / COMMON_MODE_FAILURE propagate to implementation
    soundness, not to mathematical claims.

The query assumption itself is weakened directly, so its own effect class is
taken from its kind: an IMPLEMENTATION node affects implementation soundness,
an ENTROPY node affects operations and implementation soundness, and every other
kind affects claims.

Usage:
    python3 docs/CAMPAIGN-B/impact.py --assumption MODULE_LWE
    python3 docs/CAMPAIGN-B/impact.py --all
"""

import argparse
import json
import sys
from pathlib import Path

DEFAULT_GRAPH = Path(__file__).resolve().parent / "assumptions.json"

# Implementation assumptions whose failure is common-mode: they are cited by the
# IMPLEMENTATION_SOUNDNESS property of every mechanism. ENTROPY is the existing
# RNG/entropy-source node (RNG_ENTROPY_SOURCE is bound to it, not duplicated).
COMMON_MODE_ASSUMPTIONS = ("ALLOC_ROUTING", "DSO_STATE_OWNERSHIP", "ENTROPY")

# What a relation does to the dependent assumption.
RELATION_EFFECTS = {
    "SECURITY_DEPENDENCE": "CLAIM",
    "COMPUTATIONAL_REDUCTION": "CLAIM",
    "ATTACK_IMPLICATION": "ATTACK_IMPLICATION",
    "OPERATIONAL_DEPENDENCY": "OPERATIONS",
    "IMPLEMENTATION_DEPENDENCY": "IMPLEMENTATION_SOUNDNESS",
    "COMMON_MODE_FAILURE": "IMPLEMENTATION_SOUNDNESS",
}

# Priority used only to pick a single display label when several effects meet.
EFFECT_PRIORITY = ("CLAIM", "IMPLEMENTATION_SOUNDNESS", "OPERATIONS",
                   "ATTACK_IMPLICATION")

CLAIM_EFFECTS = {"CLAIM"}
IMPLEMENTATION_EFFECTS = {"IMPLEMENTATION_SOUNDNESS"}
OPERATIONAL_EFFECTS = {"OPERATIONS"}


def load_graph(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def build_index(graph):
    assumptions = {a["id"]: a for a in graph.get("assumptions", [])}
    mechanisms = {m["id"]: m for m in graph.get("mechanisms", [])}
    obligations = {o["id"]: o for o in graph.get("obligations", [])}
    consumers = {c["id"]: c for c in graph.get("consumers", [])}
    dependents = {}
    for edge in graph.get("edges", []):
        dependents.setdefault(edge["to"], []).append(
            (edge["from"], edge.get("relation"))
        )
    return assumptions, mechanisms, obligations, consumers, dependents


def relation_closure(start, dependents):
    """Return ``{assumption: {relations that reached it}}`` including ``start``.

    The start node is marked ``QUERY``. A node is re-queued when a new relation
    reaches it, so a second relation cannot be lost through an early visit.
    """
    reached = {start: {"QUERY"}}
    stack = [start]
    while stack:
        current = stack.pop()
        for parent, relation in dependents.get(current, []):
            bucket = reached.setdefault(parent, set())
            if relation not in bucket:
                bucket.add(relation)
                stack.append(parent)
    return reached


def node_effect(node):
    """Effect class of weakening the query node itself."""
    kind = node.get("kind")
    if kind == "IMPLEMENTATION":
        return set(IMPLEMENTATION_EFFECTS)
    if kind == "ENTROPY":
        return set(OPERATIONAL_EFFECTS) | set(IMPLEMENTATION_EFFECTS)
    return set(CLAIM_EFFECTS)


def effects_for_assumption(assumption_id, start, node, reached):
    if assumption_id == start:
        return set(node_effect(node))
    effects = set()
    for relation in reached.get(assumption_id, set()):
        if relation == "QUERY":
            continue
        effects.add(RELATION_EFFECTS.get(relation, "CLAIM"))
    return effects


def effects_and_routes(cited, start, node, reached):
    effects = set()
    routes = []
    for assumption_id in cited:
        if assumption_id == start:
            effects |= node_effect(node)
            routes.append("%s(QUERY)" % assumption_id)
        elif assumption_id in reached:
            relations = sorted(r for r in reached[assumption_id] if r != "QUERY")
            for relation in relations:
                effects.add(RELATION_EFFECTS.get(relation, "CLAIM"))
            routes.append("%s(%s)" % (assumption_id, ",".join(relations)))
    return effects, routes


def primary_effect(effects):
    for effect in EFFECT_PRIORITY:
        if effect in effects:
            return effect
    return "UNCLASSIFIED"


def classify_properties(mechanisms, start, node, reached):
    """Return property rows split by relation-aware effect class.

    Each row is ``(mechanism, property, route, effect)``. ``route`` names the
    reaching assumption(s) and the relation(s), so the report labels every
    affected item with the relation that reached it.
    """
    buckets = {
        "direct": [],
        "transitive": [],
        "claim": [],
        "implementation": [],
        "operational": [],
        "attack": [],
    }
    mechanism_effects = {}
    for mechanism_id in sorted(mechanisms):
        for prop in mechanisms[mechanism_id].get("properties", []):
            cited = prop.get("assumptions", [])
            if start not in cited and not any(
                a in reached and a != start for a in cited
            ):
                continue
            effects, routes = effects_and_routes(cited, start, node, reached)
            if not routes:
                continue
            effect = primary_effect(effects)
            row = (mechanism_id, prop.get("name"),
                   "; ".join(routes), effect)
            if start in cited:
                buckets["direct"].append(row)
            else:
                buckets["transitive"].append(row)
            if effect == "CLAIM":
                buckets["claim"].append(row)
            elif effect == "IMPLEMENTATION_SOUNDNESS":
                buckets["implementation"].append(row)
            elif effect == "OPERATIONS":
                buckets["operational"].append(row)
            elif effect == "ATTACK_IMPLICATION":
                buckets["attack"].append(row)
            mechanism_effects.setdefault(mechanism_id, set()).update(effects)
    for key in buckets:
        buckets[key].sort()
    return buckets, mechanism_effects


def drop_common_mode(graph, mechanism_id):
    """Mutation control: remove the implementation assumptions from one
    mechanism's IMPLEMENTATION_SOUNDNESS property.

    This is applied to the in-memory graph only. With ALLOC_ROUTING as the
    query, exactly that mechanism must leave AFFECTED_MECHANISMS; if it does
    not, propagation is blanket rather than dependency-driven.
    """
    for mechanism in graph.get("mechanisms", []):
        if mechanism.get("id") != mechanism_id:
            continue
        for prop in mechanism.get("properties", []):
            if prop.get("name") == "IMPLEMENTATION_SOUNDNESS":
                prop["assumptions"] = [
                    aid for aid in prop.get("assumptions", [])
                    if aid not in COMMON_MODE_ASSUMPTIONS
                ]
        return True
    return False


def emit_list(title, rows):
    rows = sorted(rows)
    print("%s (%d):" % (title, len(rows)))
    if not rows:
        print("  (none)")
    for row in rows:
        print("  %s" % (row,))


def emit_properties(title, rows):
    print("%s (%d):" % (title, len(rows)))
    if not rows:
        print("  (none)")
    for mechanism_id, prop_name, route, effect in rows:
        print("  %s::%s [%s; via %s]"
              % (mechanism_id, prop_name, effect, route))


def emit_assumption_effects(title, identifiers, reached):
    rows = []
    for assumption_id in sorted(identifiers):
        relations = sorted(r for r in reached.get(assumption_id, set())
                           if r != "QUERY")
        rows.append("%s [%s]" % (assumption_id, ", ".join(relations)))
    emit_list(title, rows)


def report_assumption(graph, assumption_id):
    assumptions, mechanisms, obligations, consumers, dependents = build_index(graph)
    if assumption_id not in assumptions:
        print("ERROR: unknown assumption id %r" % assumption_id)
        print("QUERY_STATUS: NOT_FOUND")
        return 1

    node = assumptions[assumption_id]
    reached = relation_closure(assumption_id, dependents)
    buckets, mechanism_effects = classify_properties(
        mechanisms, assumption_id, node, reached
    )

    # Assumption-level effect classes (the query is not listed as its own impact).
    claim_assumptions = set()
    implementation_assumptions = set()
    operational_assumptions = set()
    attack_assumptions = set()
    for reachable in reached:
        if reachable == assumption_id:
            continue
        effects = effects_for_assumption(
            reachable, assumption_id, node, reached
        )
        if "CLAIM" in effects:
            claim_assumptions.add(reachable)
        if "IMPLEMENTATION_SOUNDNESS" in effects:
            implementation_assumptions.add(reachable)
        if "OPERATIONS" in effects:
            operational_assumptions.add(reachable)
        if "ATTACK_IMPLICATION" in effects and not (
            effects & (CLAIM_EFFECTS | IMPLEMENTATION_EFFECTS | OPERATIONAL_EFFECTS)
        ):
            attack_assumptions.add(reachable)

    claim_mechanisms = sorted({row[0] for row in buckets["claim"]})
    implementation_mechanisms = sorted({row[0] for row in buckets["implementation"]})
    operational_mechanisms = sorted({row[0] for row in buckets["operational"]})
    attack_mechanisms = sorted({row[0] for row in buckets["attack"]})
    affected_mechanisms = sorted(
        set(claim_mechanisms)
        | set(implementation_mechanisms)
        | set(operational_mechanisms)
    )
    affected_mechanism_set = set(affected_mechanisms)
    attack_mechanism_set = set(attack_mechanisms) - affected_mechanism_set
    affected_families = sorted({mechanisms[m]["family"] for m in affected_mechanisms})
    affected_family_set = set(affected_families)

    affected_obligations = sorted(
        oid for oid, obj in obligations.items()
        if set(obj.get("mechanisms", [])) & affected_mechanism_set
    )
    attack_obligations = sorted(
        oid for oid, obj in obligations.items()
        if set(obj.get("mechanisms", [])) & attack_mechanism_set
    )
    # A consumer is normally affected through its declared family exposure.
    # When an event covers *every* implemented mechanism, every named consumer
    # is affected as well: a shared allocator/runtime/entropy defect is not
    # family-specific, so a consumer with empty families_exposed (no observed
    # PQC negotiation) is not exempt. This remains derived from the affected
    # mechanism set, so dropping one mechanism reverts to family exposure.
    complete_coverage = bool(mechanisms) and \
        affected_mechanism_set == set(mechanisms)
    if complete_coverage:
        affected_consumers = sorted(consumers)
    else:
        affected_consumers = sorted(
            cid for cid, obj in consumers.items()
            if set(obj.get("families_exposed", [])) & affected_family_set
        )

    unaffected_assumptions = sorted(set(assumptions) - set(reached))
    unaffected_mechanisms = sorted(
        set(mechanisms) - affected_mechanism_set - attack_mechanism_set
    )
    unaffected_obligations = sorted(
        set(obligations) - set(affected_obligations) - set(attack_obligations)
    )
    unaffected_consumers = sorted(set(consumers) - set(affected_consumers))

    print("IMPACT REPORT")
    print("query_assumption: %s" % assumption_id)
    print("query_kind: %s" % node.get("kind"))
    print("query_health_state: %s" % node.get("health_state"))
    print("query_effect: %s" % ", ".join(sorted(node_effect(node))))
    print("")
    emit_assumption_effects(
        "TRANSITIVE_ASSUMPTIONS", set(reached) - {assumption_id}, reached
    )
    emit_properties("DIRECT_PROPERTIES", buckets["direct"])
    emit_properties("TRANSITIVE_PROPERTIES", buckets["transitive"])
    emit_assumption_effects(
        "CLAIM_IMPACTED_ASSUMPTIONS", claim_assumptions, reached
    )
    emit_assumption_effects(
        "ATTACK_IMPLICATION_ASSUMPTIONS", attack_assumptions, reached
    )
    emit_assumption_effects(
        "OPERATIONAL_IMPACT_ASSUMPTIONS", operational_assumptions, reached
    )
    emit_assumption_effects(
        "IMPLEMENTATION_SOUNDNESS_ASSUMPTIONS", implementation_assumptions, reached
    )
    emit_list("AFFECTED_MECHANISMS", affected_mechanisms)
    emit_list("CLAIM_AFFECTED_MECHANISMS", claim_mechanisms)
    emit_list("IMPLEMENTATION_AFFECTED_MECHANISMS", implementation_mechanisms)
    emit_list("OPERATIONAL_AFFECTED_MECHANISMS", operational_mechanisms)
    emit_properties("ATTACK_IMPLICATION_PROPERTIES", buckets["attack"])
    emit_list("ATTACK_IMPLICATION_MECHANISMS", attack_mechanisms)
    emit_list("AFFECTED_FAMILIES", affected_families)
    emit_list("AFFECTED_OBLIGATIONS", affected_obligations)
    emit_list("ATTACK_IMPLICATION_OBLIGATIONS", attack_obligations)
    emit_list("AFFECTED_CONSUMERS", affected_consumers)
    if complete_coverage:
        print("COMPLETE_COVERAGE: every implemented mechanism is affected, so "
              "every named consumer is affected; a shared runtime defect is not "
              "family-specific.")
    print("")
    emit_list("UNAFFECTED_ASSUMPTIONS", unaffected_assumptions)
    emit_list("UNAFFECTED_MECHANISMS", unaffected_mechanisms)
    emit_list("UNAFFECTED_OBLIGATIONS", unaffected_obligations)
    emit_list("UNAFFECTED_CONSUMERS", unaffected_consumers)
    print("")
    print("SUMMARY: direct_properties=%d transitive_properties=%d "
          "affected_mechanisms=%d affected_obligations=%d affected_consumers=%d "
          "unaffected_mechanisms=%d attack_implications=%d"
          % (len(buckets["direct"]), len(buckets["transitive"]),
             len(affected_mechanisms), len(affected_obligations),
             len(affected_consumers), len(unaffected_mechanisms),
             len(buckets["attack"])))
    print("SUMMARY_NOTE: ATTACK_IMPLICATION reports attack capability or an "
          "attack path only; it is NOT automatic claim invalidation. "
          "OPERATIONAL_DEPENDENCY affects operations, and "
          "IMPLEMENTATION_DEPENDENCY/COMMON_MODE_FAILURE affect implementation "
          "soundness, not mathematical claims.")
    print("QUERY_STATUS: FOUND")
    return 0


def report_all(graph):
    assumptions = graph.get("assumptions", [])
    print("ASSUMPTIONS (%d):" % len(assumptions))
    for node in sorted(assumptions, key=lambda a: a["id"]):
        print("  %s kind=%s health_state=%s"
              % (node["id"], node.get("kind"), node.get("health_state")))
    counts = {}
    for edge in graph.get("edges", []):
        counts[edge.get("relation")] = counts.get(edge.get("relation"), 0) + 1
    print("")
    print("EDGE_RELATIONS (%d):" % len(graph.get("edges", [])))
    for relation in sorted(counts):
        print("  %s: %d" % (relation, counts[relation]))
    print("QUERY_STATUS: FOUND")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assumption", help="assumption id to propagate")
    parser.add_argument("--all", action="store_true", help="list every assumption id")
    parser.add_argument(
        "--drop-common-mode", metavar="MECHANISM",
        help="mutation control: remove the implementation assumptions from one "
             "mechanism's IMPLEMENTATION_SOUNDNESS property (query with "
             "--assumption ALLOC_ROUTING)")
    parser.add_argument("--graph", default=str(DEFAULT_GRAPH), help="path to assumptions.json")
    args = parser.parse_args(argv[1:])

    if not args.all and not args.assumption:
        parser.error("provide --assumption ID or --all")

    try:
        graph = load_graph(args.graph)
    except (OSError, json.JSONDecodeError) as exc:
        print("ERROR: cannot load %s: %s" % (args.graph, exc))
        return 1

    if args.all:
        return report_all(graph)

    if args.drop_common_mode:
        if not drop_common_mode(graph, args.drop_common_mode):
            print("ERROR: unknown mechanism id %r" % args.drop_common_mode)
            print("QUERY_STATUS: NOT_FOUND")
            return 1
        print("DROP_COMMON_MODE: removed %s from %s IMPLEMENTATION_SOUNDNESS"
              % (", ".join(COMMON_MODE_ASSUMPTIONS), args.drop_common_mode))
    return report_assumption(graph, args.assumption)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
