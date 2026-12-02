#!/usr/bin/env python3
"""Deterministic impact propagation over the Campaign-B assumption graph.

Standard library only.

An edge from A to B means "A depends on B". A weakening of an assumption Z
therefore propagates to every assumption that can reach Z along edges
(directly or transitively), and from those assumptions to the mechanism
properties that cite them, then to obligations and downstream consumers.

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
        dependents.setdefault(edge["to"], []).append(edge["from"])
    return assumptions, mechanisms, obligations, consumers, dependents


def closure(start, dependents):
    """All assumptions impacted when `start` is affected (including start)."""
    seen = {start}
    stack = [start]
    while stack:
        current = stack.pop()
        for parent in dependents.get(current, []):
            if parent not in seen:
                seen.add(parent)
                stack.append(parent)
    return seen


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


def property_rows(mechanisms, assumption_filter):
    rows = []
    for mechanism_id in sorted(mechanisms):
        for prop in mechanisms[mechanism_id].get("properties", []):
            if assumption_filter(prop.get("assumptions", [])):
                rows.append((mechanism_id, prop.get("name")))
    return sorted(rows)


def emit_list(title, rows):
    rows = sorted(rows)
    print("%s (%d):" % (title, len(rows)))
    if not rows:
        print("  (none)")
    for row in rows:
        if isinstance(row, tuple):
            print("  %s::%s" % row)
        else:
            print("  %s" % row)


def report_assumption(graph, assumption_id):
    assumptions, mechanisms, obligations, consumers, dependents = build_index(graph)
    if assumption_id not in assumptions:
        print("ERROR: unknown assumption id %r" % assumption_id)
        print("QUERY_STATUS: NOT_FOUND")
        return 1

    reached = closure(assumption_id, dependents)
    direct = property_rows(mechanisms, lambda cited: assumption_id in cited)
    transitive = property_rows(
        mechanisms,
        lambda cited: assumption_id not in cited and bool(set(cited) & reached),
    )

    affected_mechanisms = sorted({row[0] for row in direct + transitive})
    affected_mechanism_set = set(affected_mechanisms)
    affected_families = sorted({mechanisms[m]["family"] for m in affected_mechanisms})
    affected_family_set = set(affected_families)

    affected_obligations = sorted(
        oid for oid, obj in obligations.items()
        if set(obj.get("mechanisms", [])) & affected_mechanism_set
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

    unaffected_assumptions = sorted(set(assumptions) - reached)
    unaffected_mechanisms = sorted(set(mechanisms) - affected_mechanism_set)
    unaffected_obligations = sorted(set(obligations) - set(affected_obligations))
    unaffected_consumers = sorted(set(consumers) - set(affected_consumers))

    node = assumptions[assumption_id]
    print("IMPACT REPORT")
    print("query_assumption: %s" % assumption_id)
    print("query_kind: %s" % node.get("kind"))
    print("query_health_state: %s" % node.get("health_state"))
    print("")
    emit_list("TRANSITIVE_ASSUMPTIONS", sorted(reached - {assumption_id}))
    emit_list("DIRECT_PROPERTIES", direct)
    emit_list("TRANSITIVE_PROPERTIES", transitive)
    emit_list("AFFECTED_MECHANISMS", affected_mechanisms)
    emit_list("AFFECTED_FAMILIES", affected_families)
    emit_list("AFFECTED_OBLIGATIONS", affected_obligations)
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
    print("SUMMARY: direct_properties=%d transitive_properties=%d affected_mechanisms=%d "
          "affected_obligations=%d affected_consumers=%d unaffected_mechanisms=%d"
          % (len(direct), len(transitive), len(affected_mechanisms),
             len(affected_obligations), len(affected_consumers),
             len(unaffected_mechanisms)))
    print("QUERY_STATUS: FOUND")
    return 0


def report_all(graph):
    assumptions = graph.get("assumptions", [])
    print("ASSUMPTIONS (%d):" % len(assumptions))
    for node in sorted(assumptions, key=lambda a: a["id"]):
        print("  %s kind=%s health_state=%s"
              % (node["id"], node.get("kind"), node.get("health_state")))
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
