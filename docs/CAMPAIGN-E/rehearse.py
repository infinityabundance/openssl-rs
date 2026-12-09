#!/usr/bin/env python3
"""Campaign E — deterministic cryptanalytic incident rehearsal over the Campaign-B graph.

Standard library only. Deterministic: every collection is sorted and no clock,
randomness, locale or environment value reaches the output.

What this tool is
-----------------
It reads *synthetic* incident records (``incidents.json``) and the Campaign-B
assumption graph (``docs/CAMPAIGN-B/assumptions.json``), and reports which
mechanisms, properties, obligations, assumptions and consumers a modelled
weakening would reach. It is a routing rehearsal. It performs no cryptanalysis,
executes no code from ``src/`` and establishes nothing about the shipped binary.

Propagation model (identical to ``docs/CAMPAIGN-B/impact.py``)
--------------------------------------------------------------
An edge ``A -> B`` means "A depends on B". Weakening ``B`` therefore reaches
every assumption that can reach ``B`` along the edges, transitively. A property
is DIRECTLY affected when its ``assumptions`` list names the trigger. It is
INDIRECTLY affected when it names a *reached* assumption other than the trigger
and does not name the trigger itself. Obligations and consumers follow from the
affected mechanisms and families.

Hybrid surviving-component model
--------------------------------
A mechanism that carries a ``combiner`` object is a hybrid KEM. It names a
survivorship mode (``surviving``), classical ``components`` and post-quantum
``pq_components`` (all assumption ids) and a ``spec_ref``. Under
``AT_LEAST_ONE`` the hybrid is affected only when **every** component is in the
broken set (it survives if at least one does); under ``ALL_REQUIRED`` it is
affected when **any** component breaks. The broken set is the transitive
closure of the event's ``broken_assumptions`` list when present, and of the
single ``triggering_assumption`` otherwise. Mechanisms without a ``combiner``
keep the single-trigger rule unchanged. ``--invert-combiner`` forces
``ALL_REQUIRED`` as a mutation-sensitivity control: it must change the reported
result, showing the outcome follows the survivorship model and is not a
constant.

Usage
-----
    python3 docs/CAMPAIGN-E/rehearse.py --all
    python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-009
    python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-010 --invert-combiner

Exit codes
----------
    0  reports produced (evidence cross-check drift, if any, is printed)
    2  bad invocation or unknown incident id
    3  inputs are unusable (missing graph/incidents, unknown assumption id,
       unknown obligation id, unknown scope, duplicate incident id)
"""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_INCIDENTS = HERE / "incidents.json"
DEFAULT_GRAPH = HERE.parent / "CAMPAIGN-B" / "assumptions.json"

SCOPES = (
    "ASYMPTOTIC_ONLY",
    "PARAMETER_SPECIFIC",
    "FAMILY_COMPROMISE",
    "IMPLEMENTATION_DEFECT",
    "RANDOMNESS_DEFECT",
    "SIDE_CHANNEL_REGRESSION",
    "PROOF_INVALIDATION",
)

# The sentence the brief requires when a needed property has no unaffected
# implemented mechanism behind it and the property is KEM confidentiality.
NO_DIVERSE_KEM = (
    "no mathematically diverse KEM implemented; FrodoKEM/HQC are P1 and "
    "NOT admitted"
)

PROPERTY_NAME_CAVEAT = (
    "property names are graph-local, not a global vocabulary: two mechanisms "
    "sharing a name are candidates for review, never established substitutes "
    "(for example RSA CONFIDENTIALITY is public-key encryption while AES "
    "CONFIDENTIALITY is symmetric, and SLH-DSA records EUF_CMA_UNFORGEABILITY "
    "where the other signature families record SIGNATURE_UNFORGEABILITY)"
)


class InputError(Exception):
    """Raised when the graph or the incident file cannot be used at all."""


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as exc:
        raise InputError("cannot read %s: %s" % (path, exc))
    except json.JSONDecodeError as exc:
        raise InputError("cannot parse %s: %s" % (path, exc))


def index_graph(graph):
    return (
        {a["id"]: a for a in graph.get("assumptions", [])},
        {m["id"]: m for m in graph.get("mechanisms", [])},
        {o["id"]: o for o in graph.get("obligations", [])},
        {c["id"]: c for c in graph.get("consumers", [])},
    )


def reverse_edges(graph):
    dependents = {}
    for edge in graph.get("edges", []):
        dependents.setdefault(edge["to"], []).append(edge["from"])
    return dependents


def closure(start, dependents):
    """Every assumption reached when ``start`` weakens (including ``start``)."""
    seen = {start}
    stack = [start]
    while stack:
        current = stack.pop()
        for parent in dependents.get(current, []):
            if parent not in seen:
                seen.add(parent)
                stack.append(parent)
    return seen


def hybrid_fails(combiner, reached, inverted):
    """Return True when a hybrid KEM is broken under the survivorship model."""
    components = list(combiner.get("components", [])) + list(
        combiner.get("pq_components", [])
    )
    if not components:
        return False
    broken = [c for c in components if c in reached]
    if inverted or combiner.get("surviving") == "ALL_REQUIRED":
        # ALL_REQUIRED: every component must survive, so any break fails it.
        return bool(broken)
    # AT_LEAST_ONE: it fails only when every component is in the broken set.
    return len(broken) == len(components)


def analyse(graph, trigger, broken_assumptions=None, inverted=False):
    """Return the affected-set view for one synthetic event.

    A legacy event names one ``triggering_assumption``. A multi-component event
    names a ``broken_assumptions`` list; mechanisms that declare a ``combiner``
    are then decided by survivorship, while non-hybrid mechanisms keep the
    single-trigger rule.
    """
    assumptions, mechanisms, obligations, consumers = index_graph(graph)
    dependents = reverse_edges(graph)

    zero_view = {
        "roots": [],
        "reached": set(),
        "direct_rows": [],
        "indirect_rows": [],
        "affected_mechanisms": [],
        "affected_obligations": [],
        "affected_families": [],
        "affected_consumers": [],
        "unaffected_mechanisms": sorted(mechanisms),
        "unaffected_obligations": sorted(obligations),
        "unaffected_consumers": sorted(consumers),
        "unaffected_assumptions": sorted(assumptions),
        "needed_properties": [],
    }

    if broken_assumptions is not None:
        hybrid_aware = True
        roots = list(broken_assumptions)
        if not roots:
            return zero_view
        reached = set()
        for root in roots:
            if root not in assumptions:
                raise InputError(
                    "broken_assumptions %r is not an assumption id in the graph"
                    % root
                )
            reached |= closure(root, dependents)
    else:
        hybrid_aware = False
        if trigger is None:
            return zero_view
        if trigger not in assumptions:
            raise InputError(
                "triggering_assumption %r is not an assumption id in the graph"
                % trigger
            )
        roots = [trigger]
        reached = closure(trigger, dependents)

    root_set = set(roots)
    indirect_sources = reached - root_set

    direct_rows = []
    indirect_rows = []
    for mechanism_id in sorted(mechanisms):
        mechanism = mechanisms[mechanism_id]
        if hybrid_aware and mechanism.get("combiner"):
            # A hybrid's effect is decided by its combiner, not by the
            # single-trigger rule; it is added below only when it fails.
            continue
        for prop in mechanism.get("properties", []):
            cited = prop.get("assumptions", [])
            if root_set & set(cited):
                direct_rows.append((mechanism_id, prop))
            elif set(cited) & indirect_sources:
                indirect_rows.append((mechanism_id, prop))

    if hybrid_aware:
        for mechanism_id in sorted(mechanisms):
            mechanism = mechanisms[mechanism_id]
            combiner = mechanism.get("combiner")
            if not combiner:
                continue
            if hybrid_fails(combiner, reached, inverted):
                for prop in mechanism.get("properties", []):
                    direct_rows.append((mechanism_id, prop))

    affected_mechanisms = sorted(
        {m for m, _ in direct_rows} | {m for m, _ in indirect_rows}
    )
    affected_set = set(affected_mechanisms)
    affected_families = sorted({mechanisms[m]["family"] for m in affected_mechanisms})
    family_set = set(affected_families)

    affected_obligations = sorted(
        oid
        for oid, obj in obligations.items()
        if set(obj.get("mechanisms", [])) & affected_set
    )
    # A consumer is normally reached through its declared family exposure. A
    # common-mode event that affects *every* implemented mechanism reaches every
    # named consumer as well, including one whose families_exposed is empty (no
    # observed PQC negotiation): a shared allocator/runtime/entropy defect is not
    # family-specific. Derived from the affected set, so a subset event reverts
    # to family exposure.
    complete_coverage = bool(mechanisms) and affected_set == set(mechanisms)
    if complete_coverage:
        affected_consumers = sorted(consumers)
    else:
        affected_consumers = sorted(
            cid
            for cid, obj in consumers.items()
            if set(obj.get("families_exposed", [])) & family_set
        )

    needed_properties = sorted(
        {prop["name"] for _, prop in direct_rows + indirect_rows}
    )

    return {
        "roots": roots,
        "reached": reached,
        "direct_rows": direct_rows,
        "indirect_rows": indirect_rows,
        "affected_mechanisms": affected_mechanisms,
        "affected_obligations": affected_obligations,
        "affected_families": affected_families,
        "affected_consumers": affected_consumers,
        "unaffected_mechanisms": sorted(set(mechanisms) - affected_set),
        "unaffected_obligations": sorted(set(obligations) - set(affected_obligations)),
        "unaffected_consumers": sorted(set(consumers) - set(affected_consumers)),
        "unaffected_assumptions": sorted(set(assumptions) - reached),
        "needed_properties": needed_properties,
    }


def emit_rows(rows):
    if not rows:
        print("  (none)")
        return
    for mechanism_id, prop in rows:
        print(
            "  %s::%s [status=%s] assumptions=%s"
            % (
                mechanism_id,
                prop.get("name"),
                prop.get("status"),
                ",".join(prop.get("assumptions", [])),
            )
        )


def emit_ids(title, ids):
    print("  %s (%d): %s" % (title, len(ids), ", ".join(ids) if ids else "(none)"))


def hybrid_report(mechanisms, reached, inverted):
    """Print the dedicated hybrid surviving-component section."""
    print("HYBRID SURVIVING-COMPONENT")
    model = "ALL_REQUIRED (--invert-combiner)" if inverted else "AT_LEAST_ONE (data)"
    print("  survivorship model: %s" % model)
    print("  note: survivorship is a stated combiner property, not a security proof;")
    print("        the normative binding to SP 800-227 / RFC 9954 is UNVERIFIED.")
    rows = 0
    for mechanism_id in sorted(mechanisms):
        combiner = mechanisms[mechanism_id].get("combiner")
        if not combiner:
            continue
        rows += 1
        components = list(combiner.get("components", [])) + list(
            combiner.get("pq_components", [])
        )
        broken = [c for c in components if c in reached]
        intact = [c for c in components if c not in reached]
        surviving = "ALL_REQUIRED" if inverted else combiner.get("surviving")
        if hybrid_fails(combiner, reached, inverted):
            status = "FAILS"
            if surviving == "ALL_REQUIRED":
                reason = "a required component is broken: %s" % (
                    ", ".join(broken) or "(none)")
            else:
                reason = "all components broken: %s" % (
                    ", ".join(broken) or "(none)")
        else:
            status = "SURVIVES"
            reason = "surviving component(s): %s" % (
                ", ".join(intact) or "(none)")
        print(
            "  - %s: %s [model=%s] components=%s; %s"
            % (mechanism_id, status, surviving, ",".join(components), reason)
        )
    if rows == 0:
        print("  (no hybrid mechanism declares combiner metadata)")
    print("")


def crosscheck(incident, view, obligations):
    """Compare the authored new_evidence_required against the derived set."""
    authored = incident.get("new_evidence_required", [])
    unknown = [o for o in authored if o not in obligations]
    derived = view["affected_obligations"]
    if unknown:
        return "DRIFT unknown obligation ids in new_evidence_required: %s" % ", ".join(
            unknown
        )
    if sorted(authored) != derived:
        missing = sorted(set(derived) - set(authored))
        extra = sorted(set(authored) - set(derived))
        return "DRIFT authored!=derived (missing=%s, extra=%s)" % (
            missing or "none",
            extra or "none",
        )
    return "MATCH"


def render(graph, incident, assumptions, mechanisms, obligations, consumers,
           inverted=False):
    view = analyse(
        graph,
        incident.get("triggering_assumption"),
        incident.get("broken_assumptions"),
        inverted,
    )

    print("=" * 78)
    print("INCIDENT: %s" % incident["id"])
    print("KIND: %s" % incident["kind"])
    broken_assumptions = incident.get("broken_assumptions")
    if broken_assumptions is None:
        print("TRIGGER: %s" % (incident.get("triggering_assumption") or "(none)"))
    else:
        print("TRIGGER: (none; multi-component event)")
        print("BROKEN_COMPONENTS: %s"
              % (", ".join(broken_assumptions) if broken_assumptions else "(none)"))
    print("SCOPE: %s" % incident.get("scope"))
    print("SYNTHETIC: yes — no cryptanalytic claim, no defect asserted")
    print("SUMMARY: %s" % incident["summary"])
    print(
        "AFFECTED: %d"
        % len(view["affected_mechanisms"])
    )
    if mechanisms and len(view["affected_mechanisms"]) == len(mechanisms):
        print(
            "COMMON_MODE: every implemented mechanism is affected; mathematical "
            "diversity does NOT mitigate this class (a shared allocator/runtime "
            "defect reaches all families)."
        )
    print(
        "UNAFFECTED: %d mechanisms / %d obligations / %d consumers / %d assumptions"
        % (
            len(view["unaffected_mechanisms"]),
            len(view["unaffected_obligations"]),
            len(view["unaffected_consumers"]),
            len(view["unaffected_assumptions"]),
        )
    )
    print("EVIDENCE_CROSSCHECK: %s" % crosscheck(incident, view, obligations))
    if view["reached"]:
        print("REACHED_ASSUMPTIONS: %s" % ", ".join(sorted(view["reached"])))
    print("")

    print("DIRECTLY AFFECTED")
    print("  count: %d mechanism(s), %d property row(s)"
          % (len({m for m, _ in view["direct_rows"]}), len(view["direct_rows"])))
    emit_rows(view["direct_rows"])
    print("")

    print("INDIRECTLY AFFECTED")
    print("  count: %d mechanism(s) reached transitively, %d property row(s)"
          % (len({m for m, _ in view["indirect_rows"]}), len(view["indirect_rows"])))
    emit_rows(view["indirect_rows"])
    emit_ids("affected obligations", view["affected_obligations"])
    print("")

    print("UNAFFECTED")
    emit_ids("mechanisms", view["unaffected_mechanisms"])
    emit_ids("obligations", view["unaffected_obligations"])
    emit_ids("consumers", view["unaffected_consumers"])
    emit_ids("assumptions", view["unaffected_assumptions"])
    print("")

    print("MIGRATION OPTIONS")
    if not view["needed_properties"]:
        print("  (no property is affected; every implemented mechanism is available)")
    affected_families = set(view["affected_families"])
    for name in view["needed_properties"]:
        alternatives = [
            mid
            for mid in view["unaffected_mechanisms"]
            if any(p.get("name") == name for p in mechanisms[mid].get("properties", []))
        ]
        if alternatives:
            labelled = []
            for mid in alternatives:
                family = mechanisms[mid]["family"]
                suffix = " [same family as an affected mechanism]" if family in affected_families else ""
                labelled.append("%s(%s)%s" % (mid, family, suffix))
            print(
                "  - %s: unaffected implemented candidate(s): %s"
                % (name, ", ".join(labelled))
            )
        else:
            print(
                "  - %s: no unaffected implemented mechanism in this graph "
                "provides this property." % name
            )
            if name == "IND_CCA_CONFIDENTIALITY":
                print("      %s." % NO_DIVERSE_KEM)
                print(
                    "      a classical-only KEM/ECDH substitution restores "
                    "interoperability, not post-quantum confidentiality."
                )
    emit_ids("all unaffected implemented mechanisms", view["unaffected_mechanisms"])
    survivor_rows = [
        (mid, prop)
        for mid, prop in view["direct_rows"] + view["indirect_rows"]
        if prop.get("surviving_component_model")
    ]
    for mid, prop in survivor_rows:
        print(
            "  - surviving-component model on %s::%s: %s"
            % (mid, prop.get("name"), prop["surviving_component_model"])
        )
    print("  caveat: %s." % PROPERTY_NAME_CAVEAT)
    print("")

    hybrid_report(mechanisms, view["reached"], inverted)

    print("REQUIRED NEW EVIDENCE")
    print("  obligations attached to affected mechanisms: %d"
          % len(view["affected_obligations"]))
    if not view["affected_obligations"]:
        print("  (none)")
    for oid in view["affected_obligations"]:
        obj = obligations[oid]
        touched = sorted(set(obj.get("mechanisms", [])) & set(view["affected_mechanisms"]))
        print(
            "  - %s state=%s mechanisms_affected=%d (%s)"
            % (oid, obj.get("state"), len(touched), ", ".join(touched))
        )
    print("  note: a state is not re-established by this rehearsal; closing any")
    print("        obligation requires code execution in a measured build window.")
    print("")

    print("PRESERVED EVIDENCE")
    emit_ids("unaffected mechanisms", view["unaffected_mechanisms"])
    print("  unaffected obligations and their state:")
    if not view["unaffected_obligations"]:
        print("    (none)")
    for oid in view["unaffected_obligations"]:
        print("    - %s state=%s" % (oid, obligations[oid].get("state")))
    emit_ids("unaffected consumers", view["unaffected_consumers"])
    print(
        "  note: preserved means bound to its exact source identity (§22); an "
        "unrelated edit elsewhere does not invalidate it, an edit to the "
        "mechanism it cites does."
    )
    print("")


def validate_incidents(incidents, graph):
    assumptions, _, obligations, _ = index_graph(graph)
    seen = set()
    for incident in incidents:
        ident = incident.get("id")
        if not ident:
            raise InputError("incident without an id")
        if ident in seen:
            raise InputError("duplicate incident id %r" % ident)
        seen.add(ident)
        if incident.get("scope") not in SCOPES:
            raise InputError("%s: unknown scope %r" % (ident, incident.get("scope")))
        trigger = incident.get("triggering_assumption")
        if trigger is not None and trigger not in assumptions:
            raise InputError(
                "%s: triggering_assumption %r is not in the graph" % (ident, trigger)
            )
        broken = incident.get("broken_assumptions")
        if broken is not None:
            if not isinstance(broken, list):
                raise InputError(
                    "%s: broken_assumptions must be an array" % ident
                )
            for broken_id in broken:
                if broken_id not in assumptions:
                    raise InputError(
                        "%s: broken_assumptions names unknown assumption %r"
                        % (ident, broken_id)
                    )
        for oid in incident.get("new_evidence_required", []):
            if oid not in obligations:
                raise InputError(
                    "%s: new_evidence_required names unknown obligation %r"
                    % (ident, oid)
                )
        if not isinstance(incident.get("summary"), str) or not incident["summary"]:
            raise InputError("%s: summary must be a non-empty string" % ident)


def main(argv):
    parser = argparse.ArgumentParser(
        description="Rehearse synthetic cryptanalytic incidents over the Campaign-B graph."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--incident", help="incident id, e.g. SYN-2026-009")
    group.add_argument("--all", action="store_true", help="every incident in order")
    parser.add_argument(
        "--invert-combiner", action="store_true",
        help="treat the hybrid combiner as ALL_REQUIRED (AND) instead of "
             "AT_LEAST_ONE; a mutation-sensitivity control showing the result "
             "depends on the survivorship model")
    parser.add_argument("--graph", default=str(DEFAULT_GRAPH), help="path to assumptions.json")
    parser.add_argument("--incidents", default=str(DEFAULT_INCIDENTS),
                        help="path to incidents.json")
    args = parser.parse_args(argv[1:])

    try:
        graph = load_json(args.graph)
        document = load_json(args.incidents)
        incidents = document.get("incidents", document)
        if not isinstance(incidents, list):
            raise InputError("incidents file must be an array or an object with 'incidents'")
        validate_incidents(incidents, graph)
    except InputError as exc:
        print("REHEARSAL_ERROR: %s" % exc)
        return 3

    assumptions, mechanisms, obligations, consumers = index_graph(graph)

    if args.all:
        for incident in incidents:
            render(graph, incident, assumptions, mechanisms, obligations, consumers,
                   args.invert_combiner)
        return 0

    selected = [i for i in incidents if i.get("id") == args.incident]
    if not selected:
        print("REHEARSAL_ERROR: unknown incident id %r" % args.incident)
        return 2
    render(graph, selected[0], assumptions, mechanisms, obligations, consumers,
           args.invert_combiner)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
