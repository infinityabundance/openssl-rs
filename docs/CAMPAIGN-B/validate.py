#!/usr/bin/env python3
"""Validate the Campaign-B cryptographic assumption graph.

Standard library only. Exits nonzero on any violation.

Checks:
  * required top-level sections and required fields per record;
  * duplicate ids (globally, across assumptions/mechanisms/obligations/consumers/sources);
  * dangling references in evidence_refs, property assumptions, reduction_ref,
    obligation mechanism refs, mechanism standard_ref and edge endpoints;
  * invalid health_state / property status / obligation state / assumption kind;
  * every assumption edge carries a `relation` from the six-value semantics set
    (SECURITY_DEPENDENCE, COMPUTATIONAL_REDUCTION, ATTACK_IMPLICATION,
    OPERATIONAL_DEPENDENCY, IMPLEMENTATION_DEPENDENCY, COMMON_MODE_FAILURE);
  * an optional assumption `parameterization` object has the documented shape;
  * every mechanism carries an `implementation_dependency_provenance` of
    DECLARED, INFERRED or WITNESSED_SOURCE (DECLARED is the default and is not
    evidence of an execution-path dependency);
  * any numeric field named probability, bits, confidence, security_level or
    bit_security, at any nesting depth;
  * when a mechanism carries an optional `combiner` object (hybrid KEM
    survivorship metadata), its required keys, the `surviving` mode, that every
    component names a declared assumption id, and that `spec_ref` is a declared
    source id or `UNVERIFIED`. The field is optional; a mechanism without it is
    validated exactly as before.
  * when a mechanism carries the optional `source_refs` array (source-witness
    bindings of the form `path::symbol`) and/or `absence_notes` array, their
    shapes are checked: `source_refs` must be non-empty `path::symbol` strings
    and `absence_notes` non-empty strings. Existence of the referenced file and
    symbol is *not* re-checked here -- `forensics/tools/graph_source_bind.py` is
    the single authority for that (AGENTS.md 22); this only keeps the field shape
    from drifting. Both fields are optional and additive.

Repo-relative references (evidence_refs and reduction_ref) are resolved against
an explicit repository root. The default is derived from *this script's* own
location (docs/CAMPAIGN-B/validate.py -> two directories up), so the behaviour
no longer depends on where the graph file itself lives.

Usage:
    python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json
    python3 docs/CAMPAIGN-B/validate.py --repo-root /path/to/repo graph.json
"""

import argparse
import json
import sys
from pathlib import Path

# docs/CAMPAIGN-B/validate.py -> repository root (independent of the graph path).
DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# Assumption hardness is always assumed, never established. The strongest
# health value is therefore ASSUMED_HARD. `ESTABLISHED` remains valid only for
# property.status and obligation.state, which are different enums.
HEALTH_STATES = {
    "ASSUMED_HARD", "ACTIVE_DEVELOPMENT", "ASYMPTOTIC_WEAKENING",
    "CONCRETE_MARGIN_REDUCTION", "PARAMETER_CONCERN", "PRACTICAL_BREAK",
    "INVALIDATED", "UNKNOWN",
}

# The six and only relations an assumption edge may carry. The relation is not
# decorative: impact.py propagates claims, operations, implementation soundness
# and attack implications differently.
RELATIONS = {
    "COMPUTATIONAL_REDUCTION", "SECURITY_DEPENDENCE", "ATTACK_IMPLICATION",
    "OPERATIONAL_DEPENDENCY", "IMPLEMENTATION_DEPENDENCY", "COMMON_MODE_FAILURE",
}

# Provenance of a mechanism-level IMPLEMENTATION_SOUNDNESS binding. DECLARED is
# a declaration only; it is not evidence that the dependency is exercised.
IMPLEMENTATION_PROVENANCE = {"DECLARED", "INFERRED", "WITNESSED_SOURCE"}

ASSUMPTION_KINDS = {
    "FACTORING", "RSA_INVERSION", "FF_DLOG", "EC_DLOG", "EC_DH", "LWE", "RING_LWE",
    "MODULE_LWE", "SIS", "MODULE_SIS", "CODE_DECODING", "HASH_PREIMAGE",
    "HASH_SECOND_PREIMAGE", "HASH_COLLISION", "PRF", "PRP", "AEAD_INTEGRITY", "ROM", "QROM",
    "ENTROPY", "SECURITY_REDUCTION", "IMPLEMENTATION",
}

# `OPEN` is accepted additively for implementation-soundness properties whose
# reduction/audit has not been attempted. It is distinct from UNVERIFIED (a
# property whose evidence is absent but scoped) and does not relax any existing
# rule: it only widens the enum, and no prior property used it.
PROPERTY_STATUS = {"ESTABLISHED", "UNVERIFIED", "ACTIVE_DEVELOPMENT", "INVALIDATED", "OPEN"}
OBLIGATION_STATES = {"OPEN", "ESTABLISHED", "UNVERIFIED"}
FORBIDDEN_NUMERIC_KEYS = {
    "probability", "bits", "confidence", "security_level", "bit_security",
}

REQUIRED_SECTIONS = ["sources", "assumptions", "mechanisms", "obligations", "consumers"]

REQUIRED_FIELDS = {
    "source": ["id", "url"],
    "assumption": ["id", "kind", "statement", "scope", "health_state", "evidence_refs", "non_claims"],
    "mechanism": ["id", "family", "parameter_set", "standard_ref", "evidence_refs", "properties",
                  "implementation_dependency_provenance"],
    "property": ["name", "assumptions", "reduction_ref", "status"],
    "obligation": ["id", "mechanisms", "state", "evidence_refs"],
    "consumer": ["id", "families_exposed", "evidence_refs", "non_claims"],
}


class Checker:
    def __init__(self, graph_path, repo_root):
        self.graph_path = Path(graph_path).resolve()
        # Repo-relative refs resolve against an explicit root, never the graph path.
        self.repo_root = Path(repo_root).resolve()
        self.violations = []
        self.ids = {}
        self.assumption_ids = set()
        self.mechanism_ids = set()
        self.obligation_ids = set()
        self.consumer_ids = set()
        self.source_ids = set()

    def fail(self, message):
        self.violations.append(message)

    def add_id(self, kind, ident, where):
        if not isinstance(ident, str) or not ident:
            self.fail("%s: missing or non-string id" % where)
            return
        if ident in self.ids:
            self.fail("duplicate id %r (as %s at %s, already %s)"
                      % (ident, kind, where, self.ids[ident]))
        else:
            self.ids[ident] = kind
        getattr(self, kind + "_ids", set()).add(ident)

    def is_path(self, ref):
        try:
            candidate = Path(ref)
            if not candidate.is_absolute():
                candidate = self.repo_root / ref
            return candidate.exists()
        except (OSError, ValueError):
            return False

    def resolvable(self, ref):
        return isinstance(ref, str) and (ref in self.ids or self.is_path(ref))

    def require_fields(self, record, record_type, where):
        for field in REQUIRED_FIELDS[record_type]:
            if field not in record:
                self.fail("%s: missing required field %r" % (where, field))

    def check_evidence(self, refs, where):
        if not isinstance(refs, list):
            self.fail("%s: evidence_refs must be an array" % where)
            return
        for ref in refs:
            if ref == "UNVERIFIED":
                self.fail("%s: 'UNVERIFIED' is not a valid evidence_ref" % where)
            elif not self.resolvable(ref):
                self.fail("%s: dangling evidence_ref %r" % (where, ref))

    def check_combiner(self, combiner, where):
        """Validate an optional mechanism-level hybrid combiner object.

        Additive: the field is optional and no existing rule is relaxed. It
        records which assumptions a hybrid KEM combines and how it survives.
        """
        cwhere = "%s.combiner" % where
        if not isinstance(combiner, dict):
            self.fail("%s: combiner must be an object" % cwhere)
            return
        for field in ("surviving", "components", "pq_components", "spec_ref"):
            if field not in combiner:
                self.fail("%s: missing required field %r" % (cwhere, field))
        if combiner.get("surviving") not in {"AT_LEAST_ONE", "ALL_REQUIRED"}:
            self.fail("%s: invalid surviving mode %r (expected AT_LEAST_ONE "
                      "or ALL_REQUIRED)" % (cwhere, combiner.get("surviving")))
        for field in ("components", "pq_components"):
            values = combiner.get(field)
            if not isinstance(values, list) or not values:
                self.fail("%s: %s must be a non-empty array" % (cwhere, field))
                continue
            for ref in values:
                if ref not in self.assumption_ids:
                    self.fail("%s: %s names unknown assumption %r"
                              % (cwhere, field, ref))
        spec_ref = combiner.get("spec_ref")
        if spec_ref != "UNVERIFIED" and spec_ref not in self.source_ids:
            self.fail("%s: spec_ref %r must be a declared source id or UNVERIFIED"
                      % (cwhere, spec_ref))

    def check_source_binding(self, node, where):
        """Validate the optional source-witness fields; additive, never required.

        `source_refs` entries are `path::symbol` strings; `absence_notes` are
        free-text strings that record an explicitly ABSENT layer. Existence is
        checked by `forensics/tools/graph_source_bind.py`, not here, so this
        validator keeps one authority for the graph's invariants and does not
        duplicate the binding court.
        """
        source_refs = node.get("source_refs")
        if source_refs is not None:
            if not isinstance(source_refs, list) or not source_refs:
                self.fail("%s.source_refs must be a non-empty array" % where)
            else:
                for index, ref in enumerate(source_refs):
                    if not isinstance(ref, str):
                        self.fail("%s.source_refs[%d] must be a string" % (where, index))
                        continue
                    path, sep, symbol = ref.partition("::")
                    if not sep or not path or not symbol:
                        self.fail("%s.source_refs[%d] %r must be 'path::symbol' "
                                  "with non-empty parts" % (where, index, ref))
        absence_notes = node.get("absence_notes")
        if absence_notes is not None:
            if not isinstance(absence_notes, list) or not absence_notes:
                self.fail("%s.absence_notes must be a non-empty array" % where)
            else:
                for index, note in enumerate(absence_notes):
                    if not isinstance(note, str) or not note:
                        self.fail("%s.absence_notes[%d] must be a non-empty string"
                                  % (where, index))

    def scan_numeric_keys(self, node, path="$"):
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(key, str) and key.lower() in FORBIDDEN_NUMERIC_KEYS \
                        and isinstance(value, (int, float)) and not isinstance(value, bool):
                    self.fail("forbidden numeric security field %r = %r at %s"
                              % (key, value, path))
                self.scan_numeric_keys(value, "%s.%s" % (path, key))
        elif isinstance(node, list):
            for index, value in enumerate(node):
                self.scan_numeric_keys(value, "%s[%d]" % (path, index))

    def run(self):
        try:
            with self.graph_path.open("r", encoding="utf-8") as handle:
                graph = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            print("VALIDATION FAILED: cannot load %s: %s" % (self.graph_path, exc))
            return 1

        if not isinstance(graph, dict):
            print("VALIDATION FAILED: top-level value is not an object")
            return 1
        for section in REQUIRED_SECTIONS:
            if section not in graph or not isinstance(graph[section], list):
                self.fail("missing or non-array top-level section %r" % section)

        # Pass 1: register ids and check record shape/enums.
        for collection, record_type in (
            ("sources", "source"),
            ("assumptions", "assumption"),
            ("mechanisms", "mechanism"),
            ("obligations", "obligation"),
            ("consumers", "consumer"),
        ):
            for index, record in enumerate(graph.get(collection, [])):
                where = "%s[%d]" % (collection, index)
                if not isinstance(record, dict):
                    self.fail("%s: record is not an object" % where)
                    continue
                self.require_fields(record, record_type, where)
                self.add_id(record_type, record.get("id"), where)

        # Pass 2: enums and record-level content.
        for index, node in enumerate(graph.get("assumptions", [])):
            where = "assumptions[%d](%s)" % (index, node.get("id"))
            if node.get("kind") not in ASSUMPTION_KINDS:
                self.fail("%s: invalid kind %r" % (where, node.get("kind")))
            if node.get("health_state") not in HEALTH_STATES:
                self.fail("%s: invalid health_state %r" % (where, node.get("health_state")))
            if not isinstance(node.get("statement"), str) or not node.get("statement"):
                self.fail("%s: statement must be a non-empty string" % where)
            if not isinstance(node.get("non_claims"), list):
                self.fail("%s: non_claims must be an array" % where)
            parameterization = node.get("parameterization")
            if parameterization is not None:
                pwhere = "%s.parameterization" % where
                if not isinstance(parameterization, dict):
                    self.fail("%s: must be an object" % pwhere)
                else:
                    for field in ("construction", "property", "adversary_model"):
                        if field not in parameterization:
                            self.fail("%s: missing required field %r" % (pwhere, field))
                    for field in ("construction", "adversary_model"):
                        values = parameterization.get(field)
                        if not isinstance(values, list) or not values:
                            self.fail("%s: %s must be a non-empty array" % (pwhere, field))
                        elif not all(isinstance(v, str) and v for v in values):
                            self.fail("%s: %s entries must be non-empty strings"
                                      % (pwhere, field))
                    prop = parameterization.get("property")
                    if not isinstance(prop, str) or not prop:
                        self.fail("%s: property must be a non-empty string" % pwhere)

        for index, node in enumerate(graph.get("mechanisms", [])):
            where = "mechanisms[%d](%s)" % (index, node.get("id"))
            if node.get("standard_ref") not in self.source_ids:
                self.fail("%s: standard_ref %r is not a declared source id"
                          % (where, node.get("standard_ref")))
            provenance = node.get("implementation_dependency_provenance")
            if provenance not in IMPLEMENTATION_PROVENANCE:
                self.fail("%s: invalid implementation_dependency_provenance %r "
                          "(expected one of %s)"
                          % (where, provenance,
                             ", ".join(sorted(IMPLEMENTATION_PROVENANCE))))
            properties = node.get("properties")
            if not isinstance(properties, list) or not properties:
                self.fail("%s: properties must be a non-empty array" % where)
                continue
            for pindex, prop in enumerate(properties):
                pwhere = "%s.properties[%d](%s)" % (where, pindex, prop.get("name"))
                if not isinstance(prop, dict):
                    self.fail("%s: property is not an object" % pwhere)
                    continue
                self.require_fields(prop, "property", pwhere)
                if prop.get("status") not in PROPERTY_STATUS:
                    self.fail("%s: invalid status %r" % (pwhere, prop.get("status")))
                if not isinstance(prop.get("assumptions"), list) or not prop.get("assumptions"):
                    self.fail("%s: assumptions must be a non-empty array" % pwhere)
                if not isinstance(prop.get("reduction_ref"), str):
                    self.fail("%s: reduction_ref must be a string" % pwhere)
            combiner = node.get("combiner")
            if combiner is not None:
                self.check_combiner(combiner, where)
            self.check_source_binding(node, where)

        for index, node in enumerate(graph.get("obligations", [])):
            where = "obligations[%d](%s)" % (index, node.get("id"))
            if node.get("state") not in OBLIGATION_STATES:
                self.fail("%s: invalid state %r" % (where, node.get("state")))
            if not isinstance(node.get("mechanisms"), list) or not node.get("mechanisms"):
                self.fail("%s: mechanisms must be a non-empty array" % where)

        # Pass 3: reference resolution.
        for index, node in enumerate(graph.get("sources", [])):
            self.require_fields(node, "source", "sources[%d]" % index)

        for index, node in enumerate(graph.get("assumptions", [])):
            where = "assumptions[%d](%s).evidence_refs" % (index, node.get("id"))
            self.check_evidence(node.get("evidence_refs"), where)

        for index, node in enumerate(graph.get("mechanisms", [])):
            where = "mechanisms[%d](%s).evidence_refs" % (index, node.get("id"))
            self.check_evidence(node.get("evidence_refs"), where)
            for pindex, prop in enumerate(node.get("properties", [])):
                pwhere = "mechanisms[%d](%s).properties[%d](%s)" % (
                    index, node.get("id"), pindex, prop.get("name"))
                for ref in prop.get("assumptions", []):
                    if ref not in self.assumption_ids:
                        self.fail("%s: dangling assumption ref %r" % (pwhere, ref))
                reduction_ref = prop.get("reduction_ref")
                if reduction_ref != "UNVERIFIED" and reduction_ref not in self.source_ids \
                        and reduction_ref not in self.obligation_ids \
                        and not self.is_path(reduction_ref):
                    self.fail("%s: dangling reduction_ref %r (must be source id, "
                              "obligation id, repo path, or UNVERIFIED)"
                              % (pwhere, reduction_ref))

        for index, node in enumerate(graph.get("obligations", [])):
            where = "obligations[%d](%s)" % (index, node.get("id"))
            self.check_evidence(node.get("evidence_refs"), where + ".evidence_refs")
            for ref in node.get("mechanisms", []):
                if ref not in self.mechanism_ids:
                    self.fail("%s: dangling mechanism ref %r" % (where, ref))

        for index, node in enumerate(graph.get("consumers", [])):
            where = "consumers[%d](%s)" % (index, node.get("id"))
            self.check_evidence(node.get("evidence_refs"), where + ".evidence_refs")
            if not isinstance(node.get("non_claims"), list):
                self.fail("%s: non_claims must be an array" % where)

        for index, edge in enumerate(graph.get("edges", [])):
            where = "edges[%d]" % index
            if not isinstance(edge, dict):
                self.fail("%s: edge is not an object" % where)
                continue
            for side in ("from", "to"):
                if edge.get(side) not in self.assumption_ids:
                    self.fail("%s: dangling %s ref %r" % (where, side, edge.get(side)))
            relation = edge.get("relation")
            if relation not in RELATIONS:
                self.fail("%s: missing or invalid relation %r (expected one of %s)"
                          % (where, relation, ", ".join(sorted(RELATIONS))))

        # Pass 4: forbidden numeric security fields, recursively.
        self.scan_numeric_keys(graph)

        # Summary.
        properties = sum(len(m.get("properties", [])) for m in graph.get("mechanisms", []))
        print("GRAPH SUMMARY")
        print("assumptions: %d" % len(graph.get("assumptions", [])))
        print("assumption_edges: %d" % len(graph.get("edges", [])))
        print("mechanisms: %d" % len(graph.get("mechanisms", [])))
        print("properties: %d" % properties)
        print("obligations: %d" % len(graph.get("obligations", [])))
        print("consumers: %d" % len(graph.get("consumers", [])))
        print("sources: %d" % len(graph.get("sources", [])))
        print("VIOLATIONS: %d" % len(self.violations))
        for violation in self.violations:
            print("- " + violation)
        if self.violations:
            print("RESULT: FAIL")
            return 1
        print("RESULT: PASS")
        return 0


def main(argv):
    parser = argparse.ArgumentParser(
        description="Validate the Campaign-B cryptographic assumption graph.")
    parser.add_argument("graph", help="path to assumptions.json")
    parser.add_argument(
        "--repo-root",
        default=str(DEFAULT_REPO_ROOT),
        help="repository root for resolving repo-relative references "
             "(default: this script's repository root, two directories up)")
    args = parser.parse_args(argv[1:])
    return Checker(args.graph, args.repo_root).run()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
