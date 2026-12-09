#!/usr/bin/env python3
"""openssl-rs — measure whether the evidence corpus can be regenerated in order.

Why this check exists
---------------------
The 2026-12-06 cascade diagnosis originally concluded that "no bounded pass
terminates" and that the evidence corpus is an infinite regress. That is too
strong. A finite acyclic dependency graph *can* be regenerated in topological
order; high fan-out does not imply nontermination. The narrower, useful finding
is that **independent local repairs do not reliably converge**: repairing one
record invalidates its consumers, and an unordered repairer has no way to know
which record must be rewritten first.

This tool replaces the claim with the checks the claim implies. It builds a
directed graph over the committed evidence records and reports:

* node and edge counts, and the top ten nodes by out-degree and in-degree;
* every strongly connected component with more than one node (a dependency
  cycle), found with an iterative Kosaraju pass so deep graphs cannot hit the
  Python recursion limit;
* every edge whose target is declared but absent from the corpus (a dangling
  dependency);
* with ``--claims-at-head``, for every record that embeds ``{path, sha256}``
  pairs, whether those digests match the current working tree — i.e. whether
  there is an *observation of that claim at HEAD*.

Edge rule
---------
``A -> B`` when record ``A`` embeds a digest of record ``B`` or names ``B`` by
path. Digests are found by scanning every JSON string value for a 64-hex token
and matching it against the SHA-256 of each evidence file's bytes. When a string
value is an explicit path to another evidence record, that path is also an edge,
including a ``path`` paired with a stale digest. Self-edges are dropped.

**Every edge is then classified** by the JSON field that produced it, using the
key path of the value (a digest lives under a leaf such as ``sha256``; the
semantic field is the enclosing key). Two documented sets apply:

* ``DERIVATION_FIELDS`` — the field says ``A`` consumes ``B``'s *content*, so
  re-emitting ``B`` obliges re-emitting ``A``: ``inputs``, ``producer``,
  ``sources``, ``reconstructedFrom``, ``observed``, ``subject``, ``evidence``,
  and clear synonyms such as ``derived_from`` / ``depends_on``.
* ``COVERAGE_FIELDS`` — the field merely *enumerates* ``B`` (a population list,
  an inventory, a scan scope): ``population`` / ``members``, ``files``,
  ``results``, ``inventory``, ``included``.

A coverage field scopes its whole subtree, so coverage wins when a key path
touches both sets. A key path that touches neither is **unclassified**: it is
reported, never guessed into a side. Only the derivation subgraph defines the
required regeneration order; coverage edges do not oblige a re-emission, and
unclassified edges leave the order unproven.

A reference to a file that is not an evidence record (a source file, a tool, a
build artefact) is **external**: it is not a node, so it is counted as an
external reference rather than turned into an edge or silently dropped.

What it does and does not prove
-------------------------------
It proves whether the corpus, under the rule above, is acyclic and whether its
declared dependencies resolve. An acyclic result means topological regeneration
is *possible*; it does not prove that every producer is deterministic, that its
declared identity field is meaningful, or that a regeneration has been performed.
A cyclic result names the records that must be ordered by hand or restructured.

Modes
-----
    python3 forensics/tools/evidence_graph.py                  # graph report
    python3 forensics/tools/evidence_graph.py --claims-at-head # + HEAD observation
    python3 forensics/tools/evidence_graph.py --json PATH      # full JSON report
    python3 forensics/tools/evidence_graph.py --negative-control
    python3 forensics/tools/evidence_graph.py --domain-control
    python3 forensics/tools/evidence_graph.py --baseline-control
    python3 forensics/tools/evidence_graph.py --write-baseline PATH
    python3 forensics/tools/evidence_graph.py --check-baseline PATH

Exit codes: 0 clean, 1 a cycle or a dangling edge exists (they are named),
2 cannot run (no evidence directory, unreadable root). With
``--check-baseline``, 0 means no cycle or dangling edge is absent from the
baseline, 1 names at least one new one, and 2 means the baseline cannot run.
A baseline entry that no longer occurs is reported as ``STALE-BASELINE``
without failing the new-deviation test.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = "evidence"
HEX64 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")

# A 64-hex token is not one kind of object. A SARIF fingerprint, a code-span
# hash and a file content digest are different hash domains, and counting them
# as one population lets a real stale-claim set hide behind benign noise. Every
# token is tagged before it is counted; only content digests are claims about
# a file's bytes. See ID-HASH-DOMAIN-CONFLATION in forensics/INSTRUMENT-DEFECTS.md.
DOMAIN_CONTENT = "content-digest"
DOMAIN_FINGERPRINT = "fingerprint"
DOMAIN_SPAN = "span/section"
DOMAIN_EPHEMERAL = "ephemeral"
DOMAIN_UNKNOWN = "unknown"
DOMAINS = (
    DOMAIN_CONTENT,
    DOMAIN_FINGERPRINT,
    DOMAIN_SPAN,
    DOMAIN_EPHEMERAL,
    DOMAIN_UNKNOWN,
)

# SARIF ``partialFingerprints`` and baseline/delta ``exact``/``logical`` hashes.
FINGERPRINT_FIELDS = frozenset({
    "partialfingerprints", "partial_fingerprints", "fingerprints", "fingerprint",
})
FINGERPRINT_LEAVES = frozenset({"exact", "logical", "a1exact", "a1logical"})
# Code-span and binary-section digests.
SPAN_LEAVES = frozenset({
    "span_hash", "span_current_hash", "spanhash", "spancurrenthash",
})
SECTION_FIELDS = frozenset({"sections", "section"})
# Fields that describe a file, record or artefact by content.
CONTENT_LEAVES = frozenset({"sha256", "digest", "recorddigest", "record_digest"})
CONTENT_FIELDS = frozenset({"inputs", "artefacts", "artifacts"})
# Paths under a declared experiment root are not tracked repository files: the
# run that produced them is gone, so their digests can never be tested at HEAD.
EXPERIMENT_ROOTS = ("subject/", "current/", "bridge/", "paired-main/", "court/")

# Field-name tokens used to classify the edge an occurrence produces. The key
# path is matched token-by-token; ``classify_edge`` records the precedence.
DERIVATION_FIELDS: frozenset[str] = frozenset({
    "inputs", "producer", "sources", "source", "reconstructedFrom",
    "reconstructed_from", "observed", "subject", "evidence", "derived_from",
    "derivedFrom", "depends_on", "dependencies", "carried_forward_from",
    "carriedForwardFrom", "carry_forward", "carryForward", "carry_chain",
    "carryChain", "closure_receipts", "closure", "closures", "ancestor",
    "ancestors", "predecessor", "predecessors", "citations", "corroboration",
    "reads",
})
COVERAGE_FIELDS: frozenset[str] = frozenset({
    "population", "populations", "members", "member", "files", "file",
    "results", "excluded", "inventory", "included", "scannedFiles",
    "populationFiles", "entries", "bundleFiles", "candidateFiles",
    "certificatePopulation", "superseded",
})

# Field-path rules that a bare token cannot express. Classification is by the
# full key path, matched as a contiguous window so a prefixed path such as
# ``claims.reconciliation.superseding_record.sha256`` still matches. None of
# these is triggered by a component name alone: two paths can end in the same
# word and mean opposite things, and a bare ``supersedes`` rule would collapse
# them.
PATH_CLASSIFICATION_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    # Prior-version reference (b82): names the record this one replaced. The
    # prior record's bytes are not read to regenerate this record, so it is an
    # identity reference, not a content dependency.
    (("identity", "supersedes"), "coverage"),
    # Forward supersession (ETP): the record that supersedes this one is
    # derived from it, and the edge can be self-referential. This is what makes
    # a self-settling claim visible, so it must remain a derivation. It is the
    # opposite relationship from `identity.supersedes` above.
    (("reconciliation", "superseding_record"), "derivation"),
    # Verification reference (FRC-6): an execution witness naming the witness
    # record it was checked against. Regeneration consumes no content from that
    # record, so this is a reference.
    (("binary_identity", "verified_against"), "coverage"),
    # Population list (B4): an 83-entry publication-rule enumeration that names
    # every evidence file. An enumeration, not a regeneration input.
    (("policy", "rules"), "coverage"),
    # Artefact measurement: the record recorded the artefact's digest/identity
    # (the sibling `sha256`), so its content depends on those bytes. Record
    # targets are therefore derivation, never a population list. Non-record
    # artefacts are reported as external references, not as edges.
    (("artefacts", "path"), "derivation"),
    (("artefacts", "sha256"), "derivation"),
    # Per-run artefact population: HISTORY-RUNS lists every artefact with a
    # verdict computed from the change set, not from the target's content. An
    # enumeration, so coverage; the many non-record artefacts are external.
    (("runs", "artefacts", "records", "path"), "coverage"),
    # Dependency of an artefact record: `dependency.id` names a content input of
    # the artefact the run analysed, so it is a derivation when it resolves to a
    # record (an `unresolved` dependency resolves to nothing and is external).
    (("runs", "artefacts", "records", "dependency", "id"), "derivation"),
    # Refusal locus: `where` names the record whose state produced the refusal;
    # re-emitting the refusal requires re-evaluating that record's content.
    (("runs", "refusals", "where"), "derivation"),
    # Verdict-change population: the repair record recomputed each receipt's
    # verdict from the receipt's content, so the list is derived from them.
    (("defect_1_acceptance_predicate", "receipts_whose_verdict_changes",
      "now_refused_receipts"), "derivation"),
    # Evidence identity bound to a step: path + digest name the evidence the
    # step consumed, so replaying the step requires that record's bytes.
    (("steps", "evidence_identity", "path"), "derivation"),
    (("steps", "evidence_identity", "sha256"), "derivation"),
    # Rebind source ledger: the rebind record reproduces/rebinds ledger records
    # derived from this source ledger, so its content depends on it.
    (("rebind", "ledger_source"), "derivation"),
    (("ledger_record", "ledger_source"), "derivation"),
    # Merkle leaf digest: the enclosing fixture/statement root is computed from
    # the leaf's bytes, so the digest is a measurement (derivation).
    (("leaves", "sha256"), "derivation"),
    # Refusal-condition artefact population: a static condition enumerates the
    # artefacts it ranges over; the condition text is not derived from them.
    (("conditions", "artefacts"), "coverage"),
    # Probe document: the probe result and the condition it tests are both
    # evaluated against that document, so its content is consumed.
    (("conditions", "probes", "document"), "derivation"),
    (("probes", "document"), "derivation"),
    # Reverse citation list: `citedBy` enumerates the consumers of a cost record;
    # the cost measurement is not derived from the citer's content.
    (("records", "citedBy"), "coverage"),
    # Per-artefact measurement table: each row's bytes/token counts are measured
    # from that artefact, so regenerating it requires the artefact's content.
    (("perArtefact", "path"), "derivation"),
)


class ToolError(Exception):
    """The corpus cannot be read well enough to produce a verdict."""


@dataclass
class Graph:
    nodes: list[str]
    edges: set[tuple[str, str]]
    dangling: set[tuple[str, str]]
    unparseable: list[str]
    # Distinct 64-hex tokens in the content-digest domain that match no record
    # file. This is not a file-digest or staleness count: the same token can be
    # matched by the census via a sibling path, and stale claims are counted
    # separately in ``digest_census['content_digest']``. Kept scoped to one
    # domain so the legacy aggregate can never be reported as the stale total.
    content_digest_unmatched: int
    digest_census: dict[str, Any] = field(default_factory=dict, repr=False)
    # The parsed corpus is never retained: ``build_graph`` streams one record at
    # a time. Only the compact ``(path, sha256)`` pairs needed by
    # ``claims_at_head`` survive a record, and only when that mode is requested.
    claims_pairs: dict[str, set[tuple[str, str]]] = field(
        default_factory=dict, repr=False
    )
    edge_fields: dict[tuple[str, str], set[tuple[str, ...]]] = field(
        default_factory=dict, repr=False
    )
    # (source record, repo-relative non-record path) references. These are not
    # graph edges: the target is not an evidence record, so it cannot be ordered
    # against the records, but the coupling is reported instead of dropped.
    external: set[tuple[str, str]] = field(default_factory=set, repr=False)
    external_fields: dict[tuple[str, str], set[tuple[str, ...]]] = field(
        default_factory=dict, repr=False
    )
    # Receipt-declaration projection, filled only when ``build_graph`` is asked
    # for it.  ``None`` means "not collected" (the consumer must traverse the
    # records itself); a list means "collected, possibly empty".  Collecting
    # this during the graph's single corpus pass is what keeps the gate from
    # re-traversing 2.6 GB of evidence JSON a second time.
    receipt_declarations: list[tuple[str, str, str, str]] | None = field(
        default=None, repr=False
    )
    receipt_unbacked_claims: list[tuple[str, str]] | None = field(
        default=None, repr=False
    )


GRAPH_SNAPSHOT_SCHEMA = "evidence-graph-snapshot"


def graph_snapshot(graph: Graph) -> dict[str, Any]:
    """Serialise the compact graph needed by graph consumers (JSON-safe).

    Only the data a consumer orders and compares survives: record ``nodes``, the
    classified ``edge_fields`` (entry -> field chains) and ``claims_pairs``
    (record -> declared ``(path, sha256)``).  The full-corpus parse is not
    retained, so a gate can reuse one scan instead of repeating the 2.6 GB
    corpus traversal per tool.
    """
    return {
        "schema": GRAPH_SNAPSHOT_SCHEMA,
        "nodes": list(graph.nodes),
        "edge_fields": [
            {"edge": list(edge), "fields": [list(chain) for chain in sorted(chains)]}
            for edge, chains in sorted(graph.edge_fields.items())
        ],
        "claims_pairs": [
            [source, [[reference, declared] for reference, declared in sorted(pairs)]]
            for source, pairs in sorted(graph.claims_pairs.items())
        ],
        "receipt_declarations": (
            None if graph.receipt_declarations is None
            else [list(item) for item in graph.receipt_declarations]
        ),
        "receipt_unbacked_claims": (
            None if graph.receipt_unbacked_claims is None
            else [list(item) for item in graph.receipt_unbacked_claims]
        ),
    }


def graph_from_snapshot(data: Any) -> Graph:
    """Rebuild a :class:`Graph` from :func:`graph_snapshot`, refusing a foreign one."""
    if not isinstance(data, dict) or data.get("schema") != GRAPH_SNAPSHOT_SCHEMA:
        raise ToolError(f"not a {GRAPH_SNAPSHOT_SCHEMA} snapshot")
    nodes = [node for node in data.get("nodes", []) if isinstance(node, str)]
    edge_fields: dict[tuple[str, str], set[tuple[str, ...]]] = {}
    for item in data.get("edge_fields", []):
        try:
            edge = (str(item["edge"][0]), str(item["edge"][1]))
            chains = {tuple(str(part) for part in chain)
                      for chain in item.get("fields", [])}
        except (KeyError, IndexError, TypeError):
            raise ToolError("malformed edge_fields in graph snapshot")
        edge_fields[edge] = chains
    claims_pairs: dict[str, set[tuple[str, str]]] = {}
    for entry in data.get("claims_pairs", []):
        try:
            source = str(entry[0])
            pairs = {(str(reference), str(declared)) for reference, declared in entry[1]}
        except (IndexError, TypeError, ValueError):
            raise ToolError("malformed claims_pairs in graph snapshot")
        claims_pairs[source] = pairs
    declarations = data.get("receipt_declarations")
    unbacked = data.get("receipt_unbacked_claims")
    try:
        receipt_declarations = (
            None if declarations is None
            else [(str(a), str(b), str(c), str(d)) for a, b, c, d in declarations]
        )
        receipt_unbacked = (
            None if unbacked is None
            else [(str(a), str(b)) for a, b in unbacked]
        )
    except (TypeError, ValueError):
        raise ToolError("malformed receipt projection in graph snapshot")
    return Graph(
        nodes=nodes,
        edges=set(edge_fields),
        dangling=set(),
        unparseable=[],
        content_digest_unmatched=0,
        digest_census={},
        claims_pairs=claims_pairs,
        edge_fields=edge_fields,
        external=set(),
        external_fields={},
        receipt_declarations=receipt_declarations,
        receipt_unbacked_claims=receipt_unbacked,
    )


def _sha256_file(path: str | Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _discover(root: Path) -> list[str]:
    evidence = root / EVIDENCE_DIR
    if not evidence.is_dir():
        raise ToolError(f"no {EVIDENCE_DIR}/ directory under {root}")
    records: list[str] = []
    for dirpath, dirnames, filenames in os.walk(evidence):
        dirnames[:] = sorted(name for name in dirnames if name != "__pycache__")
        for name in sorted(filenames):
            if name.endswith(".json"):
                full = Path(dirpath) / name
                records.append(full.relative_to(root).as_posix())
    return records


def _iter_dicts(node: Any) -> Iterator[dict[str, Any]]:
    """Yield every dict in a JSON tree without recursing."""
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            yield current
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _iter_string_values(
    node: Any, prefix: tuple[str, ...] = ()
) -> Iterator[tuple[tuple[str, ...], str, dict[str, Any] | None]]:
    """Yield ``(key_path, string, enclosing_dict)`` for every string.

    The enclosing dict is needed to pair a digest token with its sibling
    ``path`` without a second traversal: a hash's domain depends on the record
    it describes, not only on the field that holds it.
    """
    stack: list[tuple[Any, tuple[str, ...], dict[str, Any] | None]] = [
        (node, prefix, None)
    ]
    while stack:
        current, chain, parent = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                stack.append((value, chain + (key,), current))
        elif isinstance(current, list):
            for value in current:
                stack.append((value, chain, parent))
        elif isinstance(current, str):
            yield chain, current, parent


def _path_class(chain: tuple[str, ...]) -> str | None:
    """Return the class of the first field-path rule matching ``chain``."""
    for window, edge_class in PATH_CLASSIFICATION_RULES:
        size = len(window)
        for start in range(len(chain) - size + 1):
            if chain[start:start + size] == window:
                return edge_class
    return None


def classify_edge(chains: set[tuple[str, ...]]) -> str:
    """Classify one edge by every field path that produced it.

    Path rules are consulted first and matched against the whole key path, so
    the classification distinguishes paths that share a final word. A coverage
    path still wins when an edge is both enumerated and consumed. Only then do
    the token sets apply. A path that matches neither is ``unclassified`` and
    is reported rather than assigned.
    """
    path_classes = {
        edge_class
        for edge_class in (_path_class(chain) for chain in chains)
        if edge_class is not None
    }
    if "coverage" in path_classes:
        return "coverage"
    if path_classes:
        return "derivation"
    tokens = {token for chain in chains for token in chain}
    if tokens & COVERAGE_FIELDS:
        return "coverage"
    if tokens & DERIVATION_FIELDS:
        return "derivation"
    return "unclassified"


def classified_edges(
    graph: Graph,
) -> dict[str, set[tuple[str, str]]]:
    sets: dict[str, set[tuple[str, str]]] = {
        "derivation": set(),
        "coverage": set(),
        "unclassified": set(),
    }
    for edge, chains in graph.edge_fields.items():
        sets[classify_edge(chains)].add(edge)
    return sets


def _normalise_path(value: str, root: Path) -> str | None:
    """Return a repo-relative POSIX path, or None for anything outside the repo."""
    text = value.strip()
    if not text:
        return None
    candidate = Path(text)
    if candidate.is_absolute():
        try:
            text = candidate.relative_to(root).as_posix()
        except ValueError:
            return None
    text = text.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    if not text or text.startswith("../") or "/../" in text:
        return None
    return text


def _sibling_path(parent: dict[str, Any] | None) -> str | None:
    """Return the ``path`` recorded beside a digest, if there is one."""
    if not isinstance(parent, dict):
        return None
    candidate = parent.get("path")
    return candidate if isinstance(candidate, str) else None


def _is_experiment_path(value: str) -> bool:
    """True when a recorded path is under a declared experiment root."""
    text = value.strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.startswith(EXPERIMENT_ROOTS)


def _digest_domain(chain: tuple[str, ...], parent: dict[str, Any] | None) -> str:
    """Tag one 64-hex token by hash domain before it is counted.

    Precedence is fingerprint, span/section, then content. A content token is
    ``ephemeral`` when its sibling ``path`` is under an experiment root, because
    that path cannot be a tracked repository file.
    """
    lowered = tuple(part.lower() for part in chain)
    leaf = lowered[-1] if lowered else ""
    if any(part in FINGERPRINT_FIELDS for part in lowered):
        return DOMAIN_FINGERPRINT
    if leaf in FINGERPRINT_LEAVES:
        return DOMAIN_FINGERPRINT
    if leaf in SPAN_LEAVES:
        return DOMAIN_SPAN
    if leaf == "sha256" and any(part in SECTION_FIELDS for part in lowered):
        return DOMAIN_SPAN
    is_content = (
        leaf in CONTENT_LEAVES
        or any(part in CONTENT_FIELDS for part in lowered)
    )
    if is_content:
        path = _sibling_path(parent)
        if path is not None and _is_experiment_path(path):
            return DOMAIN_EPHEMERAL
        return DOMAIN_CONTENT
    return DOMAIN_UNKNOWN


class _DigestCensus:
    """Accumulate the hash-domain census one streamed record at a time.

    Folding a record in and dropping it keeps the full parsed corpus out of
    memory. The accumulator retains only counters, token sets and the small
    per-domain summaries the report presents; it never keeps a record.
    """

    def __init__(self, root: Path, record_digests: set[str]) -> None:
        self.root = root
        self.record_digests = record_digests
        self.domains: dict[str, dict[str, Any]] = {
            domain: {
                "occurrences": 0,
                "unique_tokens": set(),
                "unmatched_unique": set(),
            }
            for domain in DOMAINS
        }
        self.unknown_fields: Counter[str] = Counter()
        self.unknown_paths: Counter[str] = Counter()
        # A claim is one (path, token) pair. The same pair repeated across
        # records is one stale claim, not one per quoting record, so the claim
        # sets are what the headline reports; occurrences stay visible beside
        # them.
        self.content_claims: dict[str, set[tuple[str, str]]] = {
            "matched": set(),
            "stale": set(),
            "absent": set(),
        }
        self.stale_fields: dict[str, set[tuple[str, str]]] = {}
        self.stale_paths: dict[str, set[str]] = {}
        self.content = {
            "matched": 0,
            "stale": 0,
            "absent": 0,
            "without_recorded_path": 0,
        }
        self.hash_cache: dict[str, str | None] = {}

    def feed(self, record: Any) -> None:
        """Count every digest token in one record, then forget the record."""
        if record is None:
            return
        for chain, value, parent in _iter_string_values(record):
            for raw in HEX64.findall(value):
                token = raw.lower()
                domain = _digest_domain(chain, parent)
                bucket = self.domains[domain]
                bucket["occurrences"] += 1
                bucket["unique_tokens"].add(token)
                if token not in self.record_digests:
                    bucket["unmatched_unique"].add(token)

                if domain == DOMAIN_UNKNOWN:
                    self.unknown_fields[".".join(chain)] += 1
                    path = _sibling_path(parent)
                    if path is not None:
                        self.unknown_paths[path] += 1
                    continue
                if domain != DOMAIN_CONTENT:
                    continue

                path = _sibling_path(parent)
                if path is None:
                    self.content["absent"] += 1
                    self.content["without_recorded_path"] += 1
                    self.content_claims["absent"].add(("", token))
                    continue
                reference = _normalise_path(path, self.root)
                if reference is None:
                    self.content["absent"] += 1
                    self.content_claims["absent"].add((path, token))
                    continue
                if reference not in self.hash_cache:
                    self.hash_cache[reference] = _sha256_file(
                        self.root / reference
                    )
                current = self.hash_cache[reference]
                if current is None:
                    self.content["absent"] += 1
                    self.content_claims["absent"].add((reference, token))
                elif current == token:
                    self.content["matched"] += 1
                    self.content_claims["matched"].add((reference, token))
                else:
                    self.content["stale"] += 1
                    self.content_claims["stale"].add((reference, token))
                    self.stale_fields.setdefault(".".join(chain), set()).add(
                        (reference, token)
                    )
                    self.stale_paths.setdefault(reference, set()).add(token)

    def result(self) -> dict[str, Any]:
        return {
            "domains": {
                domain: {
                    "occurrences": bucket["occurrences"],
                    "unique_tokens": len(bucket["unique_tokens"]),
                    "unmatched_unique": len(bucket["unmatched_unique"]),
                }
                for domain, bucket in self.domains.items()
            },
            "content_digest": {
                **self.content,
                "unique_matched": len(self.content_claims["matched"]),
                "unique_stale": len(self.content_claims["stale"]),
                "unique_absent": len(self.content_claims["absent"]),
                "unique_stale_tokens": len(
                    {token for _path, token in self.content_claims["stale"]}
                ),
                "unique_matched_tokens": len(
                    {token for _path, token in self.content_claims["matched"]}
                ),
            },
            "stale_content_fields": [
                {"field": field, "claims": len(claims)}
                for field, claims in sorted(
                    self.stale_fields.items(),
                    key=lambda item: (-len(item[1]), item[0]),
                )[:15]
            ],
            "stale_content_paths": [
                {"path": path, "claims": len(tokens)}
                for path, tokens in sorted(
                    self.stale_paths.items(),
                    key=lambda item: (-len(item[1]), item[0]),
                )[:15]
            ],
            "unknown_fields": [
                {"field": field, "occurrences": count}
                for field, count in self.unknown_fields.most_common(15)
            ],
            "unknown_paths": [
                {"path": path, "occurrences": count}
                for path, count in self.unknown_paths.most_common(15)
            ],
        }


# ---------------------------------------------------------------------------
# Receipt-declaration projection (shared with instrument_controls)
# ---------------------------------------------------------------------------

#: Fields that hold a declared content digest.  Defined next to the corpus
#: scanner so the consumer that reuses the scanned declarations cannot drift
#: from the traversal that produced them.
DIGEST_FIELDS = ("sha256", "content_sha256", "digest")

#: Explicit claim-kind keys.  Bare ``claim`` is not one: the corpus uses it for
#: verdicts, fixture identities and prose, all backed by other fields.
CLAIM_KIND_KEYS = ("claim_kind", "claimKind")

#: A raw-observation field at the same level as a claim kind.
OBSERVATION_KEYS = frozenset({
    "observed", "observation", "observations", "measured", "measurement",
    "measure", "raw", "raw_output", "raw_observation", "output", "outputs",
    "evidence", "witness", "witnesses", "sample", "samples", "data",
    "recorded", "result", "results", "subject", "expected", "site",
    "checkable", "violation", "oracle_basis", "instrument", "canaries",
    "audit", "rows", "records", "checks", "calls", "sites", "artefacts",
    "artifacts", "inputs", "values", "readings", "transcript",
})


def _scan_record(
    record: Any, root: Path, *, claims: bool, receipt: bool
) -> tuple[
    set[tuple[str, str]],
    list[tuple[str, str, str]],
    list[str],
]:
    """One ``_iter_dicts`` pass over a record for claims and/or receipt data.

    Returns the ``(path, sha256)`` claim pairs, the ``(reference, field,
    declared)`` digest declarations, and the bare claim-kind fields with no raw
    observation.  ``_normalise_path`` runs once per path-bearing dict, so
    collecting receipt data here costs no extra path normalisation over the
    claim scan the graph already performs.
    """
    pairs: set[tuple[str, str]] = set()
    declarations: list[tuple[str, str, str]] = []
    unbacked: list[str] = []
    for node in _iter_dicts(record):
        path = node.get("path")
        reference = (
            _normalise_path(path, root)
            if (claims or receipt) and isinstance(path, str)
            else None
        )
        if claims and reference is not None and not os.path.isabs(reference):
            recorded = node.get("sha256")
            if isinstance(recorded, str) and HEX64.fullmatch(recorded.strip()):
                pairs.add((reference, recorded.lower()))
        if receipt and reference is not None:
            for field in DIGEST_FIELDS:
                declared = node.get(field)
                if isinstance(declared, str) and HEX64.fullmatch(declared.strip()):
                    declarations.append(
                        (reference, field, declared.strip().lower()))
        if receipt:
            for claim_key in CLAIM_KIND_KEYS:
                value = node.get(claim_key)
                if (isinstance(value, str) and value.strip()
                        and not any(obs in node for obs in OBSERVATION_KEYS)):
                    unbacked.append(claim_key)
    return pairs, declarations, unbacked


def build_graph(
    root: Path,
    *,
    digest_census: bool = True,
    collect_claims: bool = False,
    keep_fields: bool = True,
    collect_receipt: bool = False,
) -> Graph:
    """Stream the records into a compact dependency graph.

    The corpus is gigabytes of JSON across ~1,300 records, so holding every
    parsed object at once is what drove peak RSS into the gigabytes. Each
    record is parsed, folded into the census and edge accumulators, and dropped
    before the next is opened; only compact tuples survive. The one whole-corpus
    pass that is genuinely required runs first: a ``digest -> record path``
    index, built by hashing each file without parsing it, so a hash token in one
    record can be resolved to the record(s) whose bytes it names.
    """
    try:
        root = root.resolve()
    except OSError as exc:
        raise ToolError(f"cannot resolve root {root}: {exc}") from exc

    paths = _discover(root)
    node_set = set(paths)

    digest_index: dict[str, list[str]] = {}
    for relpath in paths:
        digest = _sha256_file(root / relpath)
        if digest is not None:
            digest_index.setdefault(digest, []).append(relpath)
    record_digests = set(digest_index)

    if digest_census:
        census_acc: _DigestCensus | None = _DigestCensus(root, record_digests)
    else:
        # ``--check-baseline`` compares cycles and dangling edges only; the hash
        # domain census is not consulted there, so it is not computed.
        census_acc = None

    edges: set[tuple[str, str]] = set()
    edge_fields: dict[tuple[str, str], set[tuple[str, ...]]] = {}
    dangling: set[tuple[str, str]] = set()
    external: set[tuple[str, str]] = set()
    external_fields: dict[tuple[str, str], set[tuple[str, ...]]] = {}
    content_unmatched: set[str] = set()
    unparseable: list[str] = []
    claims_pairs: dict[str, set[tuple[str, str]]] = {}
    receipt_declarations: list[tuple[str, str, str, str]] | None = (
        [] if collect_receipt else None)
    receipt_unbacked: list[tuple[str, str]] | None = (
        [] if collect_receipt else None)

    def note(source: str, target: str, chain: tuple[str, ...]) -> None:
        edges.add((source, target))
        if keep_fields:
            edge_fields.setdefault((source, target), set()).add(chain)

    # The same reference string recurs across many records; the working tree is
    # fixed for the duration of a run, so one ``is_file`` test per distinct
    # string suffices.
    file_exists: dict[str, bool] = {}

    def is_repo_file(reference: str) -> bool:
        if reference not in file_exists:
            file_exists[reference] = (root / reference).is_file()
        return file_exists[reference]

    for source in paths:
        try:
            with open(root / source, "rb") as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            unparseable.append(source)
            continue

        if census_acc is not None:
            census_acc.feed(record)
        if collect_claims or collect_receipt:
            # One dict pass serves both the claim pairs and the receipt
            # declarations, so collecting receipt data adds no second corpus
            # traversal over the claim scan the graph already performs.
            pairs, declarations, unbacked = _scan_record(
                record, root, claims=collect_claims, receipt=collect_receipt)
            if collect_claims:
                claims_pairs[source] = pairs
            if receipt_declarations is not None:
                for reference, field, declared in declarations:
                    receipt_declarations.append(
                        (source, reference, field, declared))
            if receipt_unbacked is not None:
                for claim_key in unbacked:
                    receipt_unbacked.append((source, claim_key))

        for chain, value, _parent in _iter_string_values(record):
            for token in HEX64.findall(value):
                token = token.lower()
                targets = digest_index.get(token)
                if not targets:
                    if _digest_domain(chain, _parent) == DOMAIN_CONTENT:
                        content_unmatched.add(token)
                    continue
                for target in targets:
                    if target != source:
                        note(source, target, chain)

            if chain and chain[-1] == "sha256":
                continue
            reference = _normalise_path(value, root)
            if not reference or reference == source:
                continue
            if reference in node_set:
                note(source, reference, chain)
            elif (reference.startswith(EVIDENCE_DIR + "/")
                  and reference.endswith(".json")):
                dangling.add((source, reference))
            elif is_repo_file(reference):
                # A reference to a non-record repo file (source, tool, artefact).
                # It cannot be ordered against the records, but the coupling is
                # real, so report it as external rather than as an edge to
                # nothing.
                external.add((source, reference))
                if keep_fields:
                    external_fields.setdefault(
                        (source, reference), set()
                    ).add(chain)

        # Release the parsed record before opening the next one. This is the
        # whole point of the streaming build.
        del record

    census = census_acc.result() if census_acc is not None else {}

    return Graph(
        nodes=sorted(paths),
        edges=edges,
        dangling=dangling,
        unparseable=sorted(unparseable),
        content_digest_unmatched=len(content_unmatched),
        digest_census=census,
        claims_pairs=claims_pairs,
        edge_fields=edge_fields,
        external=external,
        external_fields=external_fields,
        receipt_declarations=receipt_declarations,
        receipt_unbacked_claims=receipt_unbacked,
    )


def strongly_connected_components(
    nodes: list[str], edges: set[tuple[str, str]]
) -> list[list[str]]:
    """Kosaraju's algorithm, iterative in both passes.

    The explicit stacks mean a corpus of any depth cannot trigger Python's
    recursion limit; the algorithm, not the interpreter default, bounds it.
    """
    adjacency: dict[str, list[str]] = {node: [] for node in nodes}
    reverse: dict[str, list[str]] = {node: [] for node in nodes}
    for source, target in edges:
        adjacency[source].append(target)
        reverse[target].append(source)
    for neighbours in adjacency.values():
        neighbours.sort()
    for neighbours in reverse.values():
        neighbours.sort()

    seen: set[str] = set()
    order: list[str] = []
    for start in nodes:
        if start in seen:
            continue
        seen.add(start)
        stack: list[tuple[str, int]] = [(start, 0)]
        while stack:
            node, index = stack[-1]
            neighbours = adjacency[node]
            if index < len(neighbours):
                stack[-1] = (node, index + 1)
                nxt = neighbours[index]
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append((nxt, 0))
            else:
                order.append(node)
                stack.pop()

    component: dict[str, int] = {}
    components: list[list[str]] = []
    for start in reversed(order):
        if start in component:
            continue
        component_id = len(components)
        members: list[str] = []
        stack = [start]
        while stack:
            node = stack.pop()
            if node in component:
                continue
            component[node] = component_id
            members.append(node)
            for nxt in reverse[node]:
                if nxt not in component:
                    stack.append(nxt)
        components.append(sorted(members))
    return components


def cycles_in(
    nodes: list[str], edges: set[tuple[str, str]]
) -> list[list[str]]:
    return [
        members
        for members in strongly_connected_components(nodes, edges)
        if len(members) > 1
    ]


def cycles_of(graph: Graph) -> list[list[str]]:
    return cycles_in(graph.nodes, graph.edges)


def derivation_cycles(graph: Graph) -> list[list[str]]:
    return cycles_in(graph.nodes, classified_edges(graph)["derivation"])


def degree_tables(graph: Graph) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    out_degree: Counter[str] = Counter()
    in_degree: Counter[str] = Counter()
    for source, target in graph.edges:
        out_degree[source] += 1
        in_degree[target] += 1
    top_out = sorted(out_degree.items(), key=lambda item: (-item[1], item[0]))[:10]
    top_in = sorted(in_degree.items(), key=lambda item: (-item[1], item[0]))[:10]
    return top_out, top_in


def claims_at_head(root: Path, graph: Graph) -> dict[str, Any]:
    """Report whether each record's embedded ``{path, sha256}`` pairs match HEAD."""
    embedded = 0
    all_match = 0
    partially_stale = 0
    no_observation: list[str] = []
    unresolvable_files = 0
    without_digests = 0

    for source in sorted(graph.claims_pairs):
        pairs = graph.claims_pairs[source]
        if not pairs:
            without_digests += 1
            continue

        embedded += 1
        matched = 0
        stale = 0
        unresolved = 0
        for reference, recorded in sorted(pairs):
            current = _sha256_file(root / reference)
            if current is None:
                unresolved += 1
            elif current == recorded:
                matched += 1
            else:
                stale += 1
        if unresolved:
            unresolvable_files += 1
        if matched == 0:
            no_observation.append(source)
        elif stale or unresolved:
            partially_stale += 1
        else:
            all_match += 1

    return {
        "records_with_embedded_digests": embedded,
        "records_all_digests_match_head": all_match,
        "records_partially_stale_at_head": partially_stale,
        "records_no_observation_at_head": len(no_observation),
        "records_with_unresolvable_paths": unresolvable_files,
        "records_without_embedded_digests": without_digests,
        "no_observation_files": no_observation,
    }


def _report_dict(
    root: Path,
    graph: Graph,
    cycles: list[list[str]],
    claims: dict[str, Any] | None,
) -> dict[str, Any]:
    top_out, top_in = degree_tables(graph)
    edge_sets = classified_edges(graph)
    deriv_cycles = cycles_in(graph.nodes, edge_sets["derivation"])

    unclassified_fields: Counter[tuple[str, ...]] = Counter()
    for edge in edge_sets["unclassified"]:
        for chain in graph.edge_fields.get(edge, ()):
            unclassified_fields[chain] += 1

    external_fields: Counter[tuple[str, ...]] = Counter()
    for reference in graph.external:
        for chain in graph.external_fields.get(reference, ()):
            external_fields[chain] += 1

    derivation_in: Counter[str] = Counter()
    for _source, target in edge_sets["derivation"]:
        derivation_in[target] += 1
    top_depended_on = sorted(
        derivation_in.items(), key=lambda item: (-item[1], item[0])
    )[:10]

    report: dict[str, Any] = {
        "root": str(root),
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "unparseable": graph.unparseable,
        # A content-digest-domain token count, not a stale-claim count. The
        # meaningful figure is ``content_digest_stale`` below.
        "content_digest_unmatched": graph.content_digest_unmatched,
        "content_digest_stale": graph.digest_census.get("content_digest", {}).get(
            "unique_stale", 0
        ),
        # Hash domains are counted separately: fingerprints, span hashes and
        # content digests are not one population. ``content_digest`` is the
        # subset that makes a claim about a file's current bytes.
        "digest_domains": graph.digest_census.get("domains", {}),
        "content_digest": graph.digest_census.get("content_digest", {}),
        "stale_content_fields": graph.digest_census.get("stale_content_fields", []),
        "stale_content_paths": graph.digest_census.get("stale_content_paths", []),
        "unknown_digest_fields": graph.digest_census.get("unknown_fields", []),
        "unknown_digest_paths": graph.digest_census.get("unknown_paths", []),
        "edge_classes": {
            "derivation": len(edge_sets["derivation"]),
            "coverage": len(edge_sets["coverage"]),
            "unclassified": len(edge_sets["unclassified"]),
        },
        # External references are not edges: the target is a non-record file, so
        # it cannot be ordered against the records. The count keeps the coupling
        # visible instead of letting it disappear as an edge to nothing.
        "external_references": len(graph.external),
        "external_fields": [
            {"field": ".".join(field), "references": count}
            for field, count in external_fields.most_common(10)
        ],
        "unclassified_fields": [
            {"field": ".".join(field), "edges": count}
            for field, count in unclassified_fields.most_common(15)
        ],
        "top_derivation_depended_on": [
            {"record": record, "consumers": count}
            for record, count in top_depended_on
        ],
        "derivation_cycles": [
            {"size": len(members), "records": members}
            for members in sorted(deriv_cycles, key=lambda item: (-len(item), item))
        ],
        "derivation_cycle_count": len(deriv_cycles),
        "derivation_cycle_nodes": sum(len(members) for members in deriv_cycles),
        "derivation_acyclic": not deriv_cycles,
        "top_out_degree": [
            {"record": record, "out_degree": degree} for record, degree in top_out
        ],
        "top_in_degree": [
            {"record": record, "in_degree": degree} for record, degree in top_in
        ],
        "cycles": [
            {"size": len(members), "records": members}
            for members in sorted(cycles, key=lambda item: (-len(item), item))
        ],
        "cycle_count": len(cycles),
        "cycle_nodes": sum(len(members) for members in cycles),
        "dangling": [
            {"from": source, "reference": target}
            for source, target in sorted(graph.dangling)
        ],
        "dangling_count": len(graph.dangling),
        "acyclic": not cycles,
    }
    if claims is not None:
        report["claims_at_head"] = claims
    return report


def _print_report(
    report: dict[str, Any], claims: dict[str, Any] | None
) -> None:
    print(
        f"evidence-graph: nodes={report['nodes']} edges={report['edges']} "
        f"unparseable={len(report['unparseable'])} "
        f"content-digest-unmatched={report['content_digest_unmatched']} "
        f"stale-content-digest-claims={report['content_digest_stale']}"
    )
    print("  digest tokens by domain (occurrences / unique / unmatched-unique):")
    for domain, counts in report["digest_domains"].items():
        print(
            f"    {domain:16s} {counts['occurrences']:7d} / "
            f"{counts['unique_tokens']:6d} / {counts['unmatched_unique']:6d}"
        )
    content = report["content_digest"]
    print(
        "  content digests at HEAD (unique claims / occurrences): "
        f"matched={content.get('unique_matched', 0)}/{content.get('matched', 0)} "
        f"stale={content.get('unique_stale', 0)}/{content.get('stale', 0)} "
        f"absent={content.get('unique_absent', 0)}/{content.get('absent', 0)}"
    )
    print(
        "  genuine stale content-digest claims: "
        f"{content.get('unique_stale', 0)} "
        f"({content.get('unique_stale_tokens', 0)} distinct token(s))"
    )
    print("  stale content digests concentrate in (unique claims):")
    for row in report["stale_content_fields"]:
        print(f"    {row['claims']:6d}  {row['field']}")
    if report["unknown_digest_fields"]:
        print("  unknown-domain digest fields (field: occurrences):")
        for row in report["unknown_digest_fields"]:
            print(f"    {row['occurrences']:6d}  {row['field']}")
    print("  top out-degree:")
    for row in report["top_out_degree"]:
        print(f"    {row['out_degree']:6d}  {row['record']}")
    print("  top in-degree:")
    for row in report["top_in_degree"]:
        print(f"    {row['in_degree']:6d}  {row['record']}")

    print(
        f"  edge classes: derivation={report['edge_classes']['derivation']} "
        f"coverage={report['edge_classes']['coverage']} "
        f"unclassified={report['edge_classes']['unclassified']} "
        f"external={report['external_references']}"
    )
    print("  top unclassified fields:")
    for row in report["unclassified_fields"]:
        print(f"    {row['edges']:6d}  {row['field']}")
    print("  top external-reference fields:")
    for row in report["external_fields"]:
        print(f"    {row['references']:6d}  {row['field']}")
    print("  derivation fan-out (most derived-from, widest re-emission):")
    for row in report["top_derivation_depended_on"]:
        print(f"    {row['consumers']:6d}  {row['record']}")

    print(
        f"  derivation-only cycles: {report['derivation_cycle_count']} "
        f"({report['derivation_cycle_nodes']} node(s)); "
        f"acyclic={report['derivation_acyclic']}"
    )
    for cycle in report["derivation_cycles"]:
        print(f"    derivation cycle [{cycle['size']}]:")
        for record in cycle["records"]:
            print(f"      {record}")

    print(f"  cycles (full graph): {report['cycle_count']} "
          f"({report['cycle_nodes']} node(s) in cycles)")
    for cycle in report["cycles"]:
        print(f"    cycle [{cycle['size']}]:")
        for record in cycle["records"]:
            print(f"      {record}")

    print(f"  dangling edges: {report['dangling_count']}")
    for edge in report["dangling"]:
        print(f"    {edge['from']} -> {edge['reference']}")

    if claims is not None:
        print(
            "  claims at HEAD: "
            f"{claims['records_with_embedded_digests']} record(s) embed digests; "
            f"{claims['records_all_digests_match_head']} all match, "
            f"{claims['records_partially_stale_at_head']} partially stale, "
            f"{claims['records_no_observation_at_head']} have no observation, "
            f"{claims['records_with_unresolvable_paths']} name unresolvable paths; "
            f"{claims['records_without_embedded_digests']} embed no digests"
        )
        files = claims["no_observation_files"]
        shown = files[:30]
        for record in shown:
            print(f"    no observation at HEAD: {record}")
        if len(files) > len(shown):
            print(f"    ... {len(files) - len(shown)} more (use --json for the full list)")


def _exit_code(graph: Graph, cycles: list[list[str]]) -> int:
    return 1 if cycles or graph.dangling else 0


# ---------------------------------------------------------------------------
# Known-deviation baseline
#
# The corpus has genuine cycles (ETP, b85c) and references that no longer
# resolve. A checker that always fails is noise, so the enforceable property is
# "no new cycle and no new dangling edge". The baseline is a record of known
# defects, not a certificate: a listed defect is accepted-known, never a pass,
# and an entry that stops occurring is reported stale rather than retained.
# ---------------------------------------------------------------------------

BASELINE_SCHEMA = "evidence-graph-baseline/v1"
CYCLE_LEDGER_ETP = "EVIDENCE-CIRCULAR-DEPENDENCY-ETP"
CYCLE_LEDGER_B85C = "EVIDENCE-LATENT-CYCLE-B85C"
BASELINE_DEFAULT_LEDGER = "EVIDENCE-REBASE-DECISION"

_CYCLE_REASONS = {
    CYCLE_LEDGER_ETP: (
        "Genuine self-settling claim dependency: RECONCILIATION derives from "
        "TRACEABILITY, which sources claims.json naming RECONCILIATION as its "
        "superseding record, and HAZARDS/TRACEABILITY pin each other. A real "
        "dependency, not a classifier gap."
    ),
    CYCLE_LEDGER_B85C: (
        "Latent two-way freeze/ledger binding: FREEZE-b85c pins the ledgers by "
        "current digest while each ledger pins FREEZE by a stale digest; "
        "refreshing that digest would create a real cycle."
    ),
    BASELINE_DEFAULT_LEDGER: (
        "Full-graph overlap among coverage/enumeration edges and edges whose "
        "derivation role is not yet classified. The classified derivation "
        "subgraph is acyclic, so the complete graph is not proven acyclic "
        "rather than known to be dependent."
    ),
}
DANGLING_LEDGER = BASELINE_DEFAULT_LEDGER
DANGLING_REASON = (
    "Reference text in the record is a prose, glob, brace-expanded or compound "
    "reference rather than one resolvable evidence path, or the target record "
    "is absent. Known corpus defect in the frozen-record backlog; no repair "
    "was applied."
)


class BaselineError(Exception):
    """The baseline is missing, unparseable, or does not match the schema."""


def _cycle_ledger(records: list[str]) -> str:
    members = set(records)
    if "evidence/FREEZE-b85c.json" in members:
        return CYCLE_LEDGER_B85C
    if ("evidence/etp/claims.json" in members
            and "evidence/etp-t15/RECONCILIATION.json" in members):
        return CYCLE_LEDGER_ETP
    return BASELINE_DEFAULT_LEDGER


def build_baseline(
    cycles: list[list[str]], dangling: set[tuple[str, str]]
) -> dict[str, Any]:
    """Derive the known-deviation record from the current graph.

    Members and edges come from the graph, not from a hand-written list, so the
    baseline cannot misdescribe the state it was generated from. Only the
    ledger ids and reasons are policy, not measurements.
    """
    cycle_entries = []
    for records in sorted(sorted(members) for members in cycles):
        ledger = _cycle_ledger(records)
        cycle_entries.append({
            "records": records,
            "size": len(records),
            "ledger_id": ledger,
            "reason": _CYCLE_REASONS[ledger],
        })
    dangling_entries = [
        {
            "from": source,
            "reference": target,
            "ledger_id": DANGLING_LEDGER,
            "reason": DANGLING_REASON,
        }
        for source, target in sorted(dangling)
    ]
    return {
        "schema": BASELINE_SCHEMA,
        "generated_by": (
            "python3 forensics/tools/evidence_graph.py --write-baseline PATH"
        ),
        "note": (
            "Record of known defects, not a certificate. A cycle or dangling "
            "edge listed here is accepted-known, never a pass. An entry that "
            "no longer occurs is reported as stale-baseline."
        ),
        "cycle_count": len(cycle_entries),
        "cycles": cycle_entries,
        "dangling_count": len(dangling_entries),
        "dangling": dangling_entries,
    }


def load_baseline(
    path: Path,
) -> tuple[set[tuple[str, ...]], set[tuple[str, str]]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BaselineError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != BASELINE_SCHEMA:
        raise BaselineError(f"{path} is not a {BASELINE_SCHEMA} baseline")
    cycles = data.get("cycles")
    dangling = data.get("dangling")
    if not isinstance(cycles, list) or not isinstance(dangling, list):
        raise BaselineError(f"{path} has no cycles/dangling lists")
    cycle_signatures: set[tuple[str, ...]] = set()
    for entry in cycles:
        records = entry.get("records") if isinstance(entry, dict) else None
        if not isinstance(records, list) or not all(
                isinstance(record, str) for record in records):
            raise BaselineError(f"{path} has a cycle entry without records")
        cycle_signatures.add(tuple(sorted(records)))
    dangling_edges: set[tuple[str, str]] = set()
    for entry in dangling:
        if not isinstance(entry, dict):
            raise BaselineError(f"{path} has a malformed dangling entry")
        source, target = entry.get("from"), entry.get("reference")
        if not isinstance(source, str) or not isinstance(target, str):
            raise BaselineError(
                f"{path} has a dangling entry without from/reference")
        dangling_edges.add((source, target))
    return cycle_signatures, dangling_edges


def _print_cycle(label: str, members: tuple[str, ...]) -> None:
    print(f"    {label} [{len(members)}]:")
    for record in members:
        print(f"      {record}")


def check_baseline(root: Path, baseline_path: Path,
                   emit_graph: Path | None = None) -> int:
    """Pass only when no cycle or dangling edge is absent from the baseline.

    Accepted-known cycles are reported as such, never as passes. A baseline
    entry that no longer occurs is printed as ``STALE-BASELINE``; it is a
    warning, because a baseline that outlives its defect hides that the defect
    is fixed, but it does not fail the new-deviation test.

    ``emit_graph`` writes a compact snapshot of the same graph this check just
    built (with edge fields and claims collected), so a caller that also needs
    the graph pays the corpus scan once. The cycles and dangling findings are
    identical either way; only the retained compact data differs.

    Exit codes: 0 no new deviation, 1 a new cycle or dangling edge (named),
    2 cannot run (unreadable root or baseline).
    """
    observe = emit_graph is not None
    try:
        graph = build_graph(root, digest_census=False,
                            collect_claims=observe, keep_fields=observe,
                            collect_receipt=observe)
    except ToolError as exc:
        print(f"evidence-graph: cannot run: {exc}", file=sys.stderr)
        return 2
    if observe:
        try:
            with open(emit_graph, "w", encoding="utf-8") as handle:
                json.dump(graph_snapshot(graph), handle)
        except OSError as exc:
            # The graph check is still authoritative without a snapshot; a
            # caller that needed it will rebuild, not skip the check.
            print(f"evidence-graph: cannot write graph snapshot {emit_graph}: "
                  f"{exc}", file=sys.stderr)
    try:
        known_cycles, known_dangling = load_baseline(baseline_path)
    except BaselineError as exc:
        print(f"evidence-graph: cannot run: {exc}", file=sys.stderr)
        return 2

    current_cycles = {tuple(sorted(members)) for members in cycles_of(graph)}
    current_dangling = set(graph.dangling)

    accepted_cycles = sorted(current_cycles & known_cycles)
    new_cycles = sorted(current_cycles - known_cycles)
    stale_cycles = sorted(known_cycles - current_cycles)
    accepted_dangling = sorted(current_dangling & known_dangling)
    new_dangling = sorted(current_dangling - known_dangling)
    stale_dangling = sorted(known_dangling - current_dangling)

    print(f"baseline: {baseline_path}")
    print(f"  accepted-known cycles: {len(accepted_cycles)}")
    for members in accepted_cycles:
        _print_cycle("accepted-known cycle", members)
    print(f"  accepted-known dangling edges: {len(accepted_dangling)}")
    for source, target in accepted_dangling:
        print(f"    accepted-known dangling: {source} -> {target}")

    for members in stale_cycles:
        _print_cycle("STALE-BASELINE (no longer occurs)", members)
    for source, target in stale_dangling:
        print(f"    STALE-BASELINE (no longer occurs): {source} -> {target}")

    for members in new_cycles:
        _print_cycle("NEW cycle", members)
    for source, target in new_dangling:
        print(f"    NEW dangling edge: {source} -> {target}")

    if new_cycles or new_dangling:
        print(
            "RESULT: FAIL "
            f"({len(new_cycles)} new cycle(s), "
            f"{len(new_dangling)} new dangling edge(s) absent from the "
            "baseline)"
        )
        return 1
    print(
        "RESULT: PASS (no cycle or dangling edge absent from the baseline; "
        f"{len(accepted_cycles)} accepted-known cycle(s), "
        f"{len(accepted_dangling)} accepted-known dangling edge(s), "
        f"{len(stale_cycles) + len(stale_dangling)} stale-baseline entr(ies))"
    )
    return 0


def baseline_control() -> int:
    """Prove the baseline accepts known defects and refuses new ones.

    Three synthetic corpora: an acyclic graph whose baseline is empty then
    gains a cycle (must fail), a cyclic graph whose baseline records it (must
    pass as accepted-known), and a cyclic graph whose baseline outlives the
    defect once the cycle is removed (must warn as stale, not fail).
    """
    failures: list[str] = []

    with tempfile.TemporaryDirectory() as temporary:
        def prepare(name: str) -> Path:
            root = Path(temporary) / name
            (root / "evidence").mkdir(parents=True)
            return root

        def write(root: Path, name: str, payload: Any) -> None:
            (root / "evidence" / name).write_text(
                json.dumps(payload), encoding="utf-8"
            )

        def record(root: Path, name: str) -> Path:
            graph = build_graph(root)
            path = Path(temporary) / f"{name}-baseline.json"
            path.write_text(
                json.dumps(build_baseline(cycles_of(graph), graph.dangling)),
                encoding="utf-8",
            )
            return path

        def run(root: Path, baseline: Path) -> tuple[int, str]:
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                code = check_baseline(root, baseline)
            return code, captured.getvalue()

        # 1. A new cycle, absent from a baseline generated before it existed.
        root = prepare("new")
        write(root, "a.json", {})
        write(root, "b.json", {})
        baseline = record(root, "new")
        write(root, "a.json", {"inputs": [{"path": "evidence/b.json"}]})
        write(root, "b.json", {"inputs": [{"path": "evidence/a.json"}]})
        code, output = run(root, baseline)
        if code != 1:
            failures.append(f"a new cycle exited {code}, expected 1")
        if "NEW cycle" not in output:
            failures.append("a new cycle was not named")

        # 2. An accepted-known cycle, recorded in a matching baseline.
        root = prepare("known")
        write(root, "a.json", {"inputs": [{"path": "evidence/b.json"}]})
        write(root, "b.json", {"inputs": [{"path": "evidence/a.json"}]})
        baseline = record(root, "known")
        code, output = run(root, baseline)
        if code != 0:
            failures.append(
                f"an accepted-known cycle exited {code}, expected 0")
        if "accepted-known cycle" not in output:
            failures.append(
                "an accepted-known cycle was not reported as accepted-known")
        if "RESULT: PASS" not in output:
            failures.append("an accepted-known cycle did not report a no-new pass")

        # 3. A stale baseline: the recorded cycle no longer occurs.
        root = prepare("stale")
        write(root, "a.json", {"inputs": [{"path": "evidence/b.json"}]})
        write(root, "b.json", {"inputs": [{"path": "evidence/a.json"}]})
        baseline = record(root, "stale")
        write(root, "b.json", {})
        code, output = run(root, baseline)
        if code != 0:
            failures.append(f"a stale baseline exited {code}, expected 0")
        if "STALE-BASELINE" not in output:
            failures.append(
                "a no-longer-occurring baseline entry was not reported stale")

    if failures:
        for failure in failures:
            print(f"baseline-control: FAIL: {failure}", file=sys.stderr)
        return 1
    print(
        "baseline-control: PASS (a new cycle fails and is named; an "
        "accepted-known cycle passes as accepted-known; a baseline entry that "
        "no longer occurs is reported stale-baseline)"
    )
    return 0


def negative_control() -> int:
    """Prove the instrument separates derivation cycles from coverage cycles."""
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)

        def graph_for(name: str, files: dict[str, Any]) -> Graph:
            evidence = root / name / "evidence"
            evidence.mkdir(parents=True)
            for filename, payload in files.items():
                (evidence / filename).write_text(
                    json.dumps(payload), encoding="utf-8"
                )
            return build_graph(root / name)

        # A derivation cycle: content-consuming fields on both sides.
        derivation_case = graph_for("derivation-cycle", {
            "a.json": {"inputs": [{"path": "evidence/b.json"}]},
            "b.json": {"inputs": [{"path": "evidence/a.json"}]},
        })
        full_components = cycles_of(derivation_case)
        derivation_components = derivation_cycles(derivation_case)
        if len(full_components) != 1:
            failures.append(
                f"derivation cycle not reported in the full graph: "
                f"{full_components!r}"
            )
        if len(derivation_components) != 1:
            failures.append(
                f"derivation cycle not reported as a derivation cycle: "
                f"{derivation_components!r}"
            )
        if _exit_code(derivation_case, full_components) != 1:
            failures.append("derivation cycle did not fail the exit code")

        # A coverage cycle: enumeration fields only. It is a real full-graph
        # cycle, but must NOT be counted as a derivation cycle.
        coverage_case = graph_for("coverage-cycle", {
            "c.json": {"population": {"members": [{"path": "evidence/d.json"}]}},
            "d.json": {"population": {"members": [{"path": "evidence/c.json"}]}},
        })
        coverage_components = cycles_of(coverage_case)
        coverage_derivation = derivation_cycles(coverage_case)
        if len(coverage_components) != 1:
            failures.append(
                f"coverage cycle not reported in the full graph: "
                f"{coverage_components!r}"
            )
        if coverage_derivation:
            failures.append(
                f"coverage cycle wrongly reported as a derivation cycle: "
                f"{coverage_derivation!r}"
            )

        # Trap control 1: a prior-version reference must not be a derivation.
        # `identity.supersedes.prior_sha256` names the version this record
        # replaced; the reverse edge is a content input. Together they form a
        # real full-graph cycle, but the derivation subgraph must stay acyclic.
        prior_reverse = {"inputs": [{"path": "evidence/prior-a.json"}]}
        prior_forward = {
            "identity": {
                "supersedes": {
                    "prior_sha256": hashlib.sha256(
                        json.dumps(prior_reverse).encode("utf-8")
                    ).hexdigest()
                }
            }
        }
        prior_case = graph_for("prior-version-cycle", {
            "prior-a.json": prior_forward,
            "prior-b.json": prior_reverse,
        })
        if len(cycles_of(prior_case)) != 1:
            failures.append(
                "prior-version control did not form a full-graph cycle: "
                f"{cycles_of(prior_case)!r}"
            )
        if derivation_cycles(prior_case):
            failures.append(
                "prior-version reference wrongly reported as a derivation "
                f"cycle: {derivation_cycles(prior_case)!r}"
            )

        # Trap control 2: a forward supersession is a derivation and must be
        # reported. `reconciliation.superseding_record` is the record that
        # supersedes this one, derived from it; the same word that control 1
        # must not treat as a derivation closes this cycle.
        superseded_reverse = {"inputs": [{"path": "evidence/sup-c.json"}]}
        superseding_forward = {
            "reconciliation": {
                "superseding_record": {
                    "sha256": hashlib.sha256(
                        json.dumps(superseded_reverse).encode("utf-8")
                    ).hexdigest()
                }
            }
        }
        supersede_case = graph_for("superseding-cycle", {
            "sup-c.json": superseding_forward,
            "sup-d.json": superseded_reverse,
        })
        if len(cycles_of(supersede_case)) != 1:
            failures.append(
                "superseding control did not form a full-graph cycle: "
                f"{cycles_of(supersede_case)!r}"
            )
        if len(derivation_cycles(supersede_case)) != 1:
            failures.append(
                "forward supersession not reported as a derivation cycle: "
                f"{derivation_cycles(supersede_case)!r}"
            )

        # An acyclic derivation graph must pass.
        dag_case = graph_for("dag", {
            "a.json": {"inputs": [{"path": "evidence/b.json"}]},
            "b.json": {"inputs": [{"path": "evidence/c.json"}]},
            "c.json": {"note": "leaf"},
        })
        if cycles_of(dag_case):
            failures.append(
                f"acyclic control reported a cycle: {cycles_of(dag_case)!r}"
            )
        if derivation_cycles(dag_case):
            failures.append("acyclic control reported a derivation cycle")
        if _exit_code(dag_case, []) != 0:
            failures.append("acyclic control did not pass the exit code")

        # A dangling reference must be reported and fail.
        dangling_case = graph_for("dangling", {
            "d.json": {"inputs": [{"path": "evidence/missing.json"}]},
        })
        if ("evidence/d.json", "evidence/missing.json") not in dangling_case.dangling:
            failures.append("dangling reference was not reported")
        if _exit_code(dangling_case, []) != 1:
            failures.append("dangling reference did not fail the exit code")

        # External control: a reference to a file that is not an evidence record
        # (a source file or artefact) must be reported as external, not turned
        # into an edge and not dropped as "an edge to nothing".
        external_root = root / "external"
        (external_root / "evidence").mkdir(parents=True)
        (external_root / "src").mkdir()
        (external_root / "src" / "lib.rs").write_text(
            "pub fn f() {}\n", encoding="utf-8"
        )
        (external_root / "Cargo.toml").write_text(
            "[package]\n", encoding="utf-8"
        )
        (external_root / "evidence" / "e.json").write_text(
            json.dumps({"artefacts": [
                {"path": "src/lib.rs"},
                {"path": "Cargo.toml"},
            ]}),
            encoding="utf-8",
        )
        external_case = build_graph(external_root)
        if ("evidence/e.json", "src/lib.rs") not in external_case.external:
            failures.append("external reference to a non-record file was dropped")
        if external_case.edges:
            failures.append("external reference was wrongly recorded as an edge")
        if external_case.dangling:
            failures.append("external reference was wrongly recorded as dangling")
        if _exit_code(external_case, []) != 0:
            failures.append("external reference wrongly failed the exit code")

    if failures:
        for failure in failures:
            print(f"negative-control: FAIL: {failure}", file=sys.stderr)
        return 1
    print(
        "negative-control: PASS (derivation cycle detected as derivation; "
        "coverage cycle detected in the full graph but not as derivation; "
        "prior-version supersession not counted as derivation; "
        "forward supersession counted as derivation; "
        "acyclic derivation DAG passed; dangling reference detected and failed; "
        "external reference to a non-record reported without becoming an edge)"
    )
    return 0


def domain_control() -> int:
    """Prove the digest census separates hash domains.

    A synthetic record holds exactly one fingerprint, one span hash, one
    ephemeral-path content digest and one genuinely stale content digest. Each
    must land in its own bucket, and none may fall through to ``unknown``.
    """
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "evidence").mkdir()
        (root / "src").mkdir()
        (root / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
        fingerprint = "a" * 64
        span = "b" * 64
        ephemeral = "c" * 64
        stale = "0" * 64
        record = {
            "results": [{"partialFingerprints": {"a1Exact": fingerprint}}],
            "spans": [{"span_hash": span}],
            "experiments": [
                {"path": "current/run/out.txt", "sha256": ephemeral}
            ],
            "inputs": [{"path": "src/lib.rs", "sha256": stale}],
        }
        (root / "evidence" / "rec.json").write_text(
            json.dumps(record), encoding="utf-8"
        )
        graph = build_graph(root)
        census = graph.digest_census
        domains = census["domains"]
        content = census["content_digest"]

        # The legacy count must be the content-digest-domain total, never the
        # all-domain aggregate that used to sit beside the census. If the two
        # paths disagree, the headline is conflating domains again.
        legacy = graph.content_digest_unmatched
        census_content = domains[DOMAIN_CONTENT]["unmatched_unique"]
        if legacy != census_content:
            failures.append(
                "legacy content-digest counter reported "
                f"{legacy}, but the per-domain content-digest total is "
                f"{census_content}"
            )
        report = _report_dict(root, graph, [], None)
        if report["content_digest_stale"] != content["unique_stale"]:
            failures.append(
                "headline stale figure reported "
                f"{report['content_digest_stale']}, but the per-domain content "
                f"total is {content['unique_stale']}"
            )

        expected = {
            DOMAIN_FINGERPRINT: 1,
            DOMAIN_SPAN: 1,
            DOMAIN_EPHEMERAL: 1,
            DOMAIN_UNKNOWN: 0,
        }
        for domain, count in expected.items():
            actual = domains[domain]["occurrences"]
            if actual != count:
                failures.append(
                    f"{domain} bucket held {actual} token(s), expected {count}"
                )
        if content["stale"] != 1 or content["unique_stale"] != 1:
            failures.append(
                "stale content bucket held "
                f"{content['unique_stale']} claim(s)/{content['stale']} "
                "occurrence(s), expected 1/1"
            )
        if domains[DOMAIN_CONTENT]["occurrences"] != 1:
            failures.append(
                "content digest bucket held "
                f"{domains[DOMAIN_CONTENT]['occurrences']} token(s), expected 1"
            )
        if content["matched"] or content["absent"]:
            failures.append(
                "stale control leaked into matched/absent: "
                f"{content['matched']}/{content['absent']}"
            )

    if failures:
        for failure in failures:
            print(f"domain-control: FAIL: {failure}", file=sys.stderr)
        return 1
    print(
        "domain-control: PASS (one fingerprint, one span hash, one ephemeral "
        "and one stale content digest each land in exactly one bucket; "
        "unknown empty)"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Build the evidence-record dependency graph; report cycles, "
            "dangling dependencies and (optionally) HEAD observations."
        )
    )
    parser.add_argument("--root", default=str(REPO_ROOT),
                        help="repository root (default: this checkout)")
    parser.add_argument("--json", dest="json_path", metavar="PATH",
                        help="write the full report as JSON")
    parser.add_argument("--claims-at-head", action="store_true",
                        help="also report whether embedded digests match the working tree")
    parser.add_argument("--negative-control", action="store_true",
                        help="run the synthetic cycle/DAG/dangling controls")
    parser.add_argument("--domain-control", action="store_true",
                        help="run the hash-domain four-bucket control")
    parser.add_argument("--baseline-control", action="store_true",
                        help="prove a new cycle fails and a stale baseline warns")
    parser.add_argument("--write-baseline", metavar="PATH",
                        help="write the known-deviation baseline from this graph")
    parser.add_argument("--check-baseline", metavar="PATH",
                        help="pass only when no cycle/dangling edge is new; "
                             "stale baseline entries are reported as warnings")
    parser.add_argument("--emit-graph", metavar="PATH",
                        help="with --check-baseline, also write a compact graph "
                             "snapshot (edge fields + claims) for reuse")
    args = parser.parse_args(argv)

    if args.negative_control:
        return negative_control()
    if args.domain_control:
        return domain_control()
    if args.baseline_control:
        return baseline_control()

    root = Path(args.root)
    if args.check_baseline:
        return check_baseline(root, Path(args.check_baseline),
                              Path(args.emit_graph) if args.emit_graph else None)

    try:
        root = root.resolve()
        graph = build_graph(root, collect_claims=args.claims_at_head)
    except ToolError as exc:
        print(f"evidence-graph: cannot run: {exc}", file=sys.stderr)
        return 2

    cycles = cycles_of(graph)

    if args.write_baseline:
        baseline = build_baseline(cycles, graph.dangling)
        try:
            with open(args.write_baseline, "w", encoding="utf-8") as handle:
                json.dump(baseline, handle, indent=2, sort_keys=True)
                handle.write("\n")
        except OSError as exc:
            print(f"evidence-graph: cannot write {args.write_baseline}: {exc}",
                  file=sys.stderr)
            return 2
        print(
            f"baseline: wrote {args.write_baseline} "
            f"({baseline['cycle_count']} known cycle(s), "
            f"{baseline['dangling_count']} known dangling edge(s))")
        return 0

    claims = claims_at_head(root, graph) if args.claims_at_head else None
    report = _report_dict(root, graph, cycles, claims)
    _print_report(report, claims)

    if args.json_path:
        try:
            with open(args.json_path, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write("\n")
        except OSError as exc:
            print(f"evidence-graph: cannot write {args.json_path}: {exc}",
                  file=sys.stderr)
            return 2
        print(f"  json: {args.json_path}")

    code = _exit_code(graph, cycles)
    if code == 0:
        print("RESULT: PASS (acyclic; every declared dependency resolves)")
    else:
        print(
            "RESULT: FAIL "
            f"({len(cycles)} cycle(s), {len(graph.dangling)} dangling edge(s))"
        )
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
