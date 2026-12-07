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
``A -> B`` when record ``A`` embeds a digest of record ``B``. Digests are found
by scanning every JSON string value for a 64-hex token and matching it against
the SHA-256 of each evidence file's bytes. When a string value is an explicit
path to another evidence record, that path is also an edge — including a
``path`` paired with a stale digest, whose digest no longer matches ``B`` but
whose path still names it. Self-edges are not dependencies and are dropped.

The path-reference part deliberately includes inventory/status records that
list other records by path. That is the point: a record that pins another
record's path *has* declared a dependency on it, even when it carries no digest.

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

Exit codes: 0 clean, 1 a cycle or a dangling edge exists (they are named),
2 cannot run (no evidence directory, unreadable root).

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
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


class ToolError(Exception):
    """The corpus cannot be read well enough to produce a verdict."""


@dataclass
class Graph:
    nodes: list[str]
    edges: set[tuple[str, str]]
    dangling: set[tuple[str, str]]
    unparseable: list[str]
    digest_unmatched: int
    records: dict[str, Any] = field(default_factory=dict, repr=False)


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


def _load_records(
    root: Path, paths: list[str]
) -> tuple[dict[str, Any], list[str]]:
    records: dict[str, Any] = {}
    unparseable: list[str] = []
    for relpath in paths:
        try:
            with open(root / relpath, "rb") as handle:
                records[relpath] = json.load(handle)
        except (OSError, ValueError):
            unparseable.append(relpath)
            records[relpath] = None
    return records, unparseable


def build_graph(root: Path) -> Graph:
    try:
        root = root.resolve()
    except OSError as exc:
        raise ToolError(f"cannot resolve root {root}: {exc}") from exc

    paths = _discover(root)
    records, unparseable = _load_records(root, paths)
    node_set = set(paths)

    digest_index: dict[str, list[str]] = {}
    for relpath in paths:
        digest = _sha256_file(root / relpath)
        if digest is not None:
            digest_index.setdefault(digest, []).append(relpath)

    edges: set[tuple[str, str]] = set()
    dangling: set[tuple[str, str]] = set()
    unmatched: set[str] = set()

    for source in paths:
        record = records[source]
        if record is None:
            continue
        for node in _iter_dicts(record):
            for key, value in node.items():
                if not isinstance(value, str):
                    continue
                for token in HEX64.findall(value):
                    token = token.lower()
                    targets = digest_index.get(token)
                    if not targets:
                        unmatched.add(token)
                        continue
                    for target in targets:
                        if target != source:
                            edges.add((source, target))

                if key == "sha256":
                    continue
                reference = _normalise_path(value, root)
                if not reference or reference == source:
                    continue
                if reference in node_set:
                    edges.add((source, reference))
                elif (reference.startswith(EVIDENCE_DIR + "/")
                      and reference.endswith(".json")):
                    dangling.add((source, reference))

    return Graph(
        nodes=sorted(paths),
        edges=edges,
        dangling=dangling,
        unparseable=sorted(unparseable),
        digest_unmatched=len(unmatched),
        records=records,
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


def cycles_of(graph: Graph) -> list[list[str]]:
    return [
        members
        for members in strongly_connected_components(graph.nodes, graph.edges)
        if len(members) > 1
    ]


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

    for source, record in sorted(graph.records.items()):
        if record is None:
            continue
        pairs: set[tuple[str, str]] = set()
        for node in _iter_dicts(record):
            path = node.get("path")
            recorded = node.get("sha256")
            if not (isinstance(path, str) and isinstance(recorded, str)):
                continue
            if not HEX64.fullmatch(recorded.strip()):
                continue
            reference = _normalise_path(path, root)
            if reference is None or os.path.isabs(reference):
                continue
            pairs.add((reference, recorded.lower()))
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
    report: dict[str, Any] = {
        "root": str(root),
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "unparseable": graph.unparseable,
        "digest_tokens_unmatched": graph.digest_unmatched,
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
        f"unmatched-digest-tokens={report['digest_tokens_unmatched']}"
    )
    print("  top out-degree:")
    for row in report["top_out_degree"]:
        print(f"    {row['out_degree']:6d}  {row['record']}")
    print("  top in-degree:")
    for row in report["top_in_degree"]:
        print(f"    {row['in_degree']:6d}  {row['record']}")

    print(f"  cycles: {report['cycle_count']} "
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


def negative_control() -> int:
    """Prove the instrument detects a cycle and passes a DAG."""
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        evidence = root / "evidence"
        evidence.mkdir()

        (evidence / "a.json").write_text(
            json.dumps({"depends_on": "evidence/b.json"}), encoding="utf-8"
        )
        (evidence / "b.json").write_text(
            json.dumps({"depends_on": "evidence/a.json"}), encoding="utf-8"
        )
        cycle_graph = build_graph(root)
        cycle_components = [
            members
            for members in strongly_connected_components(
                cycle_graph.nodes, cycle_graph.edges
            )
            if len(members) > 1
        ]
        expected = [["evidence/a.json", "evidence/b.json"]]
        if cycle_components != expected:
            failures.append(
                f"two-node cycle not reported as one SCC: {cycle_components!r}"
            )
        if _exit_code(cycle_graph, cycle_components) != 1:
            failures.append("two-node cycle did not fail the exit code")

        (evidence / "b.json").write_text(
            json.dumps({"depends_on": "evidence/c.json"}), encoding="utf-8"
        )
        (evidence / "a.json").write_text(
            json.dumps({"depends_on": "evidence/b.json"}), encoding="utf-8"
        )
        (evidence / "c.json").write_text(
            json.dumps({"note": "leaf"}), encoding="utf-8"
        )
        dag_graph = build_graph(root)
        dag_cycles = [
            members
            for members in strongly_connected_components(
                dag_graph.nodes, dag_graph.edges
            )
            if len(members) > 1
        ]
        if dag_cycles:
            failures.append(f"acyclic control reported a cycle: {dag_cycles!r}")
        if _exit_code(dag_graph, dag_cycles) != 0:
            failures.append("acyclic control did not pass the exit code")

        (evidence / "d.json").write_text(
            json.dumps({"depends_on": "evidence/missing.json"}), encoding="utf-8"
        )
        dangling_graph = build_graph(root)
        if ("evidence/d.json", "evidence/missing.json") not in dangling_graph.dangling:
            failures.append("dangling reference was not reported")
        if _exit_code(dangling_graph, []) != 1:
            failures.append("dangling reference did not fail the exit code")

    if failures:
        for failure in failures:
            print(f"negative-control: FAIL: {failure}", file=sys.stderr)
        return 1
    print(
        "negative-control: PASS (two-node cycle detected and failed; "
        "three-node DAG passed; dangling reference detected and failed)"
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
    args = parser.parse_args(argv)

    if args.negative_control:
        return negative_control()

    root = Path(args.root)
    try:
        root = root.resolve()
        graph = build_graph(root)
    except ToolError as exc:
        print(f"evidence-graph: cannot run: {exc}", file=sys.stderr)
        return 2

    cycles = cycles_of(graph)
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
