#!/usr/bin/env python3
"""Structurally validate a CycloneDX cryptographic BOM produced by cbom_export.py.

Standard library only. Exits 0 when the document is structurally sound, nonzero
with *named* problems otherwise. This is a structural check, not a CycloneDX
schema validator: it enforces the properties this repository's export promises,
plus a hard guard against invented security numbers.

Checks (each failure is reported with the JSON pointer / component name):
  * required top-level keys, and bomFormat/specVersion/version values;
  * the serialNumber is exactly the deterministic value derived from the graph's
    SHA-256 (so a stale or hand-edited BOM is rejected);
  * metadata.component names the crate root with a non-empty bom-ref, type
    "library", name, version and a pkg:cargo/ purl;
  * every component has a non-empty name, type "cryptographic-asset", and a
    cryptoProperties object with assetType "algorithm" and an algorithmProperties
    object carrying primitive and parameterSetIdentifier;
  * every mechanism in the graph has exactly one component (completeness);
  * every component carries at least one `assumption:<ID>` property and every
    such ID exists in assumptions.json, with the recorded health_state matching
    the graph;
  * the dependencies[] array is well formed and names only known bom-refs, with
    one entry per component and one for the root whose dependsOn names exactly the
    bundled mechanism components;
  * top-level properties record the matching graph_sha256, a PASS validator
    result, and generated-by == "forensics/tools/cbom_export.py";
  * no forbidden numeric security field appears at any depth.

Usage
-----
    python3 forensics/tools/cbom_check.py docs/CAMPAIGN-B/cbom.cdx.json
    python3 forensics/tools/cbom_check.py --graph G docs/CAMPAIGN-B/cbom.cdx.json

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cbom_export  # noqa: E402

CORE_FORBIDDEN_NUMERIC = {
    "probability", "bits", "confidence", "security_level", "bit_security",
}
# CycloneDX numeric security fields that this export must never synthesise.
CDX_SECURITY_NUMERIC = {"nistQuantumSecurityLevel", "classicalSecurityLevel"}

REQUIRED_TOP_LEVEL = [
    "bomFormat", "specVersion", "version", "serialNumber", "metadata",
    "components", "dependencies", "properties",
]


def _scan_numeric(node: object, path: str = "") -> list[str]:
    """Recursively report forbidden / invented numeric security fields."""
    problems: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}/{key}" if path else key
            if key in CORE_FORBIDDEN_NUMERIC:
                problems.append(
                    f"{here}: forbidden numeric security field '{key}' = {value!r}"
                )
            elif key in CDX_SECURITY_NUMERIC:
                problems.append(
                    f"{here}: numeric security field '{key}' = {value!r} present, but "
                    "the assumption graph records no numeric security level; it must "
                    "not be invented (AGENTS.md section 8)"
                )
            problems.extend(_scan_numeric(value, here))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            problems.extend(_scan_numeric(value, f"{path}[{index}]"))
    return problems


def _check_component(index: int, comp: object, assumption_ids: set[str],
                     assumption_state: dict[str, str]) -> tuple[list[str], str | None]:
    problems: list[str] = []
    ref = None
    if not isinstance(comp, dict):
        return [f"components[{index}]: not an object"], None

    ref = comp.get("bom-ref")
    label = comp.get("name") or ref or f"index {index}"

    name = comp.get("name")
    if not isinstance(name, str) or not name:
        problems.append(f"components[{index}] ({label}): missing required field 'name'")
    if comp.get("type") != "cryptographic-asset":
        problems.append(
            f"components[{index}] ({label}): type must be 'cryptographic-asset', "
            f"got {comp.get('type')!r}"
        )

    crypto = comp.get("cryptoProperties")
    if not isinstance(crypto, dict):
        problems.append(
            f"components[{index}] ({label}): missing required 'cryptoProperties' object"
        )
    else:
        if crypto.get("assetType") != "algorithm":
            problems.append(
                f"components[{index}] ({label}): cryptoProperties.assetType must be "
                f"'algorithm', got {crypto.get('assetType')!r}"
            )
        algorithm = crypto.get("algorithmProperties")
        if not isinstance(algorithm, dict):
            problems.append(
                f"components[{index}] ({label}): missing required "
                "'cryptoProperties.algorithmProperties' object"
            )
        else:
            if not algorithm.get("primitive"):
                problems.append(
                    f"components[{index}] ({label}): algorithmProperties.primitive "
                    "is missing or empty"
                )
            if not algorithm.get("parameterSetIdentifier"):
                problems.append(
                    f"components[{index}] ({label}): "
                    "algorithmProperties.parameterSetIdentifier is missing or empty"
                )

    props = comp.get("properties")
    if not isinstance(props, list):
        problems.append(
            f"components[{index}] ({label}): missing required 'properties' array"
        )
        props = []

    assumptions: list[str] = []
    for prop in props:
        if not isinstance(prop, dict):
            continue
        pname = prop.get("name", "")
        if isinstance(pname, str) and pname.startswith("assumption:"):
            aid = pname.split(":", 1)[1]
            assumptions.append(aid)
            if aid not in assumption_ids:
                problems.append(
                    f"components[{index}] ({label}): assumption '{aid}' does not exist "
                    "in assumptions.json"
                )
            else:
                expected = assumption_state.get(aid)
                if prop.get("value") != expected:
                    problems.append(
                        f"components[{index}] ({label}): assumption '{aid}' "
                        f"health_state {prop.get('value')!r} does not match the graph "
                        f"({expected!r})"
                    )
    if not assumptions:
        problems.append(
            f"components[{index}] ({label}): has no 'assumption:<ID>' properties; "
            "every mechanism must reference at least one mathematical assumption"
        )
    return problems, ref if isinstance(ref, str) else None


def validate(cbom_path: Path, graph_path: Path) -> list[str]:
    """Return the list of named problems; empty means the document is sound."""
    try:
        bom = json.loads(cbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{cbom_path}: not readable as JSON: {exc}"]

    if not isinstance(bom, dict):
        return [f"{cbom_path}: top-level JSON value is not an object"]

    try:
        graph = json.loads(graph_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{graph_path}: assumption graph not readable as JSON: {exc}"]

    graph_sha = cbom_export.graph_digest(graph_path)
    assumption_ids = {a["id"] for a in graph.get("assumptions", [])}
    assumption_state = {
        a["id"]: a.get("health_state") for a in graph.get("assumptions", [])
    }
    mechanism_ids = [m["id"] for m in graph.get("mechanisms", [])]

    problems: list[str] = []

    for key in REQUIRED_TOP_LEVEL:
        if key not in bom:
            problems.append(f"top-level: missing required key '{key}'")

    if bom.get("bomFormat") != "CycloneDX":
        problems.append(
            f"top-level: bomFormat must be 'CycloneDX', got {bom.get('bomFormat')!r}"
        )
    if bom.get("specVersion") != "1.6":
        problems.append(
            f"top-level: specVersion must be '1.6', got {bom.get('specVersion')!r}"
        )
    if bom.get("version") != 1:
        problems.append(f"top-level: version must be 1, got {bom.get('version')!r}")

    root_ref: str | None = None
    metadata = bom.get("metadata")
    if not isinstance(metadata, dict):
        problems.append("top-level: 'metadata' must be an object")
    else:
        root = metadata.get("component")
        if not isinstance(root, dict):
            problems.append(
                "metadata.component: missing required root component object; the "
                "BOM must describe the artifact it inventories"
            )
        else:
            for field in ("bom-ref", "type", "name", "version", "purl"):
                if not isinstance(root.get(field), str) or not root.get(field):
                    problems.append(
                        f"metadata.component: missing or empty required field {field!r}"
                    )
            if root.get("type") != "library":
                problems.append(
                    "metadata.component: type must be 'library', got "
                    f"{root.get('type')!r}"
                )
            purl = root.get("purl")
            if isinstance(purl, str) and not purl.startswith("pkg:cargo/"):
                problems.append(
                    f"metadata.component: purl {purl!r} is not a pkg:cargo/ purl"
                )
            if isinstance(root.get("bom-ref"), str):
                root_ref = root["bom-ref"]

    expected_serial = cbom_export.serial_number(graph_sha)
    if bom.get("serialNumber") != expected_serial:
        problems.append(
            "top-level: serialNumber "
            f"{bom.get('serialNumber')!r} is not the deterministic value derived from "
            f"the graph sha256 ({expected_serial!r}); re-run cbom_export.py"
        )

    components = bom.get("components")
    names: list[str] = []
    bom_refs: set[str] = set()
    if not isinstance(components, list):
        problems.append("top-level: 'components' must be a list")
        components = []
    for index, comp in enumerate(components):
        comp_problems, ref = _check_component(
            index, comp, assumption_ids, assumption_state
        )
        problems.extend(comp_problems)
        if isinstance(comp, dict) and isinstance(comp.get("name"), str):
            names.append(comp["name"])
        if ref is not None:
            bom_refs.add(ref)

    if sorted(names) != sorted(mechanism_ids):
        missing = sorted(set(mechanism_ids) - set(names))
        extra = sorted(set(names) - set(mechanism_ids))
        detail = []
        if missing:
            detail.append(f"missing components for {missing}")
        if extra:
            detail.append(f"unexpected components {extra}")
        problems.append(
            "top-level: component names do not match the graph's mechanisms "
            f"({len(names)} components vs {len(mechanism_ids)} mechanisms); "
            + "; ".join(detail)
        )

    dependencies = bom.get("dependencies")
    if not isinstance(dependencies, list):
        problems.append("top-level: 'dependencies' must be a list")
    else:
        known_refs = set(bom_refs)
        if root_ref is not None:
            known_refs.add(root_ref)
        dep_refs: set[str] = set()
        for index, dep in enumerate(dependencies):
            if not isinstance(dep, dict) or "ref" not in dep:
                problems.append(
                    f"dependencies[{index}]: missing required 'ref'"
                )
                continue
            ref = dep["ref"]
            if ref in dep_refs:
                problems.append(
                    f"dependencies[{index}]: duplicate entry for ref {ref!r}"
                )
            dep_refs.add(ref)
            if ref not in known_refs:
                problems.append(
                    f"dependencies[{index}]: ref {ref!r} names no component or "
                    "root bom-ref"
                )
            depends_on = dep.get("dependsOn", [])
            if not isinstance(depends_on, list):
                problems.append(
                    f"dependencies[{index}]: 'dependsOn' must be a list when present"
                )
                continue
            for target in depends_on:
                if target not in bom_refs:
                    problems.append(
                        f"dependencies[{index}] ({ref!r}): dependsOn {target!r} names "
                        "no component bom-ref"
                    )
            provides = dep.get("provides", [])
            if not isinstance(provides, list):
                problems.append(
                    f"dependencies[{index}]: 'provides' must be a list when present"
                )
            else:
                for target in provides:
                    if target not in bom_refs:
                        problems.append(
                            f"dependencies[{index}] ({ref!r}): provides {target!r} "
                            "names no component bom-ref"
                        )
        for ref in sorted(bom_refs - dep_refs):
            problems.append(f"dependencies: missing entry for component {ref!r}")
        if root_ref is not None:
            root_entries = [d for d in dependencies
                            if isinstance(d, dict) and d.get("ref") == root_ref]
            if not root_entries:
                problems.append(
                    f"dependencies: missing entry for the root component {root_ref!r}"
                )
            else:
                root_on = root_entries[0].get("dependsOn", [])
                if isinstance(root_on, list) and set(root_on) != set(bom_refs):
                    missing = sorted(set(bom_refs) - set(root_on))
                    extra = sorted(set(root_on) - set(bom_refs))
                    detail = []
                    if missing:
                        detail.append(f"missing {missing}")
                    if extra:
                        detail.append(f"unexpected {extra}")
                    problems.append(
                        "dependencies[root]: the root's dependsOn must name exactly "
                        "the bundled in-tree mechanism components ("
                        + "; ".join(detail) + ")"
                    )

    top_props = bom.get("properties")
    if not isinstance(top_props, list):
        problems.append("top-level: 'properties' must be a list")
    else:
        pmap = {
            p.get("name"): p.get("value")
            for p in top_props
            if isinstance(p, dict)
        }
        if pmap.get("openssl-rs:graph_sha256") != graph_sha:
            problems.append(
                "top-level properties: graph_sha256 "
                f"{pmap.get('openssl-rs:graph_sha256')!r} does not match the current "
                f"graph ({graph_sha!r}); re-run cbom_export.py"
            )
        if pmap.get("openssl-rs:generated-by") != cbom_export.GENERATED_BY:
            problems.append(
                "top-level properties: generated-by must be "
                f"{cbom_export.GENERATED_BY!r}, got "
                f"{pmap.get('openssl-rs:generated-by')!r}"
            )
        validator_value = pmap.get("openssl-rs:validator")
        if not (isinstance(validator_value, str) and validator_value.startswith("PASS")):
            problems.append(
                "top-level properties: validator result must be a PASS string, got "
                f"{validator_value!r}"
            )

    problems.extend(_scan_numeric(bom))
    return problems


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cbom", help="CycloneDX BOM to validate")
    ap.add_argument("--graph", default=str(cbom_export.DEFAULT_GRAPH),
                    help="assumption graph the BOM must match "
                         "(default: docs/CAMPAIGN-B/assumptions.json)")
    args = ap.parse_args(argv)

    cbom_path = Path(args.cbom)
    graph_path = Path(args.graph)
    if not cbom_path.is_file():
        print(f"[cbom-check] FAIL: BOM not found: {cbom_path}", file=sys.stderr)
        return 2
    if not graph_path.is_file():
        print(f"[cbom-check] FAIL: graph not found: {graph_path}", file=sys.stderr)
        return 2

    problems = validate(cbom_path, graph_path)
    if problems:
        print(f"[cbom-check] FAIL: {len(problems)} problem(s) in {cbom_path}:",
              file=sys.stderr)
        for problem in problems:
            print(f"  VIOLATION: {problem}", file=sys.stderr)
        return 1

    bom = json.loads(cbom_path.read_text(encoding="utf-8"))
    print(f"[cbom-check] PASS: {cbom_path}")
    print(f"[cbom-check] components: {len(bom['components'])}")
    print(f"[cbom-check] serialNumber: {bom['serialNumber']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
