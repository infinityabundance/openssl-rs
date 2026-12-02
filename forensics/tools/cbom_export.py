#!/usr/bin/env python3
"""Export the Campaign-B assumption graph as a CycloneDX 1.6 cryptographic BOM.

Standard library only. Reads `docs/CAMPAIGN-B/assumptions.json` and writes
`docs/CAMPAIGN-B/cbom.cdx.json` (or the paths given by `--graph`/`--output`).

What this is
------------
A *structural* export: one `cryptographic-asset` component per mechanism in the
graph, carrying the mechanism id, its parameter set, a project-local primitive
descriptor, and the mathematical assumptions it depends on (with each
assumption's recorded `health_state`). It is deliberately conservative -- see
the NON-CLAIM in `docs/CAMPAIGN-B/CBOM.md`.

What this is not
----------------
* It is **not** a certification of CycloneDX conformance. Fields whose 1.6
  semantics could not be verified offline are omitted, and the omission is
  recorded in a top-level `properties` note.
* It invents **no** security numbers. `nistQuantumSecurityLevel` and
  `classicalSecurityLevel` are emitted only if the graph itself carries a value;
  the graph carries none, so both are absent (AGENTS.md section 8: cryptography
  is a distinct axis from structure).

Reproducibility
---------------
The output is byte-identical across runs. The `serialNumber` is derived from the
graph's SHA-256, not from wall-clock time; `metadata.timestamp` is included only
when `SOURCE_DATE_EPOCH` is set, and is formatted from that epoch deterministically.

Usage
-----
    python3 forensics/tools/cbom_export.py
    python3 forensics/tools/cbom_export.py --graph G --output O
    SOURCE_DATE_EPOCH=1767225600 python3 forensics/tools/cbom_export.py

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GRAPH = REPO_ROOT / "docs" / "CAMPAIGN-B" / "assumptions.json"
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "CAMPAIGN-B" / "cbom.cdx.json"
VALIDATOR = REPO_ROOT / "docs" / "CAMPAIGN-B" / "validate.py"

GENERATED_BY = "forensics/tools/cbom_export.py"

# Project-local primitive descriptors, derived from the graph's `family`.
# These are descriptive labels for a structural export; their membership in any
# specific CycloneDX primitive enumeration was NOT verified offline and is not
# claimed. Recorded as an omission note in the document properties.
FAMILY_PRIMITIVE = {
    "ML-KEM": "kem",
    "ML-DSA": "signature",
    "SLH-DSA": "signature",
    "AES-GCM": "ae",
    "ECDH": "key-agree",
    "ECDSA": "signature",
    "RSA": "signature",
    "HYBRID-KEM": "kem",
}
UNKNOWN_PRIMITIVE = "unknown"

OMITTED_FIELDS_NOTE = (
    "nistQuantumSecurityLevel, classicalSecurityLevel omitted: the assumption "
    "graph records no numeric security level and none may be invented "
    "(AGENTS.md section 8). certificationLevel, curve, mode, padding, "
    "cryptoFunctions, executionEnvironment, implementationPlatform omitted: not "
    "derivable from the graph and their CycloneDX 1.6 field semantics were not "
    "verified offline. metadata.tools omitted for the same reason; metadata "
    "carries only a deterministic timestamp when SOURCE_DATE_EPOCH is set."
)

NONCLAIM = (
    "Structural export only: this is not a claim of CycloneDX 1.6 conformance, "
    "not a security assessment, and it contains no invented security number."
)

DEPENDENCY_SEMANTICS = (
    "The graph models dependency as assumption->assumption edges (edges[]), not "
    "mechanism->mechanism. Mechanisms are leaves that consume an assumption set, "
    "so every component's dependsOn is empty by construction. Emitting empty "
    "entries is intentional and documented in docs/CAMPAIGN-B/CBOM.md."
)


def graph_digest(graph_path: Path) -> str:
    """Return the SHA-256 hex digest of the graph file's exact bytes."""
    return hashlib.sha256(graph_path.read_bytes()).hexdigest()


def serial_number(graph_sha256: str) -> str:
    """Deterministically derive a URN-UUID-shaped serial from the graph digest.

    The bytes come from the graph's SHA-256; version/variant nibbles are set so
    the result is a syntactically valid UUID URN. It is reproducible by any party
    that has the same graph bytes.
    """
    h = list(graph_sha256[:32])
    h[12] = "5"  # RFC 4122 name-based (version 5) nibble
    h[16] = format((int(h[16], 16) & 0x3) | 0x8, "x")  # RFC 4122 variant
    u = "".join(h)
    return f"urn:uuid:{u[0:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:32]}"


def _timestamp_from_epoch() -> str | None:
    """Return a deterministic ISO-8601 UTC timestamp, or None when unset."""
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None or raw == "":
        return None
    try:
        epoch = int(raw)
    except ValueError as exc:
        raise SystemExit(f"SOURCE_DATE_EPOCH is not an integer: {raw!r}") from exc
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def run_validator(graph_path: Path) -> tuple[bool, str]:
    """Run the graph's own validator; return (ok, short_output)."""
    if not VALIDATOR.is_file():
        return False, f"validator missing: {VALIDATOR}"
    try:
        completed = subprocess.run(
            [sys.executable, str(VALIDATOR), str(graph_path)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:  # pragma: no cover - defensive
        return False, f"validator could not start: {exc}"
    output = (completed.stdout + completed.stderr).strip()
    return completed.returncode == 0, output


def _assumption_properties(mechanism: dict, states: dict[str, str]) -> list[dict]:
    """Build the component properties: metadata, property statuses, assumptions."""
    props: list[dict] = [{"name": "openssl-rs:family", "value": mechanism["family"]}]
    if mechanism.get("parameter_set"):
        props.append(
            {"name": "openssl-rs:parameter_set", "value": mechanism["parameter_set"]}
        )
    if mechanism.get("standard_ref"):
        props.append(
            {"name": "openssl-rs:standard_ref", "value": mechanism["standard_ref"]}
        )

    seen: list[str] = []
    for prop in mechanism.get("properties", []):
        pname = prop.get("name", "?")
        if prop.get("status"):
            props.append(
                {"name": f"openssl-rs:property_status:{pname}", "value": prop["status"]}
            )
        if "reduction_ref" in prop:
            props.append(
                {
                    "name": f"openssl-rs:reduction_ref:{pname}",
                    "value": str(prop["reduction_ref"]),
                }
            )
        if prop.get("surviving_component_model"):
            props.append(
                {
                    "name": f"openssl-rs:surviving_component_model:{pname}",
                    "value": prop["surviving_component_model"],
                }
            )
        for aid in prop.get("assumptions", []):
            if aid not in seen:
                seen.append(aid)

    for aid in seen:
        props.append({"name": f"assumption:{aid}", "value": states.get(aid, "MISSING")})
    return props


def build_bom(graph: dict, graph_sha256: str, validator_ok: bool) -> dict:
    """Assemble the CycloneDX document from a parsed graph (pure function)."""
    states = {a["id"]: a.get("health_state", "UNKNOWN") for a in graph["assumptions"]}
    mechanisms = graph["mechanisms"]

    components: list[dict] = []
    dependencies: list[dict] = []
    for mechanism in mechanisms:
        mid = mechanism["id"]
        bref = f"mechanism:{mid}"
        family = mechanism.get("family", "")
        primitive = FAMILY_PRIMITIVE.get(family, UNKNOWN_PRIMITIVE)

        algorithm_props: dict = {"primitive": primitive}
        if mechanism.get("parameter_set"):
            algorithm_props["parameterSetIdentifier"] = mechanism["parameter_set"]
        # Only emit a numeric quantum level if the graph itself provides one.
        if mechanism.get("nist_quantum_security_level") is not None:
            algorithm_props["nistQuantumSecurityLevel"] = mechanism[
                "nist_quantum_security_level"
            ]

        components.append(
            {
                "bom-ref": bref,
                "type": "cryptographic-asset",
                "name": mid,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": algorithm_props,
                },
                "properties": _assumption_properties(mechanism, states),
            }
        )
        dependencies.append({"ref": bref, "dependsOn": []})

    metadata: dict = {}
    timestamp = _timestamp_from_epoch()
    if timestamp is not None:
        metadata["timestamp"] = timestamp

    properties = [
        {"name": "openssl-rs:graph", "value": "docs/CAMPAIGN-B/assumptions.json"},
        {"name": "openssl-rs:graph_sha256", "value": graph_sha256},
        {
            "name": "openssl-rs:validator",
            "value": "PASS" if validator_ok else "FAIL",
        },
        {"name": "openssl-rs:generated-by", "value": GENERATED_BY},
        {"name": "openssl-rs:mechanism_count", "value": str(len(mechanisms))},
        {"name": "openssl-rs:asset_type", "value": "algorithm"},
        {"name": "openssl-rs:nonclaim", "value": NONCLAIM},
        {"name": "openssl-rs:omitted-fields", "value": OMITTED_FIELDS_NOTE},
        {"name": "openssl-rs:dependency-semantics", "value": DEPENDENCY_SEMANTICS},
    ]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "serialNumber": serial_number(graph_sha256),
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
        "properties": properties,
    }


def render(bom: dict) -> str:
    """Serialise deterministically: sorted keys, fixed indent, trailing newline."""
    return json.dumps(bom, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--graph", default=str(DEFAULT_GRAPH),
                    help="assumption graph to read (default: docs/CAMPAIGN-B/assumptions.json)")
    ap.add_argument("--output", default=str(DEFAULT_OUTPUT),
                    help="CycloneDX file to write (default: docs/CAMPAIGN-B/cbom.cdx.json)")
    args = ap.parse_args(argv)

    graph_path = Path(args.graph)
    output_path = Path(args.output)
    if not graph_path.is_file():
        print(f"[cbom-export] FATAL: graph not found: {graph_path}", file=sys.stderr)
        return 2

    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    graph_sha = graph_digest(graph_path)

    validator_ok, validator_output = run_validator(graph_path)
    if not validator_ok:
        print("[cbom-export] FATAL: the graph does not pass its own validator; "
              "refusing to export an invalid graph.", file=sys.stderr)
        for line in validator_output.splitlines()[-12:]:
            print(f"  {line}", file=sys.stderr)
        return 1

    bom = build_bom(graph, graph_sha, validator_ok=True)
    text = render(bom)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(text, encoding="utf-8")

    print(f"[cbom-export] graph: {graph_path}")
    print(f"[cbom-export] graph sha256: {graph_sha}")
    print(f"[cbom-export] mechanisms: {len(graph['mechanisms'])}")
    print(f"[cbom-export] components: {len(bom['components'])}")
    print(f"[cbom-export] serialNumber: {bom['serialNumber']}")
    print(f"[cbom-export] validator: PASS")
    print(f"[cbom-export] output: {output_path}")
    print("[cbom-export] ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
