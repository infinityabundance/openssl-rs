#!/usr/bin/env python3
"""Controls for wiring the Campaign-B assumption graph into the docs-consistency gate.

The gate (`forensics/tools/docs_consistency.py`) runs the graph's own validator
(`docs/CAMPAIGN-B/validate.py`) as a subprocess. These controls exercise the
validator and the two deterministic consumers of the graph, and they include a
mutation-sensitivity (negative) control: a deliberately corrupted copy of the
graph must be *rejected* with both injected violations named. A validator that
accepted the corrupted copy would make the gate vacuous, so this module proves
the gate can fail rather than only that it can pass.

All paths are derived from this file's own location, and every subprocess runs
with the repository root as its working directory, so the controls are
independent of the cwd the test runner was invoked from.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CAMPAIGN_B = REPO_ROOT / "docs" / "CAMPAIGN-B"
CAMPAIGN_E = REPO_ROOT / "docs" / "CAMPAIGN-E"
VALIDATE = CAMPAIGN_B / "validate.py"
GRAPH = CAMPAIGN_B / "assumptions.json"
IMPACT = CAMPAIGN_B / "impact.py"
REHEARSE = CAMPAIGN_E / "rehearse.py"
INCIDENTS = CAMPAIGN_E / "incidents.json"


def run(args: list[object]) -> subprocess.CompletedProcess:
    """Run a Python tool from the repository root and capture its output."""
    return subprocess.run(
        [sys.executable, *map(str, args)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def combined(result: subprocess.CompletedProcess) -> str:
    return result.stdout + result.stderr


class AssumptionGraphTests(unittest.TestCase):
    def test_tool_inputs_exist(self) -> None:
        for path in (VALIDATE, GRAPH, IMPACT, REHEARSE, INCIDENTS):
            self.assertTrue(path.is_file(), f"missing input {path}")

    def test_graph_validates(self) -> None:
        """The committed graph must satisfy its own validator."""
        result = run([VALIDATE, GRAPH])
        self.assertEqual(
            result.returncode,
            0,
            f"validate.py refused the committed graph:\n{combined(result)}",
        )
        self.assertIn("RESULT: PASS", combined(result))

    def test_validator_rejects_dangling_and_numeric(self) -> None:
        """Negative control: a corrupted copy must be refused, naming both faults.

        This is the mutation-sensitivity check. If it ever passes (exit 0), the
        docs-consistency gate is being fed a validator that cannot detect the
        defect class it claims to detect, and the gate would be vacuous.
        """
        graph = self._corrupted_graph()
        with tempfile.TemporaryDirectory(prefix="campaign-b-canary-") as tmp:
            path = Path(tmp) / "assumptions.json"
            path.write_text(json.dumps(graph, indent=2), encoding="utf-8")
            result = run([VALIDATE, "--repo-root", REPO_ROOT, path])

        output = combined(result)
        self.assertNotEqual(
            result.returncode,
            0,
            f"validator accepted a corrupted graph:\n{output}",
        )
        self.assertIn(
            "dangling evidence_ref",
            output,
            f"the dangling reference was not named:\n{output}",
        )
        self.assertIn(
            "forbidden numeric security field",
            output,
            f"the numeric security field was not named:\n{output}",
        )

    def _corrupted_graph(self) -> dict:
        """Return a copy of the graph carrying both injected faults."""
        graph = json.loads(GRAPH.read_text(encoding="utf-8"))
        self.assertTrue(graph.get("assumptions"), "graph has no assumptions to mutate")
        target = graph["assumptions"][0]
        # A dangling evidence reference: a repo-relative path that cannot exist.
        target.setdefault("evidence_refs", []).append(
            "src/DOES_NOT_EXIST_CAMPAIGN_B_CANARY.rs"
        )
        # A forbidden numeric security field, at nesting depth.
        target["bits"] = 128
        return graph

    def test_gate_reports_invalid_graph(self) -> None:
        """The wired gate must fail closed when the validator refuses the graph.

        This exercises `docs_consistency.campaign_b_assumption_graph` directly,
        pointing it at a corrupted graph, so the control proves the *gate* (not
        merely the validator in isolation) surfaces the refusal.
        """
        tools = REPO_ROOT / "forensics" / "tools"
        sys.path.insert(0, str(tools))
        try:
            import docs_consistency  # noqa: E402
        finally:
            sys.path.remove(str(tools))

        _graph = self._corrupted_graph()
        with tempfile.TemporaryDirectory(prefix="campaign-b-gate-") as tmp:
            path = Path(tmp) / "assumptions.json"
            path.write_text(json.dumps(_graph, indent=2), encoding="utf-8")
            saved = docs_consistency.CAMPAIGN_B_GRAPH
            docs_consistency.CAMPAIGN_B_GRAPH = str(path)
            try:
                problems = docs_consistency.campaign_b_assumption_graph()
            finally:
                docs_consistency.CAMPAIGN_B_GRAPH = saved

        self.assertTrue(problems, "the gate accepted a graph its validator refuses")
        self.assertIn("invalid", problems[0])
        self.assertIn("exited", problems[0])

    def test_edges_have_explicit_relation(self) -> None:
        """Every edge must carry one of the six relation semantics."""
        relations = {
            "COMPUTATIONAL_REDUCTION",
            "SECURITY_DEPENDENCE",
            "ATTACK_IMPLICATION",
            "OPERATIONAL_DEPENDENCY",
            "IMPLEMENTATION_DEPENDENCY",
            "COMMON_MODE_FAILURE",
        }
        graph = json.loads(GRAPH.read_text(encoding="utf-8"))
        self.assertTrue(graph.get("edges"), "graph has no edges to check")
        for edge in graph["edges"]:
            self.assertIn(
                edge.get("relation"),
                relations,
                f"edge {edge.get('from')}->{edge.get('to')} has no valid relation",
            )
        self.assertNotIn(
            "REDUCES_TO",
            {edge.get("relation") for edge in graph["edges"]},
            "the ambiguous REDUCES_TO label must not survive",
        )

    def test_hardness_is_assumed_not_established(self) -> None:
        """The assumption health enum says ASSUMED_HARD, never ESTABLISHED."""
        graph = json.loads(GRAPH.read_text(encoding="utf-8"))
        states = {a.get("health_state") for a in graph["assumptions"]}
        self.assertIn("ASSUMED_HARD", states)
        self.assertNotIn(
            "ESTABLISHED",
            states,
            "obligation/property ESTABLISHED must not leak into assumption health_state",
        )
        for mechanism in graph["mechanisms"]:
            self.assertIn(
                mechanism.get("implementation_dependency_provenance"),
                {"DECLARED", "INFERRED", "WITNESSED_SOURCE"},
                f"{mechanism.get('id')} lacks an implementation dependency provenance",
            )

    def test_validator_rejects_edge_without_relation(self) -> None:
        """Mutation control: an edge with no relation must be refused."""
        graph = json.loads(GRAPH.read_text(encoding="utf-8"))
        self.assertTrue(graph.get("edges"), "graph has no edges to mutate")
        graph["edges"][0].pop("relation", None)
        with tempfile.TemporaryDirectory(prefix="campaign-b-edge-canary-") as tmp:
            path = Path(tmp) / "assumptions.json"
            path.write_text(json.dumps(graph, indent=2), encoding="utf-8")
            result = run([VALIDATE, "--repo-root", REPO_ROOT, path])
        output = combined(result)
        self.assertNotEqual(result.returncode, 0, f"validator accepted a relationless edge:\n{output}")
        self.assertIn("relation", output, output)

    def test_attack_implication_is_not_claim_invalidation(self) -> None:
        """RSA_FACTORING reaches RSA inversion as an attack implication only."""
        result = run([IMPACT, "--assumption", "RSA_FACTORING"])
        output = combined(result)
        self.assertEqual(result.returncode, 0, f"impact.py failed:\n{output}")
        self.assertIn("ATTACK_IMPLICATION", output, output)
        self.assertIn("automatic claim invalidation", output, output)
        affected = re.search(r"^AFFECTED_MECHANISMS \((\d+)\):", output, re.M)
        attack = re.search(
            r"^ATTACK_IMPLICATION_MECHANISMS \((\d+)\):", output, re.M
        )
        self.assertIsNotNone(affected, output)
        self.assertIsNotNone(attack, output)
        self.assertEqual(int(affected.group(1)), 0, output)
        self.assertGreater(int(attack.group(1)), 0, output)

    def test_impact_reaches_module_lwe(self) -> None:
        """A weakening of Module-LWE must reach ML-KEM and ML-DSA and leave a
        non-empty unaffected set (so 'affected nothing' is distinguishable from
        'reported nothing')."""
        result = run([IMPACT, "--assumption", "MODULE_LWE"])
        output = combined(result)
        self.assertEqual(result.returncode, 0, f"impact.py failed:\n{output}")
        self.assertIn("ML-KEM", output, output)
        self.assertIn("ML-DSA", output, output)
        match = re.search(r"^UNAFFECTED_MECHANISMS \((\d+)\):", output, re.M)
        self.assertIsNotNone(match, f"no UNAFFECTED_MECHANISMS block:\n{output}")
        self.assertGreater(int(match.group(1)), 0, f"unaffected set is empty:\n{output}")

    def test_canary_zero_affected(self) -> None:
        """The synthetic canary must propagate to zero mechanisms and still
        enumerate the unaffected set."""
        document = json.loads(INCIDENTS.read_text(encoding="utf-8"))
        incidents = document.get("incidents", document)
        canaries = [i for i in incidents if i.get("kind") == "CANARY"]
        self.assertTrue(canaries, "no CANARY incident to exercise")
        canary_id = canaries[0]["id"]

        result = run([REHEARSE, "--incident", canary_id])
        output = combined(result)
        self.assertEqual(result.returncode, 0, f"rehearse.py failed:\n{output}")
        self.assertRegex(output, r"(?m)^AFFECTED: 0$")
        match = re.search(r"^UNAFFECTED: (\d+) mechanisms", output, re.M)
        self.assertIsNotNone(match, f"no UNAFFECTED summary:\n{output}")
        self.assertGreater(int(match.group(1)), 0, f"unaffected set is empty:\n{output}")


if __name__ == "__main__":
    unittest.main()
