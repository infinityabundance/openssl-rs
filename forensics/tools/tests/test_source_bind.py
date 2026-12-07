#!/usr/bin/env python3
"""Controls for the Campaign-B mechanism-to-source binding court.

Three properties are enforced, each with a real failure mode:

  * **the real graph binds** -- `forensics/tools/graph_source_bind.py` exits 0 on
    the committed graph with `failed=0`, so every `source_refs` entry names an
    existing file and a present symbol;
  * **the negative control fails** -- a copy whose `source_refs[0]` names a symbol
    that does not exist must be refused (nonzero, and the bad binding named). A
    binder that accepted it would make the docs-consistency gate vacuous;
  * **an UNBOUND mechanism is a listing, not a failure** -- removing a
    mechanism's `source_refs` yields exit 0 with the mechanism reported UNBOUND,
    so an honest gap is visible without being mistaken for a broken binding.

A fourth control exercises the wired gate function directly, so the *gate* (not
merely the tool in isolation) is shown to surface a failed binding.

All paths derive from this file's location and every subprocess runs from the
repository root, so the controls do not depend on the invoking cwd.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BIND = REPO_ROOT / "forensics" / "tools" / "graph_source_bind.py"
GRAPH = REPO_ROOT / "docs" / "CAMPAIGN-B" / "assumptions.json"
CANARY_SYMBOL = "THIS_SYMBOL_DOES_NOT_EXIST_GBCANARY"


def run(args: list[object]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *map(str, args)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def combined(result: subprocess.CompletedProcess) -> str:
    return result.stdout + result.stderr


class SourceBindTests(unittest.TestCase):
    def test_inputs_exist(self) -> None:
        for path in (BIND, GRAPH):
            self.assertTrue(path.is_file(), f"missing input {path}")

    def test_real_bindings_pass(self) -> None:
        """The committed graph must bind every mechanism with failed=0."""
        result = run([BIND, "--graph", GRAPH, "--root", REPO_ROOT])
        output = combined(result)
        self.assertEqual(result.returncode, 0,
                         f"graph_source_bind refused the committed graph:\n{output}")
        self.assertIn("RESULT: PASS", output)
        self.assertIn("unbound=0 failed=0", output)
        expected_bound = len(
            json.loads(GRAPH.read_text(encoding="utf-8"))["mechanisms"]
        )
        self.assertIn(f"bound={expected_bound}", output)
        # The four hybrids carry an explicit ABSENT TLS-layer note.
        self.assertIn("absence_notes=4", output)

    def test_negative_control_fails(self) -> None:
        """A source_ref naming an absent symbol must be refused and named."""
        graph = json.loads(GRAPH.read_text(encoding="utf-8"))
        target = next(m for m in graph["mechanisms"] if m.get("source_refs"))
        target["source_refs"][0] = f"src/ml_kem/mod.rs::{CANARY_SYMBOL}"

        with tempfile.TemporaryDirectory(prefix="source-bind-canary-") as tmp:
            bad = Path(tmp) / "assumptions.json"
            bad.write_text(json.dumps(graph, indent=2), encoding="utf-8")
            result = run([BIND, "--graph", bad, "--root", REPO_ROOT])

        output = combined(result)
        self.assertNotEqual(result.returncode, 0,
                            f"graph_source_bind accepted a bad binding:\n{output}")
        self.assertIn(CANARY_SYMBOL, output,
                      f"the bad binding was not named:\n{output}")
        self.assertIn("RESULT: FAIL", output)
        self.assertIn("failed=1", output)

    def test_unbound_is_not_a_failure(self) -> None:
        """Removing source_refs lists the mechanism UNBOUND, exit stays 0."""
        graph = json.loads(GRAPH.read_text(encoding="utf-8"))
        target = next(m for m in graph["mechanisms"] if m.get("source_refs"))
        target_id = target["id"]
        target.pop("source_refs", None)

        with tempfile.TemporaryDirectory(prefix="source-bind-unbound-") as tmp:
            path = Path(tmp) / "assumptions.json"
            path.write_text(json.dumps(graph, indent=2), encoding="utf-8")
            result = run([BIND, "--graph", path, "--root", REPO_ROOT])

        output = combined(result)
        self.assertEqual(result.returncode, 0,
                         f"an UNBOUND mechanism wrongly failed:\n{output}")
        self.assertIn(target_id, output)
        self.assertIn("UNBOUND", output)
        self.assertIn("unbound=1", output)

    def test_gate_surfaces_a_failed_binding(self) -> None:
        """The wired gate must fail closed on a failed binding (not just the tool)."""
        tools = REPO_ROOT / "forensics" / "tools"
        sys.path.insert(0, str(tools))
        try:
            import docs_consistency  # noqa: E402
        finally:
            sys.path.remove(str(tools))

        graph = json.loads(GRAPH.read_text(encoding="utf-8"))
        target = next(m for m in graph["mechanisms"] if m.get("source_refs"))
        target["source_refs"][0] = f"src/ml_kem/mod.rs::{CANARY_SYMBOL}"

        with tempfile.TemporaryDirectory(prefix="source-bind-gate-") as tmp:
            bad = Path(tmp) / "assumptions.json"
            bad.write_text(json.dumps(graph, indent=2), encoding="utf-8")
            saved = docs_consistency.CAMPAIGN_B_GRAPH
            docs_consistency.CAMPAIGN_B_GRAPH = str(bad)
            try:
                problems = docs_consistency.campaign_b_source_bind()
            finally:
                docs_consistency.CAMPAIGN_B_GRAPH = saved

        self.assertTrue(problems, "the gate accepted a graph whose binding fails")
        self.assertIn("exited", problems[0])


if __name__ == "__main__":
    unittest.main()
