#!/usr/bin/env python3
"""Controls for the Campaign-B CycloneDX cryptographic-BOM export and check.

Three properties are enforced, each with a real failure mode:

  * **determinism** -- two exports from the same graph are byte-identical, and
    the committed `cbom.cdx.json` matches a fresh export (so a stale or
    hand-edited BOM is caught, not just an invalid one);
  * **the checker passes** on the committed document and its component count
    equals the graph's mechanism count;
  * **the checker can fail** -- a mutation-sensitivity (negative) control
    deletes a required field and injects a numeric `security_level`, and the
    checker must reject the copy with both faults named. A checker that accepted
    it would make the docs-consistency gate vacuous.

All paths derive from this file's location and every subprocess runs from the
repository root, so the controls do not depend on the invoking cwd.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CAMPAIGN_B = REPO_ROOT / "docs" / "CAMPAIGN-B"
CBOM = CAMPAIGN_B / "cbom.cdx.json"
GRAPH = CAMPAIGN_B / "assumptions.json"
EXPORT = REPO_ROOT / "forensics" / "tools" / "cbom_export.py"
CHECK = REPO_ROOT / "forensics" / "tools" / "cbom_check.py"


def run(args: list[object], env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *map(str, args)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def combined(result: subprocess.CompletedProcess) -> str:
    return result.stdout + result.stderr


class CbomTests(unittest.TestCase):
    def test_inputs_exist(self) -> None:
        for path in (EXPORT, CHECK, GRAPH, CBOM):
            self.assertTrue(path.is_file(), f"missing input {path}")

    def test_export_is_deterministic_and_matches_committed(self) -> None:
        """Two runs are byte-identical, and the committed BOM is a fresh export."""
        env = dict(os.environ)
        env.pop("SOURCE_DATE_EPOCH", None)  # deterministic: no timestamp
        with tempfile.TemporaryDirectory(prefix="cbom-export-") as tmp:
            first = Path(tmp) / "first.json"
            second = Path(tmp) / "second.json"
            for target in (first, second):
                result = run([EXPORT, "--graph", GRAPH, "--output", target], env=env)
                self.assertEqual(
                    result.returncode,
                    0,
                    f"cbom_export.py failed for {target}:\n{combined(result)}",
                )
            first_bytes = first.read_bytes()
            second_bytes = second.read_bytes()
            self.assertEqual(
                first_bytes,
                second_bytes,
                "two exports of the same graph are not byte-identical (reproducibility lost)",
            )
            self.assertEqual(
                CBOM.read_bytes(),
                first_bytes,
                "the committed cbom.cdx.json does not match a fresh export; "
                "re-run forensics/tools/cbom_export.py",
            )
            bom = json.loads(first_bytes)
            mechanism_count = len(
                json.loads(GRAPH.read_text(encoding="utf-8"))["mechanisms"]
            )
            self.assertEqual(
                len(bom["components"]),
                mechanism_count,
                "component count must equal the graph's mechanism count",
            )

    def test_check_passes_on_committed(self) -> None:
        result = run([CHECK, CBOM])
        self.assertEqual(
            result.returncode,
            0,
            f"cbom_check.py refused the committed BOM:\n{combined(result)}",
        )
        self.assertIn("PASS", combined(result))
        bom = json.loads(CBOM.read_text(encoding="utf-8"))
        mechanism_count = len(
            json.loads(GRAPH.read_text(encoding="utf-8"))["mechanisms"]
        )
        self.assertEqual(len(bom["components"]), mechanism_count)
        # The root's edges are generated from Cargo.toml + the graph's in-tree
        # mechanism records: it must name exactly the bundled components, and no
        # mechanism component may claim an invented mechanism-to-mechanism edge.
        root_ref = bom["metadata"]["component"]["bom-ref"]
        refs = {c["bom-ref"] for c in bom["components"]}
        root_dep = next(d for d in bom["dependencies"] if d["ref"] == root_ref)
        self.assertEqual(set(root_dep["dependsOn"]), refs)
        for dep in bom["dependencies"]:
            if dep["ref"] != root_ref:
                self.assertEqual(dep.get("dependsOn"), [])

    def test_negative_control_fails(self) -> None:
        """A copy missing a required field and carrying a numeric security field
        must be rejected, with both faults named. This proves the checker can
        fail, so the docs-consistency gate is not vacuous."""
        bom = json.loads(CBOM.read_text(encoding="utf-8"))
        component = bom["components"][0]
        del component["cryptoProperties"]  # remove a required field
        component["security_level"] = 128  # inject a numeric security field

        with tempfile.TemporaryDirectory(prefix="cbom-canary-") as tmp:
            bad = Path(tmp) / "cbom.cdx.json"
            bad.write_text(json.dumps(bom, indent=2), encoding="utf-8")
            result = run([CHECK, bad])

        output = combined(result)
        self.assertNotEqual(
            result.returncode,
            0,
            f"cbom_check.py accepted a corrupted BOM:\n{output}",
        )
        self.assertIn("cryptoProperties", output,
                      f"the missing required field was not named:\n{output}")
        self.assertIn("security_level", output,
                      f"the numeric security field was not named:\n{output}")


if __name__ == "__main__":
    unittest.main()
