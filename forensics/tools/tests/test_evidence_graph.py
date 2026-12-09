#!/usr/bin/env python3
"""Synthetic suite for ``evidence_graph.py``.

The tool exists to separate a *derivation* cycle (records that must be
regenerated in order) from a *coverage* cycle (a population that merely
enumerates records).  It was built against the ``2026-12-06`` cascade diagnosis,
where every cycle was previously read as "infinite regress".  The cases below
are temporary two- and three-record graphs; the real ``evidence/`` corpus is
never read.

Pinned regressions:
* a derivation cycle is reported as a derivation cycle (and fails the exit);
* an ``identity.supersedes`` cycle is a real full-graph cycle but coverage, so
  the derivation subgraph stays acyclic;
* a forward ``reconciliation.superseding_record`` cycle is derivation.

Run by name:

    python3 -m unittest forensics.tools.tests.test_evidence_graph -v
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import evidence_graph as eg  # noqa: E402


def _write(root: Path, files: dict) -> Path:
    evidence = root / "evidence"
    evidence.mkdir(parents=True)
    for name, payload in files.items():
        (evidence / name).write_text(json.dumps(payload), encoding="utf-8")
    return root


def _digest(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload).encode("utf-8")).hexdigest()


class EvidenceGraph(unittest.TestCase):
    def test_derivation_cycle_is_derivation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            graph = eg.build_graph(
                _write(
                    Path(tmp),
                    {
                        "a.json": {"inputs": [{"path": "evidence/b.json"}]},
                        "b.json": {"inputs": [{"path": "evidence/a.json"}]},
                    },
                )
            )
        self.assertEqual(len(eg.cycles_of(graph)), 1)
        self.assertEqual(len(eg.derivation_cycles(graph)), 1)
        self.assertEqual(eg._exit_code(graph, eg.cycles_of(graph)), 1)

    def test_identity_supersedes_cycle_is_coverage(self) -> None:
        reverse = {"inputs": [{"path": "evidence/prior-a.json"}]}
        forward = {
            "identity": {
                "supersedes": {"prior_sha256": _digest(reverse)}
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            graph = eg.build_graph(
                _write(
                    Path(tmp),
                    {"prior-a.json": forward, "prior-b.json": reverse},
                )
            )
        # A real full-graph cycle ...
        self.assertEqual(len(eg.cycles_of(graph)), 1)
        # ... but the prior-version reference is identity, not derivation.
        self.assertEqual(eg.derivation_cycles(graph), [])
        self.assertEqual(
            eg.classify_edge({("identity", "supersedes", "prior_sha256")}),
            "coverage",
        )

    def test_forward_supersession_cycle_is_derivation(self) -> None:
        reverse = {"inputs": [{"path": "evidence/sup-c.json"}]}
        forward = {
            "reconciliation": {
                "superseding_record": {"sha256": _digest(reverse)}
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            graph = eg.build_graph(
                _write(
                    Path(tmp),
                    {"sup-c.json": forward, "sup-d.json": reverse},
                )
            )
        self.assertEqual(len(eg.cycles_of(graph)), 1)
        self.assertEqual(len(eg.derivation_cycles(graph)), 1)
        self.assertEqual(
            eg.classify_edge({("reconciliation", "superseding_record", "sha256")}),
            "derivation",
        )

    def test_classify_edge_tokens(self) -> None:
        self.assertEqual(eg.classify_edge({("inputs",)}), "derivation")
        self.assertEqual(eg.classify_edge({("population", "members")}), "coverage")
        self.assertEqual(eg.classify_edge({("unrelated",)}), "unclassified")

    def test_acyclic_dag_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            graph = eg.build_graph(
                _write(
                    Path(tmp),
                    {
                        "a.json": {"inputs": [{"path": "evidence/b.json"}]},
                        "b.json": {"inputs": [{"path": "evidence/c.json"}]},
                        "c.json": {"note": "leaf"},
                    },
                )
            )
        self.assertEqual(eg.cycles_of(graph), [])
        self.assertEqual(eg._exit_code(graph, []), 0)

    def test_dangling_reference_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            graph = eg.build_graph(
                _write(
                    Path(tmp),
                    {"d.json": {"inputs": [{"path": "evidence/missing.json"}]}},
                )
            )
        self.assertIn(("evidence/d.json", "evidence/missing.json"), graph.dangling)
        self.assertEqual(eg._exit_code(graph, []), 1)

    def test_legacy_counter_is_scoped_to_content_domain(self) -> None:
        record = {
            "results": [{"partialFingerprints": {"a1Exact": "a" * 64}}],
            "spans": [{"span_hash": "b" * 64}],
            "experiments": [{"path": "current/run/out.txt", "sha256": "c" * 64}],
            "inputs": [{"path": "src/lib.rs", "sha256": "0" * 64}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(Path(tmp), {"rec.json": record})
            (root / "src").mkdir()
            (root / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
            graph = eg.build_graph(root)
        domains = graph.digest_census["domains"]
        self.assertEqual(graph.content_digest_unmatched, 1)
        self.assertEqual(
            graph.content_digest_unmatched,
            domains[eg.DOMAIN_CONTENT]["unmatched_unique"],
        )
        report = eg._report_dict(root, graph, [], None)
        self.assertNotIn("digest_tokens_unmatched", report)
        self.assertEqual(report["content_digest_unmatched"], 1)
        self.assertEqual(
            report["content_digest_stale"],
            graph.digest_census["content_digest"]["unique_stale"],
        )
        self.assertEqual(report["content_digest_stale"], 1)

    def test_domain_control_passes(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(eg.domain_control(), 0)

    def test_control_passes(self) -> None:
        # The tool's synthetic derivation/coverage/supersedes controls, asserted
        # in the suite so a broken control fails here, not only its own flag.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(eg.negative_control(), 0)

    def test_missing_evidence_directory_is_not_run_exit_two(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = eg.main(["--root", "/nonexistent/evidence-graph-root"])
        self.assertEqual(code, 2)
        self.assertIn("cannot run", err.getvalue())


if __name__ == "__main__":
    unittest.main()
