#!/usr/bin/env python3
"""Synthetic controls for ``instrument_controls.py``.

The three checks here close the last unrepresented instrument-defect classes.
Each test below feeds a temporary fixture (never the real corpus) and requires
the check to fire on the exact mutation, and — just as important — to stay quiet
on a clean fixture, so the control cannot be satisfied by making everything
fail.  ``ID-LINK-PERMISSIVE`` fires on a permissive link flag, ``ID-CONSUMER-
CASCADE`` groups stale upstream-quotes by upstream, and ``ID-RECEIPT-OVERSHOOT``
byte-compares a declared digest against the file's bytes.

Run by name:

    python3 -m unittest forensics.tools.tests.test_instrument_controls -v
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import evidence_graph as eg  # noqa: E402
import freeze_all as fa  # noqa: E402
import instrument_controls as ic  # noqa: E402


def _tools_dir(root: Path) -> Path:
    tools = root / "forensics" / "tools"
    tools.mkdir(parents=True, exist_ok=True)
    return tools


def _evidence_dir(root: Path) -> Path:
    evidence = root / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    return evidence


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class LinkPermissive(unittest.TestCase):
    def test_flag_fires_and_clean_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = _tools_dir(Path(tmp))
            (tools / "clean.sh").write_text(
                "cc -shared -o libx.so a.o\n", encoding="utf-8")
            clean = ic.check_link_permissive(Path(tmp))
            (tools / "bad.sh").write_text(
                'cc -shared -o libssl.so.3 -Wl,--allow-multiple-definition x.o\n',
                encoding="utf-8")
            bad = ic.check_link_permissive(Path(tmp))
        self.assertEqual(clean["count"], 0)
        self.assertEqual(clean["status"], "PASS")
        self.assertEqual(bad["count"], 1)
        self.assertIn("bad.sh:1", bad["findings"][0]["key"])

    def test_equivalent_spellings_fire(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = _tools_dir(Path(tmp))
            for name, flag in (("g1.sh", "-z muldefs"),
                               ("g2.sh", "-z,muldefs"),
                               ("g3.sh", "-Wl,--allow-multiple-definition")):
                (tools / name).write_text(f"cc -shared {flag} x.o\n", encoding="utf-8")
            result = ic.check_link_permissive(Path(tmp))
        self.assertEqual(result["count"], 3)

    def test_shell_comment_does_not_fire(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = _tools_dir(Path(tmp))
            (tools / "note.sh").write_text(
                "# the link still needs --allow-multiple-definition\n"
                "cc -shared -o libx.so a.o\n", encoding="utf-8")
            result = ic.check_link_permissive(Path(tmp))
        self.assertEqual(result["count"], 0)

    def test_python_string_fires_but_docstring_does_not(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = _tools_dir(Path(tmp))
            (tools / "producer.py").write_text(
                '"""A link producer that still needs --allow-multiple-definition."""\n'
                'LDFLAGS = "-Wl,--allow-multiple-definition"\n', encoding="utf-8")
            result = ic.check_link_permissive(Path(tmp))
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["findings"][0]["line"], 2)

    def test_control_does_not_flag_its_own_pattern(self) -> None:
        # The detector's source and test hold the flag as a pattern/fixture.
        # Excluding exactly those two identities is what keeps the five real
        # link sites visible instead of drowned by self-noise.
        self.assertTrue(ic._is_control_self(
            "forensics/tools/instrument_controls.py",
            Path("/nonexistent/instrument_controls.py")))
        self.assertTrue(ic._is_control_self(
            "forensics/tools/tests/test_instrument_controls.py",
            Path("/nonexistent/test_instrument_controls.py")))
        self.assertFalse(ic._is_control_self(
            "forensics/tools/build_phase2.sh", Path("/nonexistent/build_phase2.sh")))


class ConsumerCascade(unittest.TestCase):
    def _write_records(self, root: Path, upstream: bytes, consumer_digest: str) -> None:
        evidence = _evidence_dir(root)
        (evidence / "upstream.json").write_bytes(upstream)
        (evidence / "consumer.json").write_text(
            json.dumps({"inputs": [
                {"path": "evidence/upstream.json", "sha256": consumer_digest}]},
                sort_keys=True),
            encoding="utf-8")

    def test_stale_quote_reports_exactly_one_group(self) -> None:
        upstream = json.dumps({"v": 1}, sort_keys=True).encode("utf-8")
        stale = _sha256(json.dumps({"v": 0}, sort_keys=True).encode("utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_records(root, upstream, stale)
            stale_result = ic.check_consumer_cascade(root)
            self._write_records(root, upstream, _sha256(upstream))
            match_result = ic.check_consumer_cascade(root)
        upstreams = {f["upstream"] for f in stale_result["findings"]
                     if f.get("kind") == "cascade"}
        self.assertEqual(upstreams, {"evidence/upstream.json"})
        self.assertEqual(stale_result["groups"], {"evidence/upstream.json": 1})
        self.assertGreaterEqual(stale_result["count"], 1)
        self.assertEqual(match_result["count"], 0)
        self.assertEqual(match_result["status"], "PASS")

    def test_fan_out_groups_by_upstream_not_per_consumer(self) -> None:
        upstream = json.dumps({"v": 1}, sort_keys=True).encode("utf-8")
        stale = _sha256(json.dumps({"v": 0}, sort_keys=True).encode("utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = _evidence_dir(root)
            (evidence / "upstream.json").write_bytes(upstream)
            payload = {"inputs": [
                {"path": "evidence/upstream.json", "sha256": stale}]}
            for name in ("consumer-a.json", "consumer-b.json"):
                (evidence / name).write_text(json.dumps(payload), encoding="utf-8")
            result = ic.check_consumer_cascade(root)
        groups = {f["upstream"] for f in result["findings"]
                  if f.get("kind") == "cascade"}
        self.assertEqual(groups, {"evidence/upstream.json"})
        self.assertEqual(result["groups"], {"evidence/upstream.json": 2})
        self.assertEqual(result["findings"][0]["cascade_count"], 2)

    def test_self_quote_is_not_a_cascade(self) -> None:
        # A record's digest of itself can never match the bytes that contain it,
        # and it is not an upstream fan-out.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = _evidence_dir(root)
            (evidence / "self.json").write_text(
                json.dumps({"inputs": [
                    {"path": "evidence/self.json", "sha256": "0" * 64}]}),
                encoding="utf-8")
            result = ic.check_consumer_cascade(root)
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["status"], "PASS")

    def test_order_violation_is_refused(self) -> None:
        # Two generators, declared A then B.  A consumes B's content, so A must
        # follow B; the declared order [A, B] is a violation.
        generators = (
            fa.Generator("A", "evidence/a", (), fa.MECHANICAL, ("x",)),
            fa.Generator("B", "evidence/b", (), fa.MECHANICAL, ("x",)),
        )
        graph = eg.Graph(
            nodes=["evidence/a/r.json", "evidence/b/s.json"],
            edges={("evidence/a/r.json", "evidence/b/s.json")},
            dangling=set(),
            unparseable=[],
            content_digest_unmatched=0,
            digest_census={},
            claims_pairs={},
            edge_fields={("evidence/a/r.json", "evidence/b/s.json"): {("inputs",)}},
            external=set(),
            external_fields={},
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _evidence_dir(root)
            (root / "evidence" / "a").mkdir()
            (root / "evidence" / "b").mkdir()
            (root / "evidence" / "a" / "r.json").write_text("{}", encoding="utf-8")
            (root / "evidence" / "b" / "s.json").write_text("{}", encoding="utf-8")
            with mock.patch.object(fa, "GENERATORS", generators):
                findings = ic._order_findings(root, graph)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["consumer_generator"], "A")
        self.assertEqual(findings[0]["producer_generator"], "B")

    def test_order_consumer_after_producer_is_clean(self) -> None:
        generators = (
            fa.Generator("A", "evidence/a", (), fa.MECHANICAL, ("x",)),
            fa.Generator("B", "evidence/b", (), fa.MECHANICAL, ("x",)),
        )
        graph = eg.Graph(
            nodes=["evidence/a/r.json", "evidence/b/s.json"],
            edges={("evidence/b/s.json", "evidence/a/r.json")},
            dangling=set(),
            unparseable=[],
            content_digest_unmatched=0,
            digest_census={},
            claims_pairs={},
            edge_fields={("evidence/b/s.json", "evidence/a/r.json"): {("inputs",)}},
            external=set(),
            external_fields={},
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _evidence_dir(root)
            (root / "evidence" / "a").mkdir()
            (root / "evidence" / "b").mkdir()
            (root / "evidence" / "a" / "r.json").write_text("{}", encoding="utf-8")
            (root / "evidence" / "b" / "s.json").write_text("{}", encoding="utf-8")
            with mock.patch.object(fa, "GENERATORS", generators):
                findings = ic._order_findings(root, graph)
        self.assertEqual(findings, [])

    @staticmethod
    def _single_edge_graph(consumer: str, producer: str) -> eg.Graph:
        return eg.Graph(
            nodes=[consumer, producer],
            edges={(consumer, producer)},
            dangling=set(),
            unparseable=[],
            content_digest_unmatched=0,
            digest_census={},
            claims_pairs={},
            edge_fields={(consumer, producer): {("inputs",)}},
            external=set(),
            external_fields={},
        )

    @staticmethod
    def _touch(root: Path, *relative: str) -> None:
        for path in relative:
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("{}", encoding="utf-8")

    def test_bundle_copy_edge_is_not_an_order_violation(self) -> None:
        # B4 is last in the order.  A file under evidence/b4/BUNDLE is a
        # byte-identical copy of another generator's record, not B4's output,
        # so a consumer of the copy is not a consumer of B4.  Attributing the
        # copy to B4 would invent an edge whose producer runs last.
        consumer = "evidence/a/r.json"
        copy = "evidence/b4/BUNDLE/members/a5-admission.json"
        graph = self._single_edge_graph(consumer, copy)
        aligned = (
            fa.Generator("A", "evidence/a", (), fa.MECHANICAL, ("x",)),
            fa.Generator("B4", "evidence/b4", (), fa.MECHANICAL, ("x",),
                         copy_aliases=("evidence/b4/BUNDLE/",)),
        )
        # Control: the same edge with the alias undeclared is a violation, so
        # the fixture is sharp and the declaration is what silences it.
        unaligned = (
            fa.Generator("A", "evidence/a", (), fa.MECHANICAL, ("x",)),
            fa.Generator("B4", "evidence/b4", (), fa.MECHANICAL, ("x",)),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._touch(root, consumer, copy)
            with mock.patch.object(fa, "GENERATORS", aligned):
                aligned_findings = ic._order_findings(root, graph)
            with mock.patch.object(fa, "GENERATORS", unaligned):
                unaligned_findings = ic._order_findings(root, graph)
        self.assertEqual(aligned_findings, [])
        self.assertEqual(len(unaligned_findings), 1)
        self.assertEqual(unaligned_findings[0]["producer_generator"], "B4")

    def test_real_consumer_before_producer_still_violates(self) -> None:
        # The bundle exclusion is scoped: a genuine consumer-before-producer
        # edge between two ordinary records must still be reported.
        generators = (
            fa.Generator("A", "evidence/a", (), fa.MECHANICAL, ("x",)),
            fa.Generator("B", "evidence/b", (), fa.MECHANICAL, ("x",)),
        )
        consumer = "evidence/a/r.json"
        producer = "evidence/b/s.json"
        graph = self._single_edge_graph(consumer, producer)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._touch(root, consumer, producer)
            with mock.patch.object(fa, "GENERATORS", generators):
                findings = ic._order_findings(root, graph)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["consumer_generator"], "A")
        self.assertEqual(findings[0]["producer_generator"], "B")

    def test_non_bundle_b4_record_is_still_owned(self) -> None:
        # The alias exclusion removes only evidence/b4/BUNDLE/**; B4's own
        # top-level records remain owned, so an edge into one is still judged.
        generators = (
            fa.Generator("A", "evidence/a", (), fa.MECHANICAL, ("x",)),
            fa.Generator("B4", "evidence/b4", (), fa.MECHANICAL, ("x",),
                         copy_aliases=("evidence/b4/BUNDLE/",)),
        )
        consumer = "evidence/a/r.json"
        producer = "evidence/b4/VERIFICATION.json"
        graph = self._single_edge_graph(consumer, producer)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._touch(root, consumer, producer)
            with mock.patch.object(fa, "GENERATORS", generators):
                findings = ic._order_findings(root, graph)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["producer_generator"], "B4")


class ReceiptOvershoot(unittest.TestCase):
    def test_wrong_declared_digest_fails_correct_passes(self) -> None:
        target = b"hello\n"
        good = _sha256(target)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = _evidence_dir(root)
            (evidence / "target.txt").write_bytes(target)
            (evidence / "record.json").write_text(
                json.dumps({"inputs": [
                    {"path": "evidence/target.txt", "sha256": "0" * 64}]}),
                encoding="utf-8")
            bad = ic.check_receipt_overshoot(root)
            (evidence / "record.json").write_text(
                json.dumps({"inputs": [
                    {"path": "evidence/target.txt", "sha256": good}]}),
                encoding="utf-8")
            good_result = ic.check_receipt_overshoot(root)
        self.assertEqual(bad["count"], 1)
        self.assertEqual(bad["findings"][0]["field"], "sha256")
        self.assertEqual(bad["findings"][0]["actual"], good)
        self.assertEqual(good_result["count"], 0)
        self.assertEqual(good_result["status"], "PASS")

    def test_default_does_not_open_artifact(self) -> None:
        # The cheap default must prove it never touches a binary artefact: it
        # patches every ``open`` and asserts no ``artifacts/`` path is opened,
        # while a record/text target in the same record is still verified.
        import builtins
        import io
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = _evidence_dir(root)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            (evidence / "target.txt").write_bytes(b"hi\n")
            (artifacts / "lib.a").write_bytes(b"\x00binary")
            (evidence / "record.json").write_text(
                json.dumps({"inputs": [
                    {"path": "evidence/target.txt", "sha256": "0" * 64},
                    {"path": "artifacts/lib.a", "sha256": "0" * 64}]}),
                encoding="utf-8")
            opened: list[str] = []
            real_open = builtins.open

            def spy(file, *args, **kwargs):
                opened.append(str(file))
                return real_open(file, *args, **kwargs)

            with mock.patch("builtins.open", side_effect=spy), \
                    mock.patch("io.open", side_effect=spy):
                result = ic.check_receipt_overshoot(root)
        self.assertFalse(any("artifacts/" in path for path in opened), opened)
        self.assertEqual(result["deferred_artifacts"], 1)
        self.assertEqual(result["count"], 1)  # the text target is still checked
        self.assertEqual(result["findings"][0]["target"], "evidence/target.txt")

    def test_deep_catches_wrong_binary_digest(self) -> None:
        # A wrong digest over a binary artefact is deferred by default and
        # caught only under --deep: the deferral moves scope, it does not drop
        # the detection.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = _evidence_dir(root)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            (artifacts / "lib.a").write_bytes(b"\x00binary")
            (evidence / "record.json").write_text(
                json.dumps({"inputs": [
                    {"path": "artifacts/lib.a", "sha256": "0" * 64}]}),
                encoding="utf-8")
            default = ic.check_receipt_overshoot(root)
            deep = ic.check_receipt_overshoot(root, deep=True)
        self.assertEqual(default["count"], 0)
        self.assertEqual(default["deferred_artifacts"], 1)
        self.assertEqual(deep["count"], 1)
        self.assertEqual(deep["findings"][0]["target"], "artifacts/lib.a")

    def test_claim_kind_without_observation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bare_root = Path(tmp) / "bare"
            bare_root.mkdir()
            evidence = _evidence_dir(bare_root)
            (evidence / "bare.json").write_text(
                json.dumps({"claim_kind": "constant-time"}), encoding="utf-8")
            bare = ic.check_receipt_overshoot(bare_root)
        with tempfile.TemporaryDirectory() as tmp:
            backed_root = Path(tmp) / "backed"
            backed_root.mkdir()
            evidence = _evidence_dir(backed_root)
            (evidence / "backed.json").write_text(
                json.dumps({"claim_kind": "constant-time",
                            "observed": {"measured": True}}), encoding="utf-8")
            backed = ic.check_receipt_overshoot(backed_root)
        self.assertEqual(bare["count"], 1)
        self.assertEqual(bare["findings"][0]["field"], "claim_kind")
        self.assertEqual(backed["count"], 0)

    def test_bare_claim_verdict_is_not_a_claim_kind(self) -> None:
        # ``claim`` is overloaded: a verdict, a marker, prose or a fixture
        # identity is not a claim *kind* and must not be flagged as unbacked.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = _evidence_dir(root)
            (evidence / "verdict.json").write_text(
                json.dumps({"coverage": {"claim": "ADMITTED",
                                          "covers_population": True}}),
                encoding="utf-8")
            (evidence / "prose.json").write_text(
                json.dumps({"claim": "all spans recompute"}), encoding="utf-8")
            result = ic.check_receipt_overshoot(root)
        self.assertEqual(result["count"], 0)

    def test_claim_kind_backed_by_coordinate_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = _evidence_dir(root)
            (evidence / "audit.json").write_text(
                json.dumps({"claim_kind": "not-contributed", "subject": "x",
                            "expected": "absent", "site": "0x1"}),
                encoding="utf-8")
            result = ic.check_receipt_overshoot(root)
        self.assertEqual(result["count"], 0)


class FreezeTimeMode(unittest.TestCase):
    """A freeze-time consumer/source record is a note on the development chain.

    ``pin_manifest.json``'s ``"freezeTime": true`` generators are emitted per
    release candidate, so a finding whose *consumer/source* record belongs to one
    is ``FREEZE_TIME`` between releases and a finding at release admission.  The
    subject side is unchanged: an ordinary record asserting a stale digest of a
    freeze-time upstream is still a finding.
    """

    def _declare_freeze_time(self, root: Path) -> None:
        tools = _tools_dir(root)
        (tools / "pin_manifest.json").write_text(
            json.dumps({
                "schema": "openssl-rs.generator-pin-manifest/1",
                "freezeTimePolicy": {
                    "policy": "freeze-time/1",
                    "generators": ["A16"],
                },
                "identities": [{
                    "generator": "A16",
                    "record": "evidence/a16",
                    "freezeTime": True,
                }],
            }),
            encoding="utf-8",
        )

    def _stale_cascade(self, root: Path) -> None:
        evidence = _evidence_dir(root)
        (evidence / "upstream.json").write_bytes(b'{"v": 1}\n')
        payload = {"inputs": [
            {"path": "evidence/upstream.json", "sha256": "0" * 64}]}
        for source in ("consumer.json", "a16/consumer.json"):
            path = evidence / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload), encoding="utf-8")

    def _stale_overshoot(self, root: Path) -> None:
        evidence = _evidence_dir(root)
        (evidence / "target.txt").write_bytes(b"hello\n")
        payload = {"inputs": [
            {"path": "evidence/target.txt", "sha256": "0" * 64}]}
        for source in ("record.json", "a16/record.json"):
            path = evidence / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload), encoding="utf-8")

    def test_freeze_time_consumer_is_a_note_in_development_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._declare_freeze_time(root)
            self._stale_cascade(root)
            dev = ic.check_consumer_cascade(root)
            release = ic.check_consumer_cascade(root, release_candidate=True)
        dev_consumers = {f["consumer"] for f in dev["findings"]
                         if f.get("kind") == "cascade"}
        release_consumers = {f["consumer"] for f in release["findings"]
                             if f.get("kind") == "cascade"}
        # The non-freeze-time edge stays a finding in both modes.
        self.assertIn("evidence/consumer.json", dev_consumers)
        self.assertIn("evidence/consumer.json", release_consumers)
        # The freeze-time consumer is a note in development mode only.
        self.assertNotIn("evidence/a16/consumer.json", dev_consumers)
        self.assertEqual(
            [f["consumer"] for f in dev["freeze_time"]],
            ["evidence/a16/consumer.json"],
        )
        self.assertEqual(dev["freeze_time"][0]["classification"], "FREEZE_TIME")
        self.assertEqual(dev["count"], 1)
        self.assertEqual(dev["groups"], {"evidence/upstream.json": 1})
        self.assertIn("evidence/a16/consumer.json", release_consumers)
        self.assertEqual(release["freeze_time"], [])
        self.assertEqual(release["count"], 2)

    def test_freeze_time_source_is_a_note_for_receipt_overshoot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._declare_freeze_time(root)
            self._stale_overshoot(root)
            dev = ic.check_receipt_overshoot(root)
            release = ic.check_receipt_overshoot(
                root, release_candidate=True
            )
        self.assertEqual({f["record"] for f in dev["findings"]},
                         {"evidence/record.json"})
        self.assertEqual([f["record"] for f in dev["freeze_time"]],
                         ["evidence/a16/record.json"])
        self.assertEqual(dev["count"], 1)
        self.assertEqual(
            {f["record"] for f in release["findings"]},
            {"evidence/record.json", "evidence/a16/record.json"},
        )
        self.assertEqual(release["count"], 2)

    def test_freeze_time_finding_is_not_new_in_development_mode(self) -> None:
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._declare_freeze_time(root)
            self._stale_cascade(root)
            # A development baseline omits the freeze-time key; it must still be
            # neither NEW nor STALE on the development chain, and must be a
            # finding (hence NEW) at release admission.
            baseline = ic.build_baseline(ic.run_checks(root))
            self.assertNotIn(
                "evidence/a16/consumer.json -> evidence/upstream.json",
                baseline["consumer_cascade"],
            )
            path = root / "baseline.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                dev = ic.check_baseline(root, path)
            with contextlib.redirect_stdout(io.StringIO()):
                release = ic.check_baseline(
                    root, path, release_candidate=True
                )
        self.assertEqual(dev, 0)
        self.assertEqual(release, 1)


class GraphSnapshot(unittest.TestCase):
    def test_snapshot_roundtrip_preserves_cascade(self) -> None:
        # The gate reuses one graph across two tools; a loaded snapshot must
        # yield exactly the same cascade findings as the freshly built graph.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = _evidence_dir(root)
            upstream = json.dumps({"v": 1}, sort_keys=True).encode("utf-8")
            stale = _sha256(json.dumps({"v": 0}, sort_keys=True).encode("utf-8"))
            (evidence / "upstream.json").write_bytes(upstream)
            (evidence / "consumer.json").write_text(
                json.dumps({"inputs": [
                    {"path": "evidence/upstream.json", "sha256": stale}]}),
                encoding="utf-8")
            real = eg.build_graph(root, collect_claims=True, digest_census=False)
            snap = root / "graph.snapshot.json"
            snap.write_text(json.dumps(eg.graph_snapshot(real)), encoding="utf-8")
            direct = ic.check_consumer_cascade(root, real)
            loaded_graph = eg.graph_from_snapshot(json.loads(snap.read_text()))
            loaded = ic.check_consumer_cascade(root, loaded_graph)
            via_run = ic.run_checks(root, graph_path=snap)
        self.assertEqual({f["key"] for f in direct["findings"]},
                         {f["key"] for f in loaded["findings"]})
        self.assertEqual(direct.get("groups"), loaded.get("groups"))
        self.assertEqual({f["key"] for f in direct["findings"]},
                         {f["key"] for f in via_run[1]["findings"]})


class Baseline(unittest.TestCase):
    def _seed(self, root: Path) -> None:
        tools = _tools_dir(root)
        evidence = _evidence_dir(root)
        (tools / "bad.sh").write_text(
            "cc -Wl,--allow-multiple-definition x.o\n", encoding="utf-8")
        (evidence / "target.txt").write_bytes(b"x")
        (evidence / "record.json").write_text(
            json.dumps({"inputs": [
                {"path": "evidence/target.txt", "sha256": "0" * 64}]}),
            encoding="utf-8")

    def test_roundtrip_accepts_known_and_fails_on_new(self) -> None:
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seed(root)
            baseline = ic.build_baseline(ic.run_checks(root))
            path = root / "baseline.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                known = ic.check_baseline(root, path)
            (_tools_dir(root) / "new.sh").write_text(
                "cc -z muldefs x.o\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                new = ic.check_baseline(root, path)
        self.assertEqual(known, 0)
        self.assertEqual(new, 1)

    def test_foreign_baseline_is_a_refusal(self) -> None:
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seed(root)
            path = root / "baseline.json"
            path.write_text(json.dumps({"schema": "not-this-one"}),
                            encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = ic.check_baseline(root, path)
        self.assertEqual(rc, 2)


class NegativeControl(unittest.TestCase):
    def test_negative_control_passes(self) -> None:
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ic.negative_control(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
