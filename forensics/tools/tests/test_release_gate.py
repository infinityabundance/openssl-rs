#!/usr/bin/env python3
"""Tests for forensics/tools/release_gate.py identity-triage rules (ETP-T9).

Run directly (`python3 forensics/tools/tests/test_release_gate.py`) or with
`python3 -m unittest discover -s forensics/tools/tests -p 'test_*.py'`.

One control per refusal rule this item adds:

  * a current claim whose required evidence is `UNCERTIFIABLE` is refused, and
    the artefact is named;
  * a current claim whose required evidence is `HISTORICAL` is refused under its
    own rule;
  * a derived dependency is the positive control: neither rule fires;
  * a withdrawn claim is already non-current and is not refused again;
  * an absent triage is `RG_TRIAGE_MISSING`, because the gate may not silently
    fall back to the permissive behaviour;
  * a triage bound to another registry is `RG_TRIAGE_STALE`;
  * the committed triage is bound to the committed registry.
"""

from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import release_gate  # noqa: E402


def claim(claim_id: str, path: str, verdict: str = "ESTABLISHED") -> dict:
    return {
        "id": claim_id,
        "verdict": {"state": verdict},
        "evidence": [{"id": "EV-1", "path": path}],
    }


def triage_document(registry_commit: str = "fixture") -> dict:
    return {
        "schema": release_gate.TRIAGE_SCHEMA,
        "registry_recorded_at_commit": registry_commit,
        "counts": {"DERIVED": 1, "DECLARED": 0, "HISTORICAL": 1, "UNCERTIFIABLE": 1, "total": 3},
        "artefacts": [
            {
                "path": "evidence/uncertifiable.json",
                "class": "UNCERTIFIABLE",
                "cause": "U1",
                "cause_name": "multi-commit-no-declaration",
                "reason": "self-test fixture",
            },
            {
                "path": "evidence/historical.json",
                "class": "HISTORICAL",
                "rule": "introduced-at-single-commit",
                "identity": {"commit": "0" * 40},
            },
            {
                "path": "evidence/derived.json",
                "class": "DERIVED",
                "rule": "tracked-input-at-head",
                "identity": {"commit": "0" * 40},
            },
        ],
    }


def index_of(document: dict) -> dict:
    return {item["path"]: item for item in document["artefacts"]}


class TriageClaimRules(unittest.TestCase):
    def setUp(self) -> None:
        self.document = triage_document()
        self.index = index_of(self.document)

    def rules(self, payload: dict, **kwargs) -> list[str]:
        refusals, _ = release_gate.scan_claims(payload, False, self.index)
        return [item.rule for item in refusals]

    def test_uncertifiable_dependency_refused_and_named(self) -> None:
        payload = {"claims": [claim("C-1", "evidence/uncertifiable.json")]}
        refusals, _ = release_gate.scan_claims(payload, False, self.index)
        self.assertIn("RG_CLAIM_UNCERTIFIABLE_EVIDENCE", [item.rule for item in refusals])
        named = [item for item in refusals if item.rule == "RG_CLAIM_UNCERTIFIABLE_EVIDENCE"]
        self.assertEqual(named[0].artefact, "C-1/evidence/uncertifiable.json")
        self.assertIn("multi-commit-no-declaration", named[0].detail)

    def test_historical_dependency_refused_under_its_own_rule(self) -> None:
        payload = {"claims": [claim("C-1", "evidence/historical.json")]}
        refusals, _ = release_gate.scan_claims(payload, False, self.index)
        rules = [item.rule for item in refusals]
        self.assertIn("RG_CLAIM_HISTORICAL_EVIDENCE", rules)
        self.assertNotIn("RG_CLAIM_UNCERTIFIABLE_EVIDENCE", rules)

    def test_derived_dependency_is_not_refused(self) -> None:
        payload = {"claims": [claim("C-1", "evidence/derived.json")]}
        self.assertEqual(self.rules(payload), [])

    def test_partial_claim_is_a_current_assertion(self) -> None:
        payload = {"claims": [claim("C-1", "evidence/uncertifiable.json", verdict="PARTIAL")]}
        self.assertIn("RG_CLAIM_UNCERTIFIABLE_EVIDENCE", self.rules(payload))

    def test_withdrawn_claim_is_not_refused_again(self) -> None:
        payload = {"claims": [claim("C-1", "evidence/uncertifiable.json", verdict="WITHDRAWN")]}
        rules = self.rules(payload)
        self.assertIn("RG_CLAIM_WITHDRAWN", rules)
        self.assertNotIn("RG_CLAIM_UNCERTIFIABLE_EVIDENCE", rules)

    def test_without_a_triage_the_rules_do_not_fire(self) -> None:
        # This is the behaviour the gate item replaces: with no triage index the
        # rules are silent, which is why an absent triage is itself a refusal.
        payload = {"claims": [claim("C-1", "evidence/uncertifiable.json")]}
        refusals, _ = release_gate.scan_claims(payload, False, None)
        self.assertEqual(refusals, [])


class TriageBinding(unittest.TestCase):
    def test_committed_triage_binds_the_committed_registry(self) -> None:
        if not release_gate.IDENTITY_TRIAGE.is_file():
            self.skipTest("identity triage not recorded")
        index, refusals = release_gate.load_triage(
            release_gate.IDENTITY_TRIAGE, release_gate.DEPENDENCY_REGISTRY
        )
        self.assertEqual([item.line() for item in refusals], [])
        self.assertIsNotNone(index)
        self.assertEqual(
            len(index), json.loads(release_gate.IDENTITY_TRIAGE.read_text(encoding="utf-8"))["counts"]["total"]
        )

    def test_missing_triage_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            absent = Path(temporary) / "absent.json"
            _, refusals = release_gate.load_triage(absent, release_gate.DEPENDENCY_REGISTRY)
        self.assertEqual([item.rule for item in refusals], ["RG_TRIAGE_MISSING"])

    def test_stale_triage_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "triage.json"
            path.write_text(json.dumps(triage_document("0" * 40)), encoding="utf-8")
            _, refusals = release_gate.load_triage(path, release_gate.DEPENDENCY_REGISTRY)
        self.assertEqual([item.rule for item in refusals], ["RG_TRIAGE_STALE"])

    def test_unknown_class_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "triage.json"
            document = triage_document()
            document["artefacts"][0]["class"] = "PROBABLY"
            path.write_text(json.dumps(document), encoding="utf-8")
            registry = json.loads(release_gate.DEPENDENCY_REGISTRY.read_text(encoding="utf-8"))
            document["registry_recorded_at_commit"] = registry["recorded_at_commit"]
            path.write_text(json.dumps(document), encoding="utf-8")
            _, refusals = release_gate.load_triage(path, release_gate.DEPENDENCY_REGISTRY)
        self.assertEqual([item.rule for item in refusals], ["RG_TRIAGE_STALE"])


class PackageCandidateControls(unittest.TestCase):
    """F16: gate-5 binds the package's recorded candidate to the gate's."""

    CANDIDATE = "1" * 40
    TREE = "2" * 40
    OTHER = "3" * 40
    OTHER_TREE = "4" * 40
    PASSING = "#!/bin/sh\necho 'RESULT: PASS (1/1 required steps PASS)'\nexit 0\n"

    def package(self, root: Path, commit: str, tree: str) -> Path:
        root.mkdir()
        (root / "MANIFEST.json").write_text(
            json.dumps({
                "schema": "openssl-rs/etp6/package-manifest/1",
                "candidate": {"commit": commit, "tree": tree},
            }),
            encoding="utf-8",
        )
        (root / "verify.sh").write_text(self.PASSING, encoding="utf-8")
        return root

    def test_package_for_another_candidate_is_refused_and_both_are_named(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package = self.package(Path(temporary) / "package", self.OTHER, self.OTHER_TREE)
            results = release_gate.check_package(
                package, self.CANDIDATE, self.TREE
            )
        self.assertEqual([item.rule for item in results.refusals], ["RG_PACKAGE_CANDIDATE_MISMATCH"])
        self.assertIn(self.OTHER, results.refusals[0].detail)
        self.assertIn(self.CANDIDATE, results.refusals[0].detail)

    def test_package_for_another_tree_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package = self.package(Path(temporary) / "package", self.CANDIDATE, self.OTHER_TREE)
            results = release_gate.check_package(
                package, self.CANDIDATE, self.TREE
            )
        self.assertEqual([item.rule for item in results.refusals], ["RG_PACKAGE_CANDIDATE_MISMATCH"])
        self.assertIn(self.OTHER_TREE, results.refusals[0].detail)

    def test_matching_package_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package = self.package(Path(temporary) / "package", self.CANDIDATE, self.TREE)
            results = release_gate.check_package(
                package, self.CANDIDATE, self.TREE
            )
        self.assertEqual(results.refusals, [])
        self.assertTrue(any("matches the gate candidate" in line for line in results.recorded))

    def test_absent_manifest_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package = Path(temporary) / "package"
            package.mkdir()
            (package / "verify.sh").write_text(self.PASSING, encoding="utf-8")
            results = release_gate.check_package(package, self.CANDIDATE, self.TREE)
        self.assertEqual([item.rule for item in results.refusals], ["RG_PACKAGE_MANIFEST_ABSENT"])

    def test_explicit_supersession_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package = self.package(Path(temporary) / "package", self.OTHER, self.OTHER_TREE)
            results = release_gate.check_package(
                package, self.CANDIDATE, self.TREE, supersedes=self.OTHER
            )
        self.assertEqual(results.refusals, [])
        self.assertTrue(any("explicit supersession" in line for line in results.recorded))

    def test_supersession_that_does_not_match_is_still_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package = self.package(Path(temporary) / "package", self.OTHER, self.OTHER_TREE)
            results = release_gate.check_package(
                package, self.CANDIDATE, self.TREE, supersedes=self.CANDIDATE
            )
        self.assertEqual([item.rule for item in results.refusals], ["RG_PACKAGE_CANDIDATE_MISMATCH"])


class AuthorisationRow(unittest.TestCase):
    """A14 joins the gate as one per-refusal row without altering items 1-6."""

    CONTEXT = {
        "scope": ["release:control"],
        "evidenceProducer": "control-only-author",
        "roleIdentities": {"producer": "control-only-author"},
    }

    def assignments(self) -> list[dict]:
        return [
            {"identity": "control-only-release", "party": "P-CONTROL-RELEASE",
             "role": "release_authority", "scope": ["release:control"],
             "grantedAt": "2026-01-01", "evidence": "control-only:release"},
            {"identity": "control-only-adjudicator", "party": "P-CONTROL-ADJ",
             "role": "adjudicator", "scope": ["release:control"],
             "grantedAt": "2026-01-01", "evidence": "control-only:adj"},
            {"identity": "control-only-author", "party": "P-CONTROL-AUTHOR",
             "role": "producer", "scope": ["*"],
             "grantedAt": "2026-01-01", "evidence": "control-only:producer"},
        ]

    def signatures(self) -> list[dict]:
        return [
            {"identity": "control-only-release", "role": "release_authority",
             "scope": ["release:control"], "verified": True},
            {"identity": "control-only-adjudicator", "role": "adjudicator",
             "scope": ["release:control"], "verified": True},
        ]

    def test_refused_authorisation_is_one_refusal_row(self) -> None:
        self.assertTrue(release_gate.AUTHORISATION_RECORD.is_file())
        results = release_gate.check_authorisation(release_gate.ROOT, at="2026-11-24")
        rules = [item.rule for item in results.refusals]
        self.assertEqual(rules, ["RG_AUTHORISATION_REFUSED"])
        self.assertIn("RA_REFUSED_", results.refusals[0].detail)
        self.assertIn("outcome=REFUSED", results.refusals[0].detail)

    def test_authorised_authorisation_is_recorded_not_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "assignments.json").write_text(
                json.dumps({"assignments": self.assignments()}), encoding="utf-8")
            (root / "authorisation.json").write_text(
                json.dumps({"actions": {"release": {
                    "context": self.CONTEXT,
                    "recorded": {"signatures": self.signatures()},
                }}}), encoding="utf-8")
            results = release_gate.check_authorisation(
                release_gate.ROOT,
                authorisations=root / "authorisation.json",
                assignments=root / "assignments.json",
                at="2026-11-24",
            )
        self.assertEqual(results.refusals, [])
        self.assertTrue(any("release authorisation AUTHORISED" in line
                            for line in results.recorded), results.recorded)

    def test_not_run_authorisation_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "assignments.json").write_text(
                json.dumps({"assignments": self.assignments()}), encoding="utf-8")
            (root / "authorisation.json").write_text(
                json.dumps({"actions": {"release": {
                    "context": self.CONTEXT,
                    "recorded": {"signatures": None},
                }}}), encoding="utf-8")
            results = release_gate.check_authorisation(
                release_gate.ROOT,
                authorisations=root / "authorisation.json",
                assignments=root / "assignments.json",
                at="2026-11-24",
            )
        self.assertEqual([item.rule for item in results.refusals],
                         ["RG_AUTHORISATION_REFUSED"])
        self.assertIn("outcome=NOT_RUN", results.refusals[0].detail)

    def test_missing_authorisation_record_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            results = release_gate.check_authorisation(
                release_gate.ROOT,
                authorisations=Path(temporary) / "absent.json",
            )
        self.assertEqual([item.rule for item in results.refusals],
                         ["RG_AUTHORISATION_MISSING"])

    def test_unparseable_authorisation_is_refused(self) -> None:
        results = release_gate.check_authorisation(
            release_gate.ROOT,
            command=[sys.executable, "-c", "print('not json')"],
        )
        self.assertEqual([item.rule for item in results.refusals],
                         ["RG_AUTHORISATION_ERROR"])


class TransparencyRow(unittest.TestCase):
    """B8 joins the gate as one item without altering items 1-9."""

    DIGEST = "a" * 64

    def claims(self, state: str, **extra: object) -> Path:
        block: dict = {"state": state}
        block.update(extra)
        directory = tempfile.mkdtemp(prefix="release-gate-transparency-")
        path = Path(directory) / "claims.json"
        path.write_text(
            json.dumps({
                "claims": [{
                    "id": "B8-GATE-TEST",
                    "authority": {"kind": "repository-policy"},
                    "transparency": block,
                }]
            }),
            encoding="utf-8",
        )
        return path

    def test_publication_claim_is_refused(self) -> None:
        path = self.claims(
            "PUBLISHED",
            profile="public-good-rekor-v2",
            statementDigest=self.DIGEST,
            bundleDigest=self.DIGEST,
            publishedAt="2026-11-24T00:00:00Z",
        )
        results = release_gate.check_transparency(release_gate.ROOT, claims=path)
        self.assertIn("CE_REFUSED_PUBLICATION_CLAIM",
                      [item.rule for item in results.refusals])

    def test_honest_not_admitted_is_recorded_not_refused(self) -> None:
        path = self.claims("NOT_ADMITTED", profile="public-good-rekor-v2")
        results = release_gate.check_transparency(release_gate.ROOT, claims=path)
        self.assertEqual(results.refusals, [])
        self.assertTrue(any("transparency enforcement" in line for line in results.recorded),
                        results.recorded)

    def test_missing_registry_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            results = release_gate.check_transparency(
                release_gate.ROOT, registry=Path(temporary) / "absent.json"
            )
        self.assertIn("CE_REFUSED_PROFILE_ABSENT",
                      [item.rule for item in results.refusals])

    def test_missing_nonclaims_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            results = release_gate.check_transparency(
                release_gate.ROOT, nonclaims=Path(temporary) / "absent.md"
            )
        self.assertIn("CE_REFUSED_NONCLAIMS_ABSENT",
                      [item.rule for item in results.refusals])

    def test_enforcement_regression_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            gate = Path(temporary) / "gate-without-item-10.py"
            gate.write_text(
                Path(release_gate.__file__).read_text(encoding="utf-8").replace(
                    "def check_transparency(", "def transparency_removed("
                ),
                encoding="utf-8",
            )
            results = release_gate.check_transparency(release_gate.ROOT, gate=gate)
        self.assertIn("CE_REFUSED_ENFORCEMENT_REGRESSION",
                      [item.rule for item in results.refusals])


class ThresholdRow(unittest.TestCase):
    """A15 joins the gate as one per-refusal row without altering items 1-7."""

    def test_unmet_threshold_is_one_refusal_row(self) -> None:
        self.assertTrue(release_gate.THRESHOLD_DECLARATIONS.is_file())
        results = release_gate.check_thresholds(release_gate.ROOT, at="2026-11-24")
        rules = [item.rule for item in results.refusals]
        self.assertEqual(rules, ["RG_THRESHOLD_UNMET"])
        self.assertIn("outcome=UNREACHABLE", results.refusals[0].detail)
        self.assertIn("TH_REFUSED_THRESHOLD_UNREACHABLE", results.refusals[0].detail)

    def test_met_threshold_is_recorded_not_refused(self) -> None:
        shim = (
            "import json,sys;"
            "print(json.dumps({'outcome':'MET','codes':[],"
            "'distinctDomains':2,'availableDomains':2,'threshold':{'k':2}}));"
            "sys.exit(0)"
        )
        results = release_gate.check_thresholds(
            release_gate.ROOT, command=[sys.executable, "-c", shim]
        )
        self.assertEqual(results.refusals, [])
        self.assertTrue(any("threshold MET" in line for line in results.recorded),
                        results.recorded)

    def test_missing_threshold_record_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            results = release_gate.check_thresholds(
                release_gate.ROOT,
                declarations=Path(temporary) / "absent.json",
            )
        self.assertEqual([item.rule for item in results.refusals],
                         ["RG_THRESHOLD_MISSING"])

    def test_unparseable_threshold_evaluation_is_refused(self) -> None:
        results = release_gate.check_thresholds(
            release_gate.ROOT,
            command=[sys.executable, "-c", "print('not json')"],
        )
        self.assertEqual([item.rule for item in results.refusals],
                         ["RG_THRESHOLD_ERROR"])


class PolicyRow(unittest.TestCase):
    """A20 joins the gate as one per-refusal row without altering items 1-8."""

    def test_denied_policy_is_one_refusal_row_naming_the_unmet_obligations(self) -> None:
        self.assertTrue(release_gate.POLICY_RECORD.is_file())
        self.assertTrue(release_gate.POLICY_PIN.is_file())
        results = release_gate.check_policy(release_gate.ROOT)
        self.assertEqual([item.rule for item in results.refusals], ["RG_POLICY_DENIED"])
        detail = results.refusals[0].detail
        self.assertIn("decision=DENY", detail)
        self.assertIn("A12.independent-attestation", detail)
        self.assertIn("A17.forward-freeze-closed", detail)

    def test_admitted_policy_is_recorded_not_refused(self) -> None:
        shim = (
            "import json,sys;"
            "print(json.dumps({'decision':'ADMIT','unmet':[],'codes':[],"
            "'obligationCount':1,'requiredCount':1}));"
            "sys.exit(0)"
        )
        results = release_gate.check_policy(
            release_gate.ROOT, command=[sys.executable, "-c", shim]
        )
        self.assertEqual(results.refusals, [])
        self.assertTrue(any("release policy ADMIT" in line for line in results.recorded),
                        results.recorded)

    def test_unparseable_policy_decision_is_refused(self) -> None:
        results = release_gate.check_policy(
            release_gate.ROOT,
            command=[sys.executable, "-c", "print('not json')"],
        )
        self.assertEqual([item.rule for item in results.refusals], ["RG_POLICY_ERROR"])

    def test_missing_policy_record_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            results = release_gate.check_policy(
                release_gate.ROOT, policy=Path(temporary) / "absent.json"
            )
        self.assertEqual([item.rule for item in results.refusals], ["RG_POLICY_MISSING"])


class DocsAdmissionMode(unittest.TestCase):
    """Item 6: the portable default tolerates UNAVAILABLE; admission refuses it.

    ``check_docs`` is driven through its own ``_run`` seam so no real
    ``docs_consistency.py`` invocation, authority tree or artifact is read.
    """

    def _check(self, returncode: int, stdout: str = "", stderr: str = "", **kwargs):
        seen: dict[str, list[str]] = {}

        def fake_run(command, cwd, timeout):
            seen["command"] = list(command)
            return types.SimpleNamespace(
                returncode=returncode, stdout=stdout, stderr=stderr
            )

        with mock.patch.object(release_gate, "_run", side_effect=fake_run):
            result = release_gate.check_docs(release_gate.ROOT, **kwargs)
        return result, seen["command"]

    def test_default_mode_tolerates_unavailable_input(self) -> None:
        result, command = self._check(
            0,
            stdout="[docs-consistency] UNAVAILABLE: authority source absent\n"
                   "[docs-consistency] ok: 30 claim(s) agree (1 input UNAVAILABLE)\n",
        )
        self.assertNotIn("--require-inputs", command)
        self.assertEqual(result.refusals, [])
        self.assertTrue(any("UNAVAILABLE" in line for line in result.recorded),
                        result.recorded)

    def test_admission_mode_threads_require_inputs(self) -> None:
        _, command = self._check(0, stdout="ok\n", require_inputs=True)
        self.assertIn("--require-inputs", command)

    def test_admission_mode_refuses_unavailable_required_input(self) -> None:
        result, _ = self._check(
            1,
            stdout="[docs-consistency] UNAVAILABLE: forensics/authorities/src/... absent\n"
                   "[docs-consistency] FAIL: --require-inputs is set and a required "
                   "build input is absent\n",
            require_inputs=True,
        )
        self.assertTrue(result.refused())
        self.assertEqual({item.rule for item in result.refusals}, {"RG_DOCS"})
        self.assertTrue(any("UNAVAILABLE" in item.detail for item in result.refusals),
                        [item.detail for item in result.refusals])

    def test_admission_mode_passes_when_inputs_are_present(self) -> None:
        result, command = self._check(
            0, stdout="[docs-consistency] ok: 30 claim(s) agree\n", require_inputs=True
        )
        self.assertIn("--require-inputs", command)
        self.assertEqual(result.refusals, [])


class DocsAdmissionFlag(unittest.TestCase):
    """The CLI flag is the switch the release event calls."""

    def test_cli_flag_reaches_evaluate(self) -> None:
        for argv, expected in (([], False), (["--require-docs-inputs"], True)):
            captured: dict[str, bool] = {}

            def fake_evaluate(args):
                captured["flag"] = args.require_docs_inputs
                return release_gate.Results([], [])

            with mock.patch.object(release_gate, "evaluate", side_effect=fake_evaluate):
                code = release_gate.main(argv)
            self.assertEqual(code, release_gate.EXIT_PASS)
            self.assertEqual(captured["flag"], expected)


class FreezeTimeAdmission(unittest.TestCase):
    """Item 6b: a declared freeze-time record must be CURRENT at admission.

    ``check_freeze_time`` is driven with an injected report so no real corpus or
    git history is read.  The positive control and each refusal are separate
    tests, and a failed verification (INCONSISTENT) is refused exactly like a
    moved candidate (FREEZE_TIME): the policy excuses staleness, never a wrong
    digest.
    """

    PREFIXES = ("evidence/a16",)

    @staticmethod
    def _result(path: str, classification: str):
        return types.SimpleNamespace(
            path=path,
            classification=classification,
            reasons=[],
            changed_inputs=["src/lib.rs"] if classification == "FREEZE_TIME" else [],
            differing_inputs=[],
        )

    def test_current_freeze_time_passes(self) -> None:
        report = ([self._result("evidence/a16/INVENTORY.json", "CURRENT")], {})
        result = release_gate.check_freeze_time(
            release_gate.ROOT, report=report, prefixes=self.PREFIXES
        )
        self.assertEqual(result.refusals, [])
        self.assertTrue(any("1 CURRENT" in line for line in result.recorded))

    def test_freeze_time_state_is_refused(self) -> None:
        report = ([self._result("evidence/a16/INVENTORY.json", "FREEZE_TIME")], {})
        result = release_gate.check_freeze_time(
            release_gate.ROOT, report=report, prefixes=self.PREFIXES
        )
        self.assertEqual({r.rule for r in result.refusals}, {release_gate.FREEZE_TIME_RULE})
        self.assertEqual([r.artefact for r in result.refusals], ["evidence/a16/INVENTORY.json"])
        self.assertIn("FREEZE_TIME", result.refusals[0].detail)

    def test_inconsistent_freeze_time_is_refused(self) -> None:
        report = ([self._result("evidence/a16/INVENTORY.json", "INCONSISTENT")], {})
        result = release_gate.check_freeze_time(
            release_gate.ROOT, report=report, prefixes=self.PREFIXES
        )
        self.assertEqual({r.rule for r in result.refusals}, {release_gate.FREEZE_TIME_RULE})
        self.assertIn("INCONSISTENT", result.refusals[0].detail)

    def test_non_freeze_record_drift_does_not_refuse(self) -> None:
        report = (
            [
                self._result("evidence/a16/INVENTORY.json", "CURRENT"),
                self._result("evidence/demo/notes.json", "DRIFTED"),
            ],
            {},
        )
        result = release_gate.check_freeze_time(
            release_gate.ROOT, report=report, prefixes=self.PREFIXES
        )
        self.assertEqual(result.refusals, [])

    def test_declared_record_absent_is_refused(self) -> None:
        result = release_gate.check_freeze_time(
            release_gate.ROOT, report=([], {}), prefixes=self.PREFIXES
        )
        self.assertEqual({r.rule for r in result.refusals}, {release_gate.FREEZE_TIME_RULE})
        self.assertIn("no record", result.refusals[0].detail)

    def test_no_declaration_is_not_enforced(self) -> None:
        result = release_gate.check_freeze_time(
            release_gate.ROOT,
            report=([self._result("evidence/demo/notes.json", "DRIFTED")], {}),
            prefixes=(),
        )
        self.assertEqual(result.refusals, [])
        self.assertTrue(any("none declared" in line for line in result.recorded))


class FreezeTimeFlag(unittest.TestCase):
    """The admission switch reaches evaluate, exactly like --require-docs-inputs."""

    def test_freeze_time_flag_reaches_evaluate(self) -> None:
        for argv, expected in (([], False), (["--require-freeze-time"], True)):
            captured: dict[str, bool] = {}

            def fake_evaluate(args):
                captured["flag"] = args.require_freeze_time
                return release_gate.Results([], [])

            with mock.patch.object(release_gate, "evaluate", side_effect=fake_evaluate):
                code = release_gate.main(argv)
            self.assertEqual(code, release_gate.EXIT_PASS)
            self.assertEqual(captured["flag"], expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
