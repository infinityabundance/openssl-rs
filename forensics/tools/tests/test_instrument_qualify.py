#!/usr/bin/env python3
"""Negative controls for the instrument-qualification checker itself.

The register claims that it fails closed. These tests mutate a copy of the
committed register and require a named refusal for each mutation, so the
checker cannot quietly accept a stale version, a missing instrument, a control
that no longer fires, or a recorded control whose bound evidence changed.

Run inside the court:

    python3 forensics/tools/tests/test_instrument_qualify.py
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
REPO_ROOT = TOOLS.parents[1]
QUALIFY = TOOLS / "instrument_qualify.py"
REGISTRY = REPO_ROOT / "evidence" / "etp3" / "instruments.json"

sys.path.insert(0, str(TOOLS))
import instrument_qualify as iq  # noqa: E402


def load_registry() -> dict:
    return json.loads(REGISTRY.read_text(encoding="utf-8"))


class RegistryMutationControls(unittest.TestCase):
    """A mutated register must be refused, with the mutation named."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="etp3-test-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, document, name: str = "instruments.json") -> Path:
        path = self.dir / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def narrow(self, document, ident: str) -> dict:
        """Restrict a copy of the register to the instrument under test.

        A mutation control must be decided by the instrument it mutates, not
        by an unrelated instrument whose installed tool differs in this venue
        (for example perf).  The control still runs and still asserts the exact
        refusal; only the unrelated instruments are removed.
        """
        narrowed = copy.deepcopy(document)
        narrowed["instruments"] = [e for e in narrowed["instruments"]
                                   if e["id"] == ident]
        self.assertTrue(narrowed["instruments"], f"instrument {ident} not present")
        return narrowed

    def run_validate(self, document, extra: list[str] | None = None,
                     ident: str | None = None):
        if ident is not None:
            document = self.narrow(document, ident)
        path = self.write(document)
        return subprocess.run(
            [sys.executable, str(QUALIFY), "validate", "--registry", str(path),
             "--repo-root", str(REPO_ROOT), *(extra or [])],
            capture_output=True, text=True, timeout=300,
        )

    def instrument(self, document, ident):
        for entry in document["instruments"]:
            if entry["id"] == ident:
                return entry
        raise AssertionError(f"instrument {ident} not present in the register")

    def assert_refused(self, result, code: str) -> None:
        self.assertNotEqual(result.returncode, 0,
                            f"checker accepted a mutated register:\n{result.stdout}")
        self.assertIn(code, result.stderr,
                      f"expected {code} in stderr, got:\n{result.stderr}")

    def test_absent_tool_is_reported_not_run(self) -> None:
        """An instrument whose tool is not installed is NOT_RUN, not a failure.

        The register must still validate (exit 0): an environment gap is not a
        qualification failure, and it must be recorded by name rather than
        presenting as a bare rc=127 refusal that hides every later control.
        """
        result = self.run_validate(load_registry(), ident="binsec-checkct")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REGISTER ok", result.stdout)
        if shutil.which("binsec") is None:
            self.assertIn("NOT_RUN  binsec-checkct", result.stdout)
            self.assertIn("'binsec' absent", result.stdout)
        else:
            self.assertIn("- binsec-checkct: version", result.stdout)
            self.assertNotIn("NOT_RUN  binsec-checkct", result.stdout)

    def test_present_but_failing_version_probe_is_not_not_run(self) -> None:
        """A tool that is present but fails its probe stays a failure.

        This is the distinction the NOT_RUN path must not swallow: the command
        runs and prints the recorded identity, then exits nonzero.  The tool is
        present, so this is IQ_VERSION_NONZERO, never NOT_RUN.
        """
        document = load_registry()
        version = self.instrument(document, "binsec-checkct")["version_validation"]
        version.pop("accept_nonzero_exit", None)
        version["command"] = (
            "printf '%s\\n' 'Binsec version 0.11.3'; exit 3"
        )
        result = self.run_validate(document, ident="binsec-checkct")
        self.assert_refused(result, "IQ_VERSION_NONZERO")
        self.assertNotIn("NOT_RUN", result.stderr)

    def test_committed_register_validates(self) -> None:
        result = subprocess.run(
            [sys.executable, str(QUALIFY), "validate",
             "--repo-root", str(REPO_ROOT)],
            capture_output=True, text=True, timeout=300,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REGISTER ok", result.stdout)

    def test_stale_version_is_refused(self) -> None:
        document = load_registry()
        self.instrument(document, "binary-branch-audit")["version_validation"]["observed"] = \
            "objdump from a different decade"
        self.assert_refused(self.run_validate(document, ident="binary-branch-audit"),
                            "IQ_VERSION_MISMATCH")

    def _nonzero_probe(self, document) -> dict:
        version = self.instrument(document, "binary-branch-audit")["version_validation"]
        version["command"] = (
            "printf '%s\\n' 'GNU objdump (GNU Binutils for Debian) 2.40'; exit 7"
        )
        return version

    def test_undeclared_nonzero_version_probe_is_refused(self) -> None:
        document = load_registry()
        self._nonzero_probe(document)
        self.assert_refused(self.run_validate(document, ident="binary-branch-audit"),
                            "IQ_VERSION_NONZERO")

    def test_declared_justified_nonzero_version_probe_passes(self) -> None:
        document = load_registry()
        version = self._nonzero_probe(document)
        version["accept_nonzero_exit"] = True
        version["nonzero_exit_justification"] = (
            "control: this probe prints its version and then exits nonzero"
        )
        result = self.run_validate(document, ident="binary-branch-audit")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REGISTER ok", result.stdout)

    def test_declared_nonzero_probe_without_justification_is_refused(self) -> None:
        document = load_registry()
        version = self._nonzero_probe(document)
        version["accept_nonzero_exit"] = True
        version["nonzero_exit_justification"] = ""
        self.assert_refused(self.run_validate(document, ident="binary-branch-audit"),
                            "IQ_VERSION_JUSTIFICATION")

    def test_missing_instrument_path_is_refused(self) -> None:
        document = load_registry()
        self.instrument(document, "dudect")["paths"] = ["courts/phase18/timing/absent.c"]
        self.assert_refused(self.run_validate(document, ident="dudect"), "IQ_PATH_MISSING")

    def test_unknown_control_is_refused(self) -> None:
        document = load_registry()
        self.instrument(document, "alloc-probe")["sensitivity_control"]["control_id"] = \
            "a-control-that-does-not-exist"
        self.assert_refused(self.run_validate(document, ident="alloc-probe"),
                            "IQ_CONTROL_UNKNOWN")

    def test_recorded_binding_change_is_refused(self) -> None:
        document = load_registry()
        self.instrument(document, "timecop-supercop")["sensitivity_control"]["binding"]["sha256"] = \
            "0" * 64
        self.assert_refused(self.run_validate(document, ident="timecop-supercop"),
                            "IQ_RECORD_STALE")

    def test_recorded_assertion_absence_is_refused(self) -> None:
        document = load_registry()
        control = self.instrument(document, "tsc-smi-fallbacks")["sensitivity_control"]
        control["assertions"] = ["a-string-that-is-not-in-the-bound-runner"]
        self.assert_refused(self.run_validate(document, ident="tsc-smi-fallbacks"),
                            "IQ_RECORD_STALE")

    def test_prerequisite_change_is_refused(self) -> None:
        document = load_registry()
        self.instrument(document, "dudect")["sensitivity_control"]["prerequisite"]["sha256"] = \
            "0" * 64
        self.assert_refused(self.run_validate(document, ident="dudect"),
                            "IQ_CONTROL_PREREQUISITE")

    def test_disclaimer_must_name_the_limit(self) -> None:
        document = load_registry()
        document["disclaimer"] = "everything here is proved"
        self.assert_refused(self.run_validate(document), "IQ_DISCLAIMER")

    def test_pmu_venue_must_match_the_venue(self) -> None:
        document = load_registry()
        document["venue"]["pmu_present"] = True
        self.assert_refused(self.run_validate(document), "IQ_VENUE")

    def test_recorded_control_may_not_claim_pass(self) -> None:
        document = load_registry()
        self.instrument(document, "timecop-supercop")["sensitivity_control"]["status"] = "PASS"
        self.assert_refused(self.run_validate(document, ident="timecop-supercop"),
                            "IQ_CONTROL_STATUS")

    def test_duplicate_json_key_is_refused(self) -> None:
        text = REGISTRY.read_text(encoding="utf-8")
        duplicate = text.replace('"schema":', '"disclaimer": "x", "schema":', 1)
        path = self.dir / "duplicate.json"
        path.write_text(duplicate, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(QUALIFY), "validate", "--registry", str(path),
             "--repo-root", str(REPO_ROOT)],
            capture_output=True, text=True, timeout=300,
        )
        self.assert_refused(result, "IQ_JSON_DUPLICATE_KEY")

    def test_stale_case_table_is_refused(self) -> None:
        document = load_registry()
        control = self.instrument(document, "binary-branch-audit")["sensitivity_control"]
        control["observed"]["cases"][0]["exit"] = 7
        path = self.write(self.narrow(document, "binary-branch-audit"))
        result = subprocess.run(
            [sys.executable, str(QUALIFY), "check", "--registry", str(path),
             "--repo-root", str(REPO_ROOT), "--only", "binary-branch-audit"],
            capture_output=True, text=True, timeout=600,
        )
        self.assert_refused(result, "CONTROL_STALE")


class ControlFailureControls(unittest.TestCase):
    """A control that does not fire must stop the check, not be ignored."""

    def test_a_control_that_does_not_fire_is_refused(self) -> None:
        document = load_registry()
        entry = next(e for e in document["instruments"] if e["id"] == "alloc-probe")
        entry["sensitivity_control"]["observed"]["cases"] = [
            {"name": "the probe counts every allocation entry point it interposes", "exit": 0},
            {"name": "the forced-failure path fails exactly the requested allocation", "exit": 0},
        ]
        stub = iq.ControlResult("alloc-probe-control")
        stub.cases = [
            iq.Case("the probe counts every allocation entry point it interposes",
                    1, (0,), False, "simulated instrument failure"),
            iq.Case("the forced-failure path fails exactly the requested allocation",
                    1, (0,), False, "simulated instrument failure"),
        ]
        original = iq.CONTROLS["alloc-probe-control"]
        iq.CONTROLS["alloc-probe-control"] = lambda _tmp: stub
        try:
            with self.assertRaises(iq.Refusal) as caught:
                iq.check_against_controls([entry])
        finally:
            iq.CONTROLS["alloc-probe-control"] = original
        self.assertEqual(caught.exception.code, "IQ_CONTROL_FAILED")
        self.assertIn("CONTROL_FAILED alloc-probe", caught.exception.message)


if __name__ == "__main__":
    unittest.main(verbosity=2)
