#!/usr/bin/env python3
"""Court candidate freshness: measured identity, measured fields, and legacy records.

The downstream corpus driver now stamps a *measured* identity -- `candidate =
"sha256:<digest>"` plus `candidate_libcrypto_sha256`, `candidate_source_commit`,
`candidate_prefix` and `candidate_identity_source` -- while the two courts that
consume its records (`RT-DOWNSTREAM-CORPUS` and `RT-SUBSTITUTION-WITNESS`) used
to compare `candidate` only against the `Cargo.toml` version string. These
controls pin the replacement contract:

* a measured `sha256:` label is current iff it names the libcrypto digest the
  court measures for the candidate distribution under test;
* both measured fields (digest *and* source commit) matching is also current --
  both, never either alone;
* a legacy plain version-string record still behaves exactly as before;
* a wrong digest, a right commit with a wrong digest, and a measured identity
  with no digest all refuse, and the message names the field that failed.

The real downstream builds need the court container; they are not run here.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
ROOT = TOOLS.parents[1]
sys.path.insert(0, str(TOOLS))

import atlas_common  # noqa: E402
import phase17_courts  # noqa: E402
import phase20_courts  # noqa: E402

DIGEST = "a" * 64
WRONG_DIGEST = "c" * 64
COMMIT = "b" * 40
WRONG_COMMIT = "d" * 40
VERSION = "9.9.9"

PROGRAMS = list(phase17_courts.DOWNSTREAM_PROGRAMS)


def _scratch(prefix: str) -> Path:
    return Path(tempfile.mkdtemp(dir="/var/tmp", prefix=prefix))


def _record(program: str = "curl", **overrides: object) -> dict:
    rec = {
        "program": program,
        "version": "1.0.0",
        "source_url": "https://example.invalid/source.tar.gz",
        "source_sha256": "0" * 64,
        "candidate": f"sha256:{DIGEST}",
        "candidate_libcrypto_sha256": DIGEST,
        "candidate_source_commit": COMMIT,
        "candidate_prefix": "/work/artifacts/phase2/install",
        "candidate_identity_source": "git-head",
        "authority": "openssl-rt-3.6.4-r2",
        "build": {"ok": True},
        "link": {"ok": True},
        "start": {"ok": True},
        "functional": {"ok": True, "detail": "ok"},
        "concurrency": {"ok": 1, "total": 1},
        "known_residuals": [],
        "historical_failures": [],
    }
    rec.update(overrides)
    return rec


class FreshnessRule(unittest.TestCase):
    """`candidate_record_is_current`: the three accept paths and the refusals."""

    def current(self, record: dict, *, digest: str | None = DIGEST,
                commit: str | None = COMMIT) -> tuple[bool, str]:
        return atlas_common.candidate_record_is_current(
            record, version=VERSION, digest=digest, commit=commit)

    def test_measured_label_matching_digest_is_current(self) -> None:
        ok, why = self.current({"candidate": f"sha256:{DIGEST}"})
        self.assertTrue(ok, why)

    def test_measured_label_different_digest_is_stale(self) -> None:
        ok, why = self.current({"candidate": f"sha256:{WRONG_DIGEST}"})
        self.assertFalse(ok)
        self.assertIn("candidate", why)

    def test_right_commit_wrong_digest_is_stale(self) -> None:
        ok, why = self.current({
            "candidate": f"sha256:{WRONG_DIGEST}",
            "candidate_libcrypto_sha256": WRONG_DIGEST,
            "candidate_source_commit": COMMIT,
        })
        self.assertFalse(ok)
        self.assertIn("candidate_libcrypto_sha256", why)
        self.assertNotIn("candidate_source_commit", why)

    def test_both_measured_fields_matching_is_current(self) -> None:
        ok, why = self.current({
            "candidate": f"sha256:{WRONG_DIGEST}",
            "candidate_libcrypto_sha256": DIGEST,
            "candidate_source_commit": COMMIT,
        })
        self.assertTrue(ok, why)

    def test_wrong_commit_alone_is_stale(self) -> None:
        ok, why = self.current({
            "candidate": f"sha256:{DIGEST}",
            "candidate_libcrypto_sha256": DIGEST,
            "candidate_source_commit": WRONG_COMMIT,
        })
        self.assertTrue(ok)  # path 1 still holds on the digest
        ok, why = self.current({
            "candidate": f"sha256:{WRONG_DIGEST}",
            "candidate_libcrypto_sha256": DIGEST,
            "candidate_source_commit": WRONG_COMMIT,
        })
        self.assertFalse(ok)
        self.assertIn("candidate_source_commit", why)

    def test_measured_identity_without_digest_is_stale(self) -> None:
        ok, why = self.current({
            "candidate": VERSION,
            "candidate_source_commit": COMMIT,
        })
        self.assertFalse(ok)
        self.assertIn("candidate_libcrypto_sha256", why)

    def test_measured_label_without_a_readable_current_dso_is_stale(self) -> None:
        ok, why = self.current(
            {"candidate": f"sha256:{DIGEST}"}, digest=None, commit=COMMIT)
        self.assertFalse(ok)
        self.assertIn("could not read", why)

    def test_legacy_version_matching_is_current(self) -> None:
        ok, why = self.current({"candidate": VERSION})
        self.assertTrue(ok, why)

    def test_legacy_version_mismatch_is_stale(self) -> None:
        ok, why = self.current({"candidate": "0.0.0"})
        self.assertFalse(ok)
        self.assertIn("candidate", why)


class MeasuredIdentityRead(unittest.TestCase):
    """The court measures the DSO at the prefix it is testing, not a literal."""

    def setUp(self) -> None:
        self.tmp = _scratch("court-identity-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.prefix = self.tmp / "install"
        (self.prefix / "lib").mkdir(parents=True)

    def test_digest_comes_from_the_prefix_libcrypto(self) -> None:
        payload = b"fixture libcrypto pair\n"
        (self.prefix / "lib" / "libcrypto.so.3").write_bytes(payload)
        with mock.patch.object(atlas_common, "git_head", return_value=COMMIT):
            identity = atlas_common.measured_candidate_identity(self.prefix)
        self.assertEqual(identity["digest"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(identity["commit"], COMMIT)

    def test_missing_libcrypto_is_an_unmeasured_digest(self) -> None:
        with mock.patch.object(atlas_common, "git_head", return_value=COMMIT):
            identity = atlas_common.measured_candidate_identity(self.prefix)
        self.assertIsNone(identity["digest"])


class CorpusCourtFreshness(unittest.TestCase):
    """`RT-DOWNSTREAM-CORPUS` end to end over a scratch corpus."""

    def setUp(self) -> None:
        self.tmp = _scratch("corpus-court-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "repo"
        self.corpus = self.tmp / "downstream-corpus.json"
        for patch in (
            mock.patch.object(phase17_courts, "REPO_ROOT", self.root),
            mock.patch.object(phase17_courts, "DOWNSTREAM_CORPUS", self.corpus),
            mock.patch.object(
                phase17_courts, "measured_candidate_identity",
                return_value={"digest": DIGEST, "commit": COMMIT}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def court(self, records: list[dict]) -> dict:
        for rec in records:
            per = (self.root / "courts" / "phase17" / "downstream"
                   / rec["program"] / "result.json")
            per.parent.mkdir(parents=True, exist_ok=True)
            per.write_text(json.dumps(rec), encoding="utf-8")
        self.corpus.write_text(json.dumps({"programs": records}), encoding="utf-8")
        return phase17_courts.corpus_court("RT-DOWNSTREAM-CORPUS")

    def records(self) -> list[dict]:
        return [_record(p) for p in PROGRAMS]

    def test_measured_corpus_matching_the_current_pair_passes(self) -> None:
        result = self.court(self.records())
        self.assertEqual(result["verdict"], "pass", result["problems"])

    def test_measured_corpus_with_a_different_digest_refuses(self) -> None:
        records = [_record(p, candidate=f"sha256:{WRONG_DIGEST}",
                           candidate_libcrypto_sha256=WRONG_DIGEST) for p in PROGRAMS]
        result = self.court(records)
        self.assertEqual(result["verdict"], "fail")
        self.assertTrue(any("stale record" in p and "candidate" in p
                            for p in result["problems"]), result["problems"])

    def test_right_commit_wrong_digest_refuses(self) -> None:
        records = [_record(p, candidate=f"sha256:{WRONG_DIGEST}",
                           candidate_libcrypto_sha256=WRONG_DIGEST,
                           candidate_source_commit=COMMIT) for p in PROGRAMS]
        result = self.court(records)
        self.assertEqual(result["verdict"], "fail")
        self.assertTrue(any("candidate_libcrypto_sha256" in p
                            for p in result["problems"]), result["problems"])

    def test_measured_identity_without_digest_refuses(self) -> None:
        records = []
        for p in PROGRAMS:
            rec = _record(p, candidate=phase17_courts.gen_frf_courts.CANDIDATE_VERSION)
            del rec["candidate_libcrypto_sha256"]
            records.append(rec)
        result = self.court(records)
        self.assertEqual(result["verdict"], "fail")
        self.assertTrue(any("candidate_libcrypto_sha256" in p
                            for p in result["problems"]), result["problems"])

    def test_legacy_version_record_behaves_as_before(self) -> None:
        version = phase17_courts.gen_frf_courts.CANDIDATE_VERSION
        # A legacy record carries a plain version string and none of the measured fields.
        legacy = []
        for p in PROGRAMS:
            rec = _record(p, candidate=version)
            for field in ("candidate_libcrypto_sha256", "candidate_source_commit",
                          "candidate_prefix", "candidate_identity_source"):
                rec.pop(field, None)
            legacy.append(rec)
        current = self.court(legacy)
        self.assertEqual(current["verdict"], "pass", current["problems"])

        stale = []
        for p in PROGRAMS:
            rec = _record(p, candidate="0.0.0")
            for field in ("candidate_libcrypto_sha256", "candidate_source_commit",
                          "candidate_prefix", "candidate_identity_source"):
                rec.pop(field, None)
            stale.append(rec)
        result = self.court(stale)
        self.assertEqual(result["verdict"], "fail")
        self.assertTrue(any("current version" in p for p in result["problems"]),
                        result["problems"])


class WitnessCourtFreshness(unittest.TestCase):
    """`RT-SUBSTITUTION-WITNESS`'s derivation and its sensitivity control."""

    def abi_records(self, target: str = "") -> dict:
        substitution = {
            "verdict": "pass", "authority_run_exit": 0,
            "candidate_run_exit": 0, "substitution_took_effect": True,
        }
        if target:
            substitution["dynamic_closure_under_substitution"] = [
                f"libssl.so.3 => {target}/lib/libssl.so.3 (0x<load-addr>)",
                f"libcrypto.so.3 => {target}/lib/libcrypto.so.3 (0x<load-addr>)",
            ]
        return {
            "ABI-SUBSTITUTION": substitution,
            "ABI-LOAD": {
                "verdict": "pass",
                "libraries": {"libcrypto": {"verdict": "pass", "exit": 0,
                                            "output": []}},
            },
            "ABI-LINK": {"verdict": "pass", "detail": {"exit": 0, "output": []}},
        }

    def evidence(self, records: list[dict] | None = None,
                 abi: dict | None = None) -> dict:
        records = records if records is not None else [_record(p) for p in PROGRAMS]
        return {
            "candidate": VERSION,
            "candidate_digest": DIGEST,
            "candidate_commit": COMMIT,
            "install": "artifacts/phase2/install",
            "corpus": {"present": True, "programs": records},
            "per_program": {p: r for p, r in zip(PROGRAMS, records)},
            "phase2": {"present": True, "registry": {},
                       "courts": abi if abi is not None else self.abi_records()},
        }

    def witness(self, ev: dict, program: str = "curl") -> dict:
        derived = phase20_courts.derive_witnesses(ev)
        return next(w for w in derived["witnesses"] if w["witness"] == program)

    def test_measured_witness_matching_the_current_pair_is_current(self) -> None:
        self.assertTrue(self.witness(self.evidence())["current"])

    def test_measured_witness_with_a_different_digest_is_stale(self) -> None:
        records = [_record(p, candidate=f"sha256:{WRONG_DIGEST}",
                           candidate_libcrypto_sha256=WRONG_DIGEST) for p in PROGRAMS]
        row = self.witness(self.evidence(records))
        self.assertFalse(row["current"])
        self.assertIn("stale", row["currency"])

    def test_right_commit_wrong_digest_is_stale(self) -> None:
        records = [_record(p, candidate=f"sha256:{WRONG_DIGEST}",
                           candidate_libcrypto_sha256=WRONG_DIGEST,
                           candidate_source_commit=COMMIT) for p in PROGRAMS]
        row = self.witness(self.evidence(records))
        self.assertFalse(row["current"])
        self.assertIn("candidate_libcrypto_sha256", row["currency"])

    def test_measured_identity_without_digest_is_stale(self) -> None:
        records = []
        for p in PROGRAMS:
            rec = _record(p, candidate=VERSION)
            del rec["candidate_libcrypto_sha256"]
            records.append(rec)
        row = self.witness(self.evidence(records))
        self.assertFalse(row["current"])
        self.assertIn("candidate_libcrypto_sha256", row["currency"])

    def test_legacy_version_record_behaves_as_before(self) -> None:
        records = []
        for p in PROGRAMS:
            rec = _record(p, candidate=VERSION)
            for field in ("candidate_libcrypto_sha256", "candidate_source_commit",
                          "candidate_prefix", "candidate_identity_source"):
                rec.pop(field, None)
            records.append(rec)
        self.assertTrue(self.witness(self.evidence(records))["current"])

    def test_control_still_detects_a_stale_measured_witness(self) -> None:
        control = phase20_courts.witnesses_sensitivity_control(self.evidence())
        self.assertTrue(control["baseline_holds"], control)
        self.assertTrue(control["caught_stale"], control)
        self.assertTrue(control["caught_nonfunctional"], control)
        self.assertTrue(control["caught_abi_fail"], control)
        self.assertTrue(control["honest"], control)

    def test_measured_corpus_prefix_differing_from_the_witness_target_is_a_finding(
            self) -> None:
        # A corpus that records a *measured* prefix still joins to that prefix: an ABI witness whose
        # recorded target names a different install must remain a finding, not be accepted.
        records = [_record(p, candidate_prefix="/work/artifacts/install-other")
                   for p in PROGRAMS]
        ev = self.evidence(records, abi=self.abi_records("/work/artifacts/phase2/install"))
        derived = phase20_courts.derive_witnesses(ev)
        abi = next(w for w in derived["witnesses"] if w["witness"] == "ABI-SUBSTITUTION")
        self.assertFalse(abi["current"])
        self.assertIn("stale", abi["currency"])
        self.assertTrue(any("ABI-SUBSTITUTION" in f and "targets" in f
                            for f in derived["findings"]), derived["findings"])

    def test_legacy_corpus_without_a_prefix_uses_the_documented_constant(self) -> None:
        # A legacy corpus records no `candidate_prefix`; the documented constant is the pair it is
        # taken to have measured, and the witness says so rather than silently passing.
        records = []
        for p in PROGRAMS:
            rec = _record(p, candidate=VERSION)
            for field in ("candidate_libcrypto_sha256", "candidate_source_commit",
                          "candidate_prefix", "candidate_identity_source"):
                rec.pop(field, None)
            records.append(rec)
        ev = self.evidence(
            records, abi=self.abi_records("/work/artifacts/phase2/install"))
        derived = phase20_courts.derive_witnesses(ev)
        abi = next(w for w in derived["witnesses"] if w["witness"] == "ABI-SUBSTITUTION")
        self.assertTrue(abi["current"])
        self.assertIn("legacy", abi["currency"])
        self.assertIn("artifacts/phase2/install", abi["currency"])
        self.assertFalse(any("ABI-SUBSTITUTION" in f for f in derived["findings"]),
                         derived["findings"])

    def test_measured_corpus_binds_the_measured_prefix(self) -> None:
        # A measured corpus binds the prefix it records, so an ABI witness that ran against that
        # same prefix is current with no hardcoded-path assumption.
        measured = "/work/artifacts/install-2ec587d7-adc238f3"
        records = [_record(p, candidate_prefix=measured) for p in PROGRAMS]
        ev = self.evidence(records, abi=self.abi_records(measured))
        derived = phase20_courts.derive_witnesses(ev)
        abi = next(w for w in derived["witnesses"] if w["witness"] == "ABI-SUBSTITUTION")
        self.assertTrue(abi["current"])
        self.assertIn("artifacts/install-2ec587d7-adc238f3", abi["currency"])
        self.assertNotIn("legacy", abi["currency"])


if __name__ == "__main__":
    unittest.main()
