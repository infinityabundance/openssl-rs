#!/usr/bin/env python3
"""Controls for `forensics/tools/quarantine.py`.

The quarantine mechanism exists to let a required check pass when *only*
pre-existing, exactly-identified failures reproduce, without weakening the
check for anything else. That claim is only worth anything if the mechanism can
refuse. This file proves the five cases the review named:

  1. all green passes;
  2. exactly one quarantined failure passes and names its entry;
  3. the same item with a changed signature blocks;
  4. a brand-new failure blocks;
  5. a stale (no-longer-reproducing) entry blocks.

It also proves the anti-rot controls that make the list trustworthy: the
committed manifest binds every entry to a pre-existence record with the same
signature at an ancestor commit, refuses blanket/regex signatures, refuses a
pre-existence hash that disagrees with the entry, and does not quarantine the
two failures the repository attributes to this campaign's own changes.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TOOLS))

import quarantine as q  # noqa: E402


def _entry(entry_id: str, item: str, digest: str = "a" * 64) -> q.Entry:
    return q.Entry(
        id=entry_id,
        gate_item=item,
        owner="a stratum custodian",
        pre_existence={"commit": "0" * 40},
        signature="problems: one exact assertion",
        signature_sha256=digest,
        summary="a summary",
        exit_condition="the court passes",
        review_date="2026-12-15",
    )


def _failure(item: str, digest: str, text: str = "problems: x") -> q.Failure:
    return q.Failure(gate_item=item, signature_sha256=digest, signature=text)


class ClassifierControls(unittest.TestCase):
    """The five cases, each as the observed outcome of `classify`."""

    def test_1_green_passes(self) -> None:
        result = q.classify([], [], set(), complete=True)
        self.assertTrue(result.ok, "an all-green run with no debt must pass")
        self.assertEqual(result.allowed, [])

    def test_2_exactly_quarantined_passes(self) -> None:
        entry = _entry("q-exact", "run_courts/phase9/RT-EXACT")
        result = q.classify(
            [entry], [_failure(entry.gate_item, entry.signature_sha256)],
            {entry.gate_item}, complete=True,
        )
        self.assertTrue(result.ok)
        self.assertEqual([e.id for _, e in result.allowed], ["q-exact"])
        self.assertEqual(result.blocking, [])
        self.assertEqual(result.stale, [])

    def test_3_changed_signature_blocks(self) -> None:
        entry = _entry("q-changed", "run_courts/phase9/RT-CHANGED")
        result = q.classify(
            [entry], [_failure(entry.gate_item, "b" * 64),],
            {entry.gate_item}, complete=True,
        )
        self.assertFalse(result.ok, "a different failure for a quarantined item must block")
        self.assertEqual(len(result.blocking), 1)
        self.assertEqual(len(result.stale), 1, "the original failure no longer reproduces")

    def test_4_brand_new_failure_blocks(self) -> None:
        entry = _entry("q-known", "run_courts/phase9/RT-KNOWN")
        result = q.classify(
            [entry],
            [_failure(entry.gate_item, entry.signature_sha256),
             _failure("run_courts/phase9/RT-NEW", "c" * 64)],
            {entry.gate_item, "run_courts/phase9/RT-NEW"}, complete=True,
        )
        self.assertFalse(result.ok)
        self.assertEqual([f.gate_item for f in result.blocking], ["run_courts/phase9/RT-NEW"])
        self.assertEqual(len(result.allowed), 1, "the known failure is still tolerated")

    def test_5_stale_entry_blocks(self) -> None:
        entry = _entry("q-stale", "run_courts/phase9/RT-STALE")
        result = q.classify([entry], [], {entry.gate_item}, complete=True)
        self.assertFalse(result.ok, "an entry whose failure no longer reproduces must block")
        self.assertEqual([e.id for e in result.stale], ["q-stale"])

    def test_subset_run_does_not_call_unexercised_entry_stale(self) -> None:
        entry = _entry("q-subset", "run_courts/phase9/RT-SUBSET")
        result = q.classify([entry], [], set(), complete=False)
        self.assertTrue(result.ok)
        self.assertEqual([e.id for e in result.skipped], ["q-subset"])

    def test_complete_run_treats_unexercised_entry_as_an_omission(self) -> None:
        entry = _entry("q-omitted", "run_courts/phase9/RT-OMITTED")
        result = q.classify([entry], [], set(), complete=True)
        self.assertFalse(result.ok, "an omission is not a pass (Article 4)")
        self.assertEqual([e.id for e in result.not_exercised], ["q-omitted"])


class ManifestControls(unittest.TestCase):
    """The manifest cannot be a blanket waiver, and its evidence is bound."""

    def test_committed_manifest_loads_and_is_non_empty(self) -> None:
        manifest = q.Manifest.load()
        self.assertGreaterEqual(len(manifest.entries), 1)
        self.assertEqual(manifest.body["schema"], "openssl-rs/ci-quarantine/v1")

    def _write(self, entries: list[dict]) -> Path:
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        with handle:
            json.dump({"schema": "openssl-rs/ci-quarantine/v1", "entries": entries}, handle)
        return Path(handle.name)

    def _valid_entry(self) -> dict:
        digest = "a" * 64
        return {
            "id": "q-fixture",
            "gate_item": "run_courts/phase9/RT-FIXTURE",
            "owner": "owner",
            "pre_existence": {
                "commit": "0" * 40, "date": "2026-12-01",
                "artifact": "artifacts/phase9/COURTS.json", "court": "RT-FIXTURE",
                "verdict": "fail", "signature_sha256": digest,
            },
            "signature": "problems: one exact assertion",
            "signature_sha256": digest,
            "summary": "summary",
            "exit_condition": "the court passes",
            "review_date": "2026-12-15",
        }

    def test_blanket_signature_is_refused(self) -> None:
        entry = self._valid_entry()
        entry["signature"] = "*"
        with self.assertRaises(q.ManifestError):
            q.Manifest.load(self._write([entry]))

    def test_regex_signature_is_refused(self) -> None:
        entry = self._valid_entry()
        entry["signature"] = "re:any failure in phase 24"
        with self.assertRaises(q.ManifestError):
            q.Manifest.load(self._write([entry]))

    def test_pre_existence_hash_must_equal_the_entry_signature(self) -> None:
        entry = self._valid_entry()
        entry["pre_existence"]["signature_sha256"] = "b" * 64
        with self.assertRaises(q.ManifestError):
            q.Manifest.load(self._write([entry]))

    def test_each_entry_is_bound_to_its_pre_existence_record(self) -> None:
        manifest = q.Manifest.load()
        for entry in manifest.entries:
            pre = entry.pre_existence
            doc = json.loads(
                subprocess.check_output(
                    ["git", "show", f"{pre['commit']}:{pre['artifact']}"], cwd=ROOT, text=True
                )
            )
            body = doc.get("body", doc)
            row = next(c for c in body["courts"] if c["court"] == pre["court"])
            self.assertEqual(str(row.get("verdict")), "fail")
            self.assertEqual(
                q.signature_digest(row), entry.signature_sha256,
                f"{entry.id}: the pre-existence record does not carry this signature",
            )

    def test_pre_existence_baseline_is_an_ancestor_of_head(self) -> None:
        manifest = q.Manifest.load()
        commit = manifest.body["pre_existence_baseline"]["commit"]
        subprocess.check_call(
            ["git", "merge-base", "--is-ancestor", commit, "HEAD"], cwd=ROOT
        )

    def test_each_entry_still_matches_the_current_committed_record(self) -> None:
        manifest = q.Manifest.load()
        for entry in manifest.entries:
            phase = entry.gate_item.split("/")[1].removeprefix("phase")
            doc = json.loads(
                (ROOT / "artifacts" / f"phase{phase}" / "COURTS.json").read_text(encoding="utf-8")
            )
            body = doc.get("body", doc)
            court = entry.gate_item.split("/")[-1]
            row = next(c for c in body["courts"] if c["court"] == court)
            self.assertEqual(
                q.signature_digest(row), entry.signature_sha256,
                f"{entry.id}: the entry is stale against the committed record",
            )

    def test_campaign_attributed_failures_are_not_quarantined(self) -> None:
        manifest = q.Manifest.load()
        items = {entry.gate_item for entry in manifest.entries}
        # 25f62f92d records these as genuine consequences of this campaign's own
        # changes, so they are not pre-existing debt and must keep blocking.
        self.assertNotIn("run_courts/phase6/RT-LIBCTX", items)
        self.assertNotIn("run_courts/phase18/HOSTILE-BOUNDARY-REGISTER", items)


if __name__ == "__main__":
    unittest.main()
