#!/usr/bin/env python3
"""Focused controls for the A19 ``ETP0-CLM-032`` successor-digest pin.

The producer binds each real correction to the exact claim *object* it
supersedes, by whole-object digest, not by the digest of the file that carries
it.  The ``new_sha`` expectation was advanced from ``bac28d0a...`` to
``f03d038a...`` when commit ``a53d4bb1e`` changed one leaf of the live claim
object (``evidence[1].sha256`` for ``EV-04``) without changing its structure or
the canonicalisation.  Only the stale pointer moved.

These controls assert that the pin is the whole-object digest of the live
object, that it is not the file digest, and that the producer's guard still
refuses a pin which does not name the live bytes.  They never write under
``evidence/``.

Run by name:

    python3 -m unittest forensics.tools.tests.test_a19_pin -v
"""

from __future__ import annotations

import hashlib
import importlib.util
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PRODUCER = REPO / "evidence/a19/build_evidence.py"
CLAIMS = REPO / "evidence/etp/claims.json"

# The live successor pin recorded in evidence/a19/build_evidence.py.  The
# predecessor pin is read from the producer rather than restated here: a literal
# copy would make this file cite a superseded digest and become a spurious
# VALID propagation dependent.
LIVE_PIN = "7bf5ed3471a5ed019fd1d6b2cf0b5eef9e232a18939501a02975c1371f60ba55"


def load_builder():
    spec = importlib.util.spec_from_file_location("a19_builder_pin", PRODUCER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def claim_spec(builder):
    return next(s for s in builder.CLAIM_SPECS if s["id"] == "ETP0-CLM-032")


class SuccessorPin(unittest.TestCase):
    def test_pin_is_the_live_whole_object_digest(self) -> None:
        builder = load_builder()
        _, new = builder.load_claim_objects()
        self.assertEqual(claim_spec(builder)["new_sha"], LIVE_PIN)
        self.assertEqual(builder.cr.value_digest(new["ETP0-CLM-032"]), LIVE_PIN)

    def test_pin_is_not_the_file_digest(self) -> None:
        # The binding is the object, not the file that carries it.  A file digest
        # is shared by every claim in the document and would make the relation
        # meaningless (see load_claim_objects' docstring).
        builder = load_builder()
        file_sha = hashlib.sha256(CLAIMS.read_bytes()).hexdigest()
        self.assertNotEqual(claim_spec(builder)["new_sha"], file_sha)

    def test_the_history_pin_still_names_the_original(self) -> None:
        builder = load_builder()
        old, _ = builder.load_claim_objects()
        predecessor = claim_spec(builder)["old_sha"]
        self.assertEqual(builder.cr.value_digest(old["ETP0-CLM-032"]), predecessor)
        self.assertNotEqual(predecessor, LIVE_PIN)

    def test_the_guard_accepts_the_live_object(self) -> None:
        builder = load_builder()
        # real_specs() raises SystemExit if either pinned digest is stale.
        specs = builder.real_specs()
        self.assertTrue(specs)
        self.assertTrue(
            any(spec.get("subject") == "ETP0-CLM-032/verdict" for spec in specs)
        )

    def test_the_guard_refuses_a_mismatched_pin(self) -> None:
        builder = load_builder()
        spec = claim_spec(builder)
        original = spec["new_sha"]
        try:
            spec["new_sha"] = "0" * 64
            with self.assertRaises(SystemExit) as caught:
                builder.real_specs()
            self.assertIn("ETP0-CLM-032", str(caught.exception))
            self.assertIn("digest changed", str(caught.exception))
        finally:
            spec["new_sha"] = original


if __name__ == "__main__":
    unittest.main()
