#!/usr/bin/env python3
"""Synthetic suite for ``evidence_inconsistency.classify``.

Each bucket is exercised with a hand-built fact set; no git repository and no
evidence record is read.  The negative controls are:

* an unknown cause is ``UNCLASSIFIED``, never ``CURRENT``;
* structural defects are decided before content defects, and content defects
  before lineage, so one record cannot be reported under two buckets.

Run by name:

    python3 -m unittest forensics.tools.tests.test_evidence_inconsistency -v
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import evidence_inconsistency as ei  # noqa: E402

OBS = "1" * 40
HEAD = "2" * 40
OLD = "a" * 64
NEW = "b" * 64
OTHER = "c" * 64


def facts(
    *,
    observed_at=OBS,
    resolvable=True,
    ancestor=False,
    inputs=(),
    conflicts=(),
    self_referential=False,
) -> ei.InconsistencyFacts:
    return ei.InconsistencyFacts(
        record_path="evidence/demo/RECORD.json",
        observed_at=observed_at,
        observed_resolvable=resolvable,
        observed_is_ancestor=ancestor,
        inputs=tuple(inputs),
        input_conflicts=tuple(conflicts),
        self_referential=self_referential,
    )


def item(path, recorded, at_observed, at_head, relation=None) -> ei.InputObservation:
    return ei.InputObservation(path, recorded, at_observed, at_head, relation)


class ClassifyBucketTests(unittest.TestCase):
    def test_malformed_missing_observation(self) -> None:
        self.assertEqual(
            ei.classify(facts(observed_at=None)), ei.MALFORMED
        )

    def test_malformed_unresolvable_observation(self) -> None:
        self.assertEqual(
            ei.classify(facts(resolvable=False)), ei.MALFORMED
        )

    def test_output_in_inputs(self) -> None:
        self.assertEqual(
            ei.classify(
                facts(
                    self_referential=True,
                    inputs=(item("evidence/demo/RECORD.json", NEW, None, NEW),),
                )
            ),
            ei.OUTPUT_IN_INPUTS,
        )

    def test_nested_history_flattening(self) -> None:
        self.assertEqual(
            ei.classify(
                facts(
                    conflicts=("evidence/a16/INVENTORY.json",),
                    inputs=(
                        item("evidence/a16/INVENTORY.json", OLD, OLD, OLD),
                        item("evidence/a16/INVENTORY.json", NEW, NEW, NEW),
                    ),
                )
            ),
            ei.NESTED_HISTORY,
        )

    def test_alias_path_when_nothing_resolves(self) -> None:
        self.assertEqual(
            ei.classify(
                facts(
                    inputs=(
                        item("members/a19/binding.json", OLD, None, None),
                        item("/work/court/lib/libcrypto.so.3", NEW, None, None),
                    )
                )
            ),
            ei.ALIAS_PATH,
        )

    def test_producer_pinned_base_input_added_later(self) -> None:
        # absent at the observed commit, present at HEAD: the producer hashed a
        # later tree while declaring an older base.
        self.assertEqual(
            ei.classify(
                facts(
                    inputs=(
                        item("forensics/tools/new.py", NEW, None, NEW),
                    )
                )
            ),
            ei.PRODUCER_PINNED_BASE,
        )

    def test_producer_pinned_base_recorded_head_content(self) -> None:
        # present at the observed commit but the recorded digest is HEAD's.
        self.assertEqual(
            ei.classify(
                facts(
                    ancestor=True,
                    inputs=(item("tools/x.py", NEW, OLD, NEW),),
                )
            ),
            ei.PRODUCER_PINNED_BASE,
        )

    def test_producer_pinned_base_recorded_descendant_commit(self) -> None:
        self.assertEqual(
            ei.classify(
                facts(
                    ancestor=True,
                    inputs=(
                        item(
                            "tools/x.py",
                            NEW,
                            OLD,
                            OTHER,
                            relation=ei.MATCH_DESCENDANT,
                        ),
                    ),
                )
            ),
            ei.PRODUCER_PINNED_BASE,
        )

    def test_digest_stale_recorded_older_commit(self) -> None:
        self.assertEqual(
            ei.classify(
                facts(
                    ancestor=True,
                    inputs=(
                        item(
                            "tools/x.py",
                            OLD,
                            NEW,
                            OTHER,
                            relation=ei.MATCH_ANCESTOR,
                        ),
                    ),
                )
            ),
            ei.DIGEST_STALE,
        )

    def test_digest_uncommitted(self) -> None:
        self.assertEqual(
            ei.classify(
                facts(
                    ancestor=True,
                    inputs=(item("README.md", OTHER, OLD, NEW),),
                )
            ),
            ei.DIGEST_UNCOMMITTED,
        )

    def test_history_divergence(self) -> None:
        # Inputs are consistent at the observed commit; only lineage differs.
        self.assertEqual(
            ei.classify(
                facts(
                    ancestor=False,
                    inputs=(item("tools/x.py", OLD, OLD, NEW),),
                )
            ),
            ei.HISTORY_DIVERGENCE,
        )

    def test_consistent_and_ancestor_is_unclassified_not_current(self) -> None:
        result = ei.classify(
            facts(ancestor=True, inputs=(item("tools/x.py", OLD, OLD, OLD),))
        )
        self.assertEqual(result, ei.UNCLASSIFIED)
        self.assertNotEqual(result, "CURRENT")

    def test_empty_facts_is_unclassified_not_current(self) -> None:
        result = ei.classify(facts(ancestor=True))
        self.assertEqual(result, ei.UNCLASSIFIED)
        self.assertNotEqual(result, "CURRENT")

    def test_bucket_names_are_distinct(self) -> None:
        # A duplicated constant would make two buckets indistinguishable in a
        # receipt even though every rule fired.
        self.assertEqual(len(ei.BUCKETS), len(set(ei.BUCKETS)))
        self.assertNotIn("CURRENT", ei.BUCKETS)


if __name__ == "__main__":
    unittest.main()
