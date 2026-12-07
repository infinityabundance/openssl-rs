#!/usr/bin/env python3
"""Bounds for the pure census/obligation scans that stalled the determinism job.

Two scans are pure functions of committed inputs, and both used to redo per-item work
that depends only on a coarser key:

* ``ms_census._derived_operation_sets`` rebuilt a file's byte -> line table for *every
  context* in the file (``O(contexts x file-size)``). It dominated
  ``src/ssl/ssl_lib.rs`` (1542 contexts x 607 KB) and made ``ms_seal.py`` silent for
  far longer than the job's no-output watchdog.
* ``ms_obligations._named_dimensions`` re-ran the keyword regex over the same contract
  text from inside a per-dimension comprehension, and the sensitivity control
  re-derives the whole plane several times.

Each test pins the *bounded* behaviour: the work now depends on the coarse key (distinct
files / distinct texts), not on the number of sites that reference it. The fixtures are
synthetic and in-memory, and the module runs in well under two seconds.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import ms_census as census  # noqa: E402
import ms_obligations as obligations  # noqa: E402


class LineStartPerFileTest(unittest.TestCase):
    """Two contexts in one file must scan its line table once, not twice."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.rel = "src/synthetic.rs"
        (self.root / "src").mkdir()
        self.src = b"unsafe { a(); }\nunsafe { b(); }\n"
        (self.root / self.rel).write_bytes(self.src)

        first_end = self.src.index(b"\n")
        second_start = first_end + 1
        second_end = self.src.index(b"\n", second_start)
        self.body = {
            "unsafe_contexts": [
                {"context_id": "uc-1", "file": self.rel,
                 "span": [0, first_end], "kind": "UNSAFE_BLOCK"},
                {"context_id": "uc-2", "file": self.rel,
                 "span": [second_start, second_end], "kind": "UNSAFE_BLOCK"},
            ]
        }

        # Redirect the module's root and isolate its derivation cache.
        self._old_root = census.REPO_ROOT
        census.REPO_ROOT = self.root
        self.addCleanup(setattr, census, "REPO_ROOT", self._old_root)
        self._old_cache = dict(census._DERIVED_OPS_CACHE)
        census._DERIVED_OPS_CACHE.clear()
        self.addCleanup(self._restore_cache)

    def _restore_cache(self) -> None:
        census._DERIVED_OPS_CACHE.clear()
        census._DERIVED_OPS_CACHE.update(self._old_cache)

    def test_one_line_scan_per_file(self) -> None:
        calls: list[int] = []
        original = census._byte_line_starts

        def counting(raw: bytes) -> list[int]:
            calls.append(len(raw))
            return original(raw)

        census._byte_line_starts = counting
        self.addCleanup(setattr, census, "_byte_line_starts", original)

        derived = census._derived_operation_sets(self.body)

        # Two contexts, one file: the table is built once, not once per context.
        self.assertEqual(len(calls), 1)
        self.assertEqual(set(derived), {"uc-1", "uc-2"})

        # The cached table must not change the derivation: compare to a direct scan of
        # each context's own span with the same (single) table.
        starts = original(self.src)
        expected: dict[str, set[tuple]] = {}
        for ctx in self.body["unsafe_contexts"]:
            bs, be = ctx["span"]
            ops = census._context_operations(
                ctx["file"], self.src, bs, be, [], ctx["kind"], starts)
            expected[ctx["context_id"]] = {(k, s, e) for k, s, e, _ln, _col in ops}
        self.assertEqual(derived, expected)


class NamedDimensionsMemoTest(unittest.TestCase):
    """Re-asking for the same contract text must not re-run the keyword regex."""

    def setUp(self) -> None:
        self._old_named_by = obligations._named_by
        obligations._NAMED_DIMENSIONS_CACHE.clear()
        self.addCleanup(self._restore)

    def _restore(self) -> None:
        obligations._named_by = self._old_named_by
        obligations._NAMED_DIMENSIONS_CACHE.clear()

    def test_repeated_text_hits_cache(self) -> None:
        calls: list[str] = []
        original = obligations._named_by

        def counting(dimension: str, text: str):
            calls.append(dimension)
            return original(dimension, text)

        obligations._named_by = counting
        text = "SAFETY: p is live and non-null; the caller must honour the lifetime."

        first = obligations._named_dimensions(text)
        after_first = len(calls)
        second = obligations._named_dimensions(text)

        self.assertGreater(after_first, 0)
        self.assertIs(first, second)
        # The second call is a cache hit: no further dimension probes.
        self.assertEqual(len(calls), after_first)

    def test_derive_scales_with_texts_not_requirement_slots(self) -> None:
        # One STATED context, two sites: the keyword index runs once, not once per
        # required dimension per site (the old comprehension recomputed it inside the loop).
        census_body = {
            "unsafe_contexts": [{
                "context_id": "uc-a", "kind": "UNSAFE_BLOCK", "file": "src/synthetic.rs",
                "span": [0, 10], "safety_contract": "SAFETY: p is live and non-null.",
                "contract_state": "STATED", "site_ids": ["us-a", "us-b"],
            }],
            "sites": [
                {"site_id": "us-a", "context_id": "uc-a", "file": "src/synthetic.rs",
                 "operation_kind": "RAW_POINTER_DEREFERENCE"},
                {"site_id": "us-b", "context_id": "uc-a", "file": "src/synthetic.rs",
                 "operation_kind": "RAW_POINTER_WRITE"},
            ],
        }
        calls: list[str] = []
        original = obligations._named_by

        def counting(dimension: str, text: str):
            calls.append(dimension)
            return original(dimension, text)

        obligations._named_by = counting
        obligations.derive(census_body)

        # One distinct text: the index runs a bounded number of times, independent of the
        # site count and of how many dimensions each site requires.
        self.assertGreater(len(calls), 0)
        self.assertLessEqual(len(calls), len(obligations.DIMENSIONS) * 8)


if __name__ == "__main__":
    unittest.main()
