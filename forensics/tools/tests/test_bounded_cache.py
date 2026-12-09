#!/usr/bin/env python3
"""Controls for the bounded fact cache.

The cache exists so a consumer can memoise a digest, a size or a media-type
name without ever retaining the content those facts describe.  These controls
prove the two guarantees that make that claim meaningful: content bytes are
refused at insertion, and eviction order is deterministic and bounded.

No evidence record is read or written and no Rust build is involved.

Run by name:

    python3 -m unittest forensics.tools.tests.test_bounded_cache -v
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import bounded_cache as bc  # noqa: E402


class Construction(unittest.TestCase):
    def test_bounds_must_be_positive_integers(self) -> None:
        for kwargs in (
            {"max_entries": 0},
            {"max_entries": -1},
            {"max_value_bytes": 0},
            {"scan_depth": 0},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    bc.BoundedCache(**kwargs)

    def test_defaults_are_explicit(self) -> None:
        cache = bc.BoundedCache()
        stats = cache.stats()
        self.assertEqual(stats.max_entries, bc.DEFAULT_MAX_ENTRIES)
        self.assertEqual(stats.max_value_bytes, bc.DEFAULT_MAX_VALUE_BYTES)
        self.assertEqual(stats.entries, 0)
        self.assertEqual(stats.cached_bytes, 0)


class ContentRefusal(unittest.TestCase):
    def setUp(self) -> None:
        self.cache = bc.BoundedCache(max_entries=8)

    def test_bytes_like_values_are_refused_at_top_level(self) -> None:
        for bad in (b"x", bytearray(b"x"), memoryview(b"x")):
            with self.subTest(kind=type(bad).__name__):
                with self.assertRaises(TypeError):
                    self.cache.put("key", bad)
        stats = self.cache.stats()
        self.assertEqual(stats.entries, 0)
        self.assertEqual(stats.insertions, 0)
        self.assertEqual(stats.rejections, 3)

    def test_bytes_hidden_in_a_shallow_container_are_refused(self) -> None:
        for bad in (
            {"payload": b"x"},
            [1, 2, bytearray(b"x")],
            ("ok", memoryview(b"x")),
            {"outer": {"inner": b"x"}},
            [[b"x"]],
        ):
            with self.subTest(value=repr(bad)):
                with self.assertRaises(TypeError):
                    self.cache.put("key", bad)
        self.assertEqual(self.cache.stats().entries, 0)

    def test_bytes_keys_are_refused(self) -> None:
        with self.assertRaises(TypeError):
            self.cache.put(b"key", 1)
        with self.assertRaises(TypeError):
            self.cache.put(("ok", b"key"), 1)
        self.assertEqual(self.cache.stats().entries, 0)

    def test_opaque_objects_are_refused(self) -> None:
        with self.assertRaises(TypeError):
            self.cache.put("key", object())
        self.assertEqual(self.cache.stats().entries, 0)

    def test_an_oversized_value_is_refused_before_mutation(self) -> None:
        cache = bc.BoundedCache(max_entries=8, max_value_bytes=64)
        cache.put("key", "kept")
        with self.assertRaises(ValueError):
            cache.put("key", "x" * 1000)
        # The refused replacement left the previous value intact.
        self.assertEqual(cache.get("key"), "kept")
        self.assertEqual(cache.stats().entries, 1)
        self.assertEqual(cache.stats().rejections, 1)

    def test_an_unhashable_key_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            self.cache.put(["not", "hashable"], 1)
        self.assertEqual(self.cache.stats().entries, 0)


class Eviction(unittest.TestCase):
    def test_eviction_is_oldest_first_and_deterministic(self) -> None:
        cache = bc.BoundedCache(max_entries=3)
        for key in ("a", "b", "c"):
            cache.put(key, key.upper())
        self.assertEqual(
            cache.put("d", "D"),
            ("a",),
        )
        self.assertEqual(list(cache.keys()), ["b", "c", "d"])
        # Replaying the same sequence yields the same order and the same victim.
        replay = bc.BoundedCache(max_entries=3)
        for key in ("a", "b", "c", "d"):
            replay.put(key, key.upper())
        self.assertEqual(list(replay.keys()), list(cache.keys()))

    def test_a_hit_refreshes_recency(self) -> None:
        cache = bc.BoundedCache(max_entries=3)
        for key in ("a", "b", "c"):
            cache.put(key, key.upper())
        self.assertEqual(cache.get("a"), "A")
        self.assertEqual(cache.put("d", "D"), ("b",))
        self.assertEqual(list(cache.keys()), ["c", "a", "d"])

    def test_replacing_a_key_refreshes_it_and_does_not_grow(self) -> None:
        cache = bc.BoundedCache(max_entries=2)
        cache.put("a", 1)
        cache.put("b", 2)
        self.assertEqual(cache.put("a", 10), ())
        self.assertEqual(len(cache), 2)
        self.assertEqual(cache.put("c", 3), ("b",))
        self.assertEqual(list(cache.keys()), ["a", "c"])
        self.assertEqual(cache.stats().insertions, 3)
        self.assertEqual(cache.stats().evictions, 1)

    def test_cached_bytes_track_live_values_only(self) -> None:
        cache = bc.BoundedCache(max_entries=2)
        cache.put("a", (1, 2, 3))
        first = cache.stats().cached_bytes
        self.assertGreater(first, 0)
        cache.put("b", ("four", "five"))
        both = cache.stats().cached_bytes
        self.assertGreater(both, first)
        cache.put("c", 0)  # evicts "a"
        after = cache.stats().cached_bytes
        self.assertLess(after, both)
        self.assertEqual(cache.stats().entries, 2)


class Accounting(unittest.TestCase):
    def test_hits_misses_insertions_and_evictions_are_counted(self) -> None:
        cache = bc.BoundedCache(max_entries=2)
        self.assertIsNone(cache.get("missing"))
        cache.put("a", 1)
        cache.put("b", 2)
        self.assertEqual(cache.get("a"), 1)
        cache.put("c", 3)  # evicts b
        stats = cache.stats()
        self.assertEqual(stats.entries, 2)
        self.assertEqual(stats.hits, 1)
        self.assertEqual(stats.misses, 1)
        self.assertEqual(stats.insertions, 3)
        self.assertEqual(stats.evictions, 1)
        self.assertEqual(stats.rejections, 0)

    def test_clear_empties_entries_and_resets_counters(self) -> None:
        cache = bc.BoundedCache(max_entries=2)
        cache.put("a", 1)
        cache.get("a")
        cache.get("missing")
        cache.clear()
        stats = cache.stats()
        self.assertEqual(
            (stats.entries, stats.hits, stats.misses, stats.insertions,
             stats.evictions, stats.rejections, stats.cached_bytes),
            (0, 0, 0, 0, 0, 0, 0),
        )
        self.assertEqual(list(cache.keys()), [])


if __name__ == "__main__":
    unittest.main()
