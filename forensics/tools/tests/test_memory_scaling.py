#!/usr/bin/env python3
"""Scaling court for the streamed evidence path.

The question is not "does 1,000 members fit" but "does the peak *grow* with the
population".  A bounded path processes a member, keeps a compact fact and
releases the content, so 100x the members may mean 100x the bytes processed but
must not mean 100x the live peak.

Three synthetic populations (10, 100 and 1,000 members, 64 KiB each) are run
through ``evidence_stream.hash_stream`` and ``bounded_cache.BoundedCache``.
``tracemalloc`` measures the Python-level peak; bytes processed and elapsed time
are recorded so the measured peak can be read against the work done.  The
members are generated per iteration and never retained as a corpus.

Run by name:

    python3 -m unittest forensics.tools.tests.test_memory_scaling -v
"""

from __future__ import annotations

import hashlib
import sys
import time
import tracemalloc
import unittest
from pathlib import Path
from typing import Iterator

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import bounded_cache as bc  # noqa: E402
import evidence_stream as es  # noqa: E402

MIB = 1024 * 1024
MEMBER_SIZE = 64 * 1024
MEMBER_CHUNK = 64 * 1024
CACHE_ENTRIES = 32
CACHE_VALUE_BYTES = 512
POPULATIONS = (10, 100, 1000)
CONSERVATIVE_PEAK = 4 * MIB


def member_bytes(index: int, size: int = MEMBER_SIZE) -> bytes:
    """A deterministic JSON member of exactly ``size`` bytes."""
    head = b'{"index":' + str(index).encode("ascii") + b',"payload":"'
    tail = b'"}'
    filler = b"a" * (size - len(head) - len(tail))
    return head + filler + tail


def member_stream(
    index: int, size: int = MEMBER_SIZE, chunk: int = MEMBER_CHUNK
) -> Iterator[bytes]:
    data = member_bytes(index, size)
    for start in range(0, len(data), chunk):
        yield data[start : start + chunk]


def measure(count: int) -> tuple[int, int, float, bc.CacheStats]:
    """Process ``count`` members; return peak, bytes, elapsed and cache stats."""
    cache = bc.BoundedCache(
        max_entries=CACHE_ENTRIES, max_value_bytes=CACHE_VALUE_BYTES
    )
    processed = 0
    tracemalloc.start()
    started = time.perf_counter()
    try:
        for index in range(count):
            facts = es.hash_stream(member_stream(index))
            cache.put(
                (f"member-{index:04d}",),
                (facts.digest, facts.size, facts.media_type),
            )
            processed += facts.size
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        elapsed = time.perf_counter() - started
        tracemalloc.stop()
    return peak, processed, elapsed, cache.stats()


class MemberFacts(unittest.TestCase):
    def test_one_member_matches_hashlib_and_is_json(self) -> None:
        payload = member_bytes(0)
        facts = es.hash_stream(member_stream(0))
        self.assertEqual(facts.size, MEMBER_SIZE)
        self.assertEqual(facts.digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(facts.media_type, es.MEDIA_JSON)

    def test_a_value_object_without_content_can_be_cached(self) -> None:
        facts = es.hash_stream(member_stream(7))
        cache = bc.BoundedCache(max_entries=4)
        cache.put("facts", facts)
        self.assertIs(cache.get("facts"), facts)
        self.assertEqual(cache.stats().entries, 1)


class Scaling(unittest.TestCase):
    def test_peak_is_flat_and_bounded_across_populations(self) -> None:
        results = {count: measure(count) for count in POPULATIONS}
        peaks = {}
        for count, (peak, processed, elapsed, stats) in results.items():
            peaks[count] = peak
            print(
                f"scaling: members={count} peak={peak} B "
                f"bytes={processed} elapsed={elapsed:.3f}s "
                f"entries={stats.entries} evictions={stats.evictions}"
            )
            self.assertEqual(processed, count * MEMBER_SIZE)
            self.assertEqual(stats.insertions, count)
            self.assertEqual(stats.entries, min(count, CACHE_ENTRIES))
            self.assertEqual(stats.evictions, max(0, count - CACHE_ENTRIES))
            self.assertLessEqual(
                stats.cached_bytes, CACHE_ENTRIES * CACHE_VALUE_BYTES
            )

        smallest = peaks[POPULATIONS[0]]
        largest = peaks[POPULATIONS[-1]]
        self.assertLess(largest, CONSERVATIVE_PEAK, f"peaks {peaks}")
        # 100x the population must not mean 100x the live peak.
        self.assertLess(largest, smallest + 2 * MIB, f"peaks {peaks}")

    def test_the_measured_work_is_non_trivial(self) -> None:
        # The flat-peak assertion would be vacuous if no bytes were processed.
        _peak, processed, elapsed, _stats = measure(POPULATIONS[-1])
        self.assertEqual(processed, POPULATIONS[-1] * MEMBER_SIZE)
        self.assertGreater(elapsed, 0.0)


if __name__ == "__main__":
    unittest.main()
