#!/usr/bin/env python3
"""bounded_cache.py -- a small LRU cache that cannot retain content bytes.

The A16 producer used to memoise whole evidence blobs, which retained the
~2.28 GB population in memory (AGENTS section 6.1).  Digest-only consumers need
compact facts -- a digest string, a size, a media-type name -- and never the
bytes those facts were computed from.  This module provides that cache as a
reusable primitive so each consumer does not invent its own.

Two bounds are explicit and independent of the population:

``max_entries``
    the number of live entries; the oldest is evicted first (deterministic LRU
    order), so insertion order alone decides which key leaves.
``max_value_bytes``
    an approximate in-memory size bound for one value.  Values that exceed it
    are refused before the cache is mutated.

Content refusal is by construction, not by convention: a value or key that is a
``bytes``, ``bytearray`` or ``memoryview`` is rejected with ``TypeError``.  The
same check descends through dictionaries, lists, tuples, sets and the fields of
simple value objects up to ``scan_depth`` levels, because a fact that nests a
blob is still a retained blob.  A value nested deeper than ``scan_depth`` is not
guaranteed to be inspected; the size bound is the second line of defence, and
neither the cache nor this module may be described as a general object store.

The cache is not thread-safe and is meant for one consumer in one process.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import sys
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Hashable, Iterator

__all__ = [
    "BoundedCache",
    "CacheStats",
    "CONTENT_TYPES",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_VALUE_BYTES",
    "DEFAULT_SCAN_DEPTH",
]

CONTENT_TYPES = (bytes, bytearray, memoryview)

DEFAULT_MAX_ENTRIES = 256
DEFAULT_MAX_VALUE_BYTES = 4096
DEFAULT_SCAN_DEPTH = 4

_SCALAR_TYPES = (str, int, float, bool)


@dataclass(frozen=True)
class CacheStats:
    """A point-in-time snapshot of cache counters and occupancy."""

    entries: int
    max_entries: int
    max_value_bytes: int
    hits: int
    misses: int
    insertions: int
    evictions: int
    rejections: int
    cached_bytes: int


def _children(value: Any) -> Iterator[Any]:
    """Yield the reachable children of a compact value.

    Scalars have none.  Containers expose their members; a simple value object
    exposes its slots or its instance dictionary.  Anything else is not a
    compact fact and is refused rather than silently accepted with an
    unmeasured interior.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield item
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        yield from value
        return
    if value is None or isinstance(value, _SCALAR_TYPES):
        return

    slots = getattr(type(value), "__slots__", ())
    if isinstance(slots, str):
        slots = (slots,)
    seen_slot = False
    for name in slots:
        if hasattr(value, name):
            seen_slot = True
            yield getattr(value, name)
    if seen_slot:
        return

    attributes = getattr(value, "__dict__", None)
    if isinstance(attributes, dict):
        yield from attributes.values()
        return
    raise TypeError(
        f"{type(value).__name__} is not a compact fact; cache a scalar or a "
        "small tuple/dict of scalars instead"
    )


def _inspect(value: Any, depth: int, seen: set[int]) -> int:
    """Return an approximate byte size, refusing content bytes on the way.

    ``depth`` bounds how many container levels are inspected.  ``seen`` breaks
    cycles so a self-referential value cannot recurse forever.
    """
    if isinstance(value, CONTENT_TYPES):
        raise TypeError(
            "a bounded cache must not retain content bytes "
            f"({type(value).__name__}); cache a digest or other compact fact"
        )
    if depth <= 0:
        return 0

    total = sys.getsizeof(value)
    if isinstance(value, (dict, list, tuple, set, frozenset)) or not (
        value is None or isinstance(value, _SCALAR_TYPES)
    ):
        identity = id(value)
        if identity in seen:
            return 0
        seen.add(identity)

    for child in _children(value):
        total += _inspect(child, depth - 1, seen)
    return total


class BoundedCache:
    """An LRU cache for compact facts with explicit entry and value bounds."""

    __slots__ = (
        "_max_entries",
        "_max_value_bytes",
        "_scan_depth",
        "_entries",
        "_sizes",
        "_cached_bytes",
        "_hits",
        "_misses",
        "_insertions",
        "_evictions",
        "_rejections",
    )

    def __init__(
        self,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES,
        scan_depth: int = DEFAULT_SCAN_DEPTH,
    ) -> None:
        for name, value in (
            ("max_entries", max_entries),
            ("max_value_bytes", max_value_bytes),
            ("scan_depth", scan_depth),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        self._max_entries = max_entries
        self._max_value_bytes = max_value_bytes
        self._scan_depth = scan_depth
        self._entries: OrderedDict[Hashable, Any] = OrderedDict()
        self._sizes: dict[Hashable, int] = {}
        self._cached_bytes = 0
        self._reset_counters()

    # -- counters -----------------------------------------------------------

    def _reset_counters(self) -> None:
        self._hits = 0
        self._misses = 0
        self._insertions = 0
        self._evictions = 0
        self._rejections = 0

    def clear(self) -> None:
        """Drop every entry and reset the counters.

        A cleared cache is indistinguishable from a freshly constructed one;
        this is the only method whose accounting survives a reset.
        """
        self._entries.clear()
        self._sizes.clear()
        self._cached_bytes = 0
        self._reset_counters()

    def stats(self) -> CacheStats:
        return CacheStats(
            entries=len(self._entries),
            max_entries=self._max_entries,
            max_value_bytes=self._max_value_bytes,
            hits=self._hits,
            misses=self._misses,
            insertions=self._insertions,
            evictions=self._evictions,
            rejections=self._rejections,
            cached_bytes=self._cached_bytes,
        )

    # -- validation ---------------------------------------------------------

    def _measure_key(self, key: Hashable) -> int:
        size = _inspect(key, self._scan_depth, set())
        if size > self._max_value_bytes:
            raise ValueError(
                f"key measures {size} B, above max_value_bytes="
                f"{self._max_value_bytes}"
            )
        try:
            hash(key)
        except TypeError as error:
            raise TypeError(f"cache key is not hashable: {error}") from error
        return size

    def _measure_value(self, value: Any) -> int:
        size = _inspect(value, self._scan_depth, set())
        if size > self._max_value_bytes:
            raise ValueError(
                f"value measures {size} B, above max_value_bytes="
                f"{self._max_value_bytes}"
            )
        return size

    # -- mapping operations -------------------------------------------------

    def get(self, key: Hashable, default: Any = None) -> Any:
        if key not in self._entries:
            self._misses += 1
            return default
        self._entries.move_to_end(key)
        self._hits += 1
        return self._entries[key]

    def put(self, key: Hashable, value: Any) -> tuple[Hashable, ...]:
        """Insert ``key`` and return the keys evicted, oldest first.

        Validation happens before any mutation, so a refused insertion leaves
        both the entry map and the counters otherwise untouched (except the
        rejection count).  Replacing an existing key refreshes its recency and
        does not grow the cache.
        """
        try:
            self._measure_key(key)
            size = self._measure_value(value)
        except (TypeError, ValueError):
            self._rejections += 1
            raise

        if key in self._entries:
            self._cached_bytes += size - self._sizes[key]
            self._entries[key] = value
            self._sizes[key] = size
            self._entries.move_to_end(key)
        else:
            self._entries[key] = value
            self._sizes[key] = size
            self._cached_bytes += size
            self._insertions += 1

        evicted: list[Hashable] = []
        while len(self._entries) > self._max_entries:
            old_key, _ = self._entries.popitem(last=False)
            self._cached_bytes -= self._sizes.pop(old_key)
            self._evictions += 1
            evicted.append(old_key)
        return tuple(evicted)

    def __contains__(self, key: object) -> bool:
        return key in self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def keys(self) -> Iterator[Hashable]:
        """Iterate keys in least- to most-recently-used order."""
        return iter(self._entries)

    def __iter__(self) -> Iterator[Hashable]:
        return iter(self._entries)

    def __repr__(self) -> str:
        return (
            f"BoundedCache(entries={len(self._entries)}, "
            f"max_entries={self._max_entries}, "
            f"cached_bytes={self._cached_bytes})"
        )
