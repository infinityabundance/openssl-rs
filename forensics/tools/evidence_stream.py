#!/usr/bin/env python3
"""evidence_stream.py -- one-pass stream facts, and canonical record hashing.

Two operations that consumers currently implement by materialising evidence:

``hash_stream(stream)``
    consume a byte stream once and return ``(sha256, size, media_type)`` without
    retaining the stream.  Media type is classified from the same pass:
    ``application/json``, ``application/json+bom``, the Sigstore bundle prefix
    (matched across chunk boundaries) or ``application/octet-stream``.

``canonical_json_digest(source)``
    hash one JSON record over its canonical serialisation.  Parsing is *not*
    reimplemented: :func:`harden.loads` supplies the strict reader and
    :func:`record_identity.canonical_record_digest` supplies the canonical form,
    so a duplicate key, a BOM, trailing data, a non-finite number or a
    non-canonical integer is refused with exactly the same ``harden.Refusal``
    code as the existing callers.  A path is read one record at a time, parsed,
    hashed, and released; the corpus is never loaded.

Neither function writes evidence, touches the repository or depends on a git
child.  ``hash_stream`` does not close a file-like stream it is given.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import harden  # noqa: E402
import record_identity  # noqa: E402
import sigstore_bundle  # noqa: E402

__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "MEDIA_JSON",
    "MEDIA_JSON_BOM",
    "MEDIA_OCTET_STREAM",
    "MEDIA_SIGSTORE_BUNDLE",
    "StreamFacts",
    "canonical_json_digest",
    "hash_stream",
]

DEFAULT_CHUNK_SIZE = 256 * 1024

MEDIA_JSON = "application/json"
MEDIA_JSON_BOM = "application/json+bom"
MEDIA_SIGSTORE_BUNDLE = sigstore_bundle.SIGSTORE_BUNDLE_PREFIX
MEDIA_OCTET_STREAM = "application/octet-stream"

BUNDLE_NEEDLE = MEDIA_SIGSTORE_BUNDLE.encode("ascii")
_BOM = b"\xef\xbb\xbf"
_WHITESPACE = frozenset(b" \t\r\n")
_JSON_OPENERS = frozenset((ord("{"), ord("[")))


@dataclass(frozen=True)
class StreamFacts:
    """What one pass over a stream can prove: digest, size and media type."""

    digest: str
    size: int
    media_type: str


def _iter_chunks(stream: Any, chunk_size: int) -> Iterator[bytes]:
    """Yield bounded chunks from a file-like object, bytes or an iterable.

    A file-like object is read ``chunk_size`` bytes at a time.  Bytes are
    sliced rather than copied.  An iterable is consumed as given; the caller
    decides its chunk boundaries, which is what lets a test place a needle
    across a boundary exactly.
    """
    if isinstance(stream, (bytes, bytearray, memoryview)):
        view = memoryview(stream)
        for start in range(0, len(view), chunk_size):
            yield view[start : start + chunk_size]
        return

    read = getattr(stream, "read", None)
    if callable(read):
        while True:
            chunk = read(chunk_size)
            if not chunk:
                break
            yield chunk
        return

    for chunk in stream:
        yield chunk


class _MediaClassifier:
    """Classify media from one pass, retaining only a needle-sized tail.

    The Sigstore prefix is searched anywhere in the stream (the authority's
    inventory uses the same containment test), with ``len(needle) - 1`` bytes of
    overlap so a prefix split across chunks is still found.  JSON detection
    looks at the first non-whitespace content byte after an optional UTF-8 BOM;
    it is a classification, not a parse, and claims nothing about validity.
    """

    __slots__ = (
        "_needle",
        "_tail",
        "_bom_buffer",
        "_bom_decided",
        "_bom",
        "_first",
        "bundle_found",
    )

    def __init__(self, needle: bytes = BUNDLE_NEEDLE) -> None:
        self._needle = needle
        self._tail = b""
        self._bom_buffer = b""
        self._bom_decided = False
        self._bom = False
        self._first: int | None = None
        self.bundle_found = False

    def _feed_bundle(self, chunk: bytes) -> None:
        if self.bundle_found or not self._needle:
            return
        if self._needle in chunk:
            self.bundle_found = True
            self._tail = b""
            return
        overlap = len(self._needle) - 1
        if not overlap:
            return
        if self._tail and self._needle in self._tail + chunk[:overlap]:
            self.bundle_found = True
            self._tail = b""
            return
        # Keep the last ``overlap`` bytes of the stream without copying the
        # whole chunk: when the chunk is at least that long it already holds
        # them; otherwise the previous tail plus this short chunk does.
        if len(chunk) >= overlap:
            self._tail = chunk[-overlap:]
        else:
            self._tail = (self._tail + chunk)[-overlap:]

    def _scan_lead(self, data: bytes) -> None:
        if self._first is not None:
            return
        for byte in data:
            if byte not in _WHITESPACE:
                self._first = byte
                return

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._feed_bundle(chunk)

        if self._bom_decided:
            if self._first is None:
                self._scan_lead(chunk)
            return

        needed = len(_BOM) - len(self._bom_buffer)
        taken = chunk[:needed]
        self._bom_buffer += taken
        consumed = len(taken)
        if len(self._bom_buffer) < len(_BOM):
            return
        self._bom = self._bom_buffer == _BOM
        self._bom_decided = True
        if not self._bom and self._first is None:
            self._scan_lead(self._bom_buffer)
        if self._first is None:
            self._scan_lead(chunk[consumed:])

    def finish(self) -> str:
        if not self._bom_decided:
            # Fewer than three bytes in total; a BOM cannot be complete.
            self._bom = False
            self._bom_decided = True
            if self._first is None:
                self._scan_lead(self._bom_buffer)
        if self.bundle_found:
            return MEDIA_SIGSTORE_BUNDLE
        if self._first in _JSON_OPENERS:
            return MEDIA_JSON_BOM if self._bom else MEDIA_JSON
        return MEDIA_OCTET_STREAM


def hash_stream(
    stream: Any, chunk_size: int = DEFAULT_CHUNK_SIZE
) -> StreamFacts:
    """Return digest, size and media type from one bounded pass.

    ``stream`` may be a binary file-like object, ``bytes``, ``bytearray``,
    ``memoryview`` or an iterable of byte chunks.  The stream is consumed once
    and not retained: only a SHA-256 state, a length counter and a
    needle-sized tail remain live.  A file-like stream is left open.
    """
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool):
        raise TypeError("chunk_size must be an integer")
    if chunk_size < 1:
        raise ValueError("chunk_size must be at least 1")

    digest = hashlib.sha256()
    size = 0
    classifier = _MediaClassifier()
    for chunk in _iter_chunks(stream, chunk_size):
        if not isinstance(chunk, bytes):
            chunk = bytes(chunk)
        digest.update(chunk)
        size += len(chunk)
        classifier.feed(chunk)
    return StreamFacts(digest.hexdigest(), size, classifier.finish())


def _source_bytes(source: Any) -> bytes:
    """Return the record bytes for a bytes-like object or a path.

    A ``str`` is a filesystem path, never inline JSON; inline JSON must be
    passed as bytes so that the path/content distinction stays explicit.
    """
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source)
    if isinstance(source, (str, os.PathLike)):
        return Path(source).read_bytes()
    raise TypeError(
        "source must be bytes, bytearray, memoryview, str or os.PathLike; "
        f"got {type(source).__name__}"
    )


def canonical_json_digest(
    source: Any,
    *,
    max_bytes: int = harden.DEFAULT_MAX_BYTES,
    max_depth: int = harden.DEFAULT_MAX_DEPTH,
    integer_bits: int = harden.DEFAULT_INTEGER_BITS,
) -> str:
    """sha256 of one record's canonical JSON bytes.

    ``source`` is record bytes or a path.  The record is read (one record at a
    time), parsed by :func:`harden.loads`, canonicalised and hashed by
    :func:`record_identity.canonical_record_digest`, then released.  Every
    malformed-input arm -- duplicate key, BOM, non-finite number, non-canonical
    integer, trailing data, invalid UTF-8 -- raises the same
    :class:`harden.Refusal` (same ``code``) as the reference path, because it is
    the same parser.
    """
    raw = _source_bytes(source)
    document = harden.loads(
        raw,
        max_bytes=max_bytes,
        max_depth=max_depth,
        integer_bits=integer_bits,
    )
    del raw
    return record_identity.canonical_record_digest(document)
