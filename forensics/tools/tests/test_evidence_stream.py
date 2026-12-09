#!/usr/bin/env python3
"""Controls for ``evidence_stream.py``.

Two claims are checked against independent references:

* ``hash_stream`` computes the same SHA-256 and size as ``hashlib`` over the
  same bytes, and classifies media without holding the stream.  The Sigstore
  prefix is matched across chunk boundaries, including chunks shorter than the
  prefix.
* ``canonical_json_digest`` accepts and refuses exactly what the reference path
  (``harden.loads`` plus ``record_identity.canonical_record_digest``) does, and
  returns the same digest, for nested objects, unicode, big integers, duplicate
  keys, malformed input and non-finite numbers.

Every fixture is an in-memory value or a temp file; no evidence record is read
and no Rust build is involved.

Run by name:

    python3 -m unittest forensics.tools.tests.test_evidence_stream -v
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import evidence_stream as es  # noqa: E402
import harden  # noqa: E402
import record_identity as ri  # noqa: E402

CHUNK = 256 * 1024
NEEDLE = es.BUNDLE_NEEDLE

ACCEPTED = {
    "nested": b'{"z":[{"beta":"h\\u00e9llo","n":123}],"a":{"b":[1,2.5,true,null]}}',
    "unicode_raw": '{"s":"\u00e9\u4e16\U0001F600"}'.encode("utf-8"),
    "unicode_escaped": b'{"s":"\\u00e9\\u4e16\\ud83d\\ude00"}',
    "large_but_in_range_int": b'{"n":9223372036854775807}',
    "float": b'{"x":1.5e-3}',
    "top_array": b"[1,2,3]",
    "top_scalar": b'"hello"',
    "empty_object": b"{}",
    "whitespace": b'  \n\t{"a": 1}\r\n',
}

REFUSED = {
    "duplicate_key": b'{"a":1,"a":2}',
    "malformed": b'{"a":',
    "nan": b'{"a":NaN}',
    "infinity": b'{"a":Infinity}',
    "negative_infinity": b'{"a":-Infinity}',
    "bom": b'\xef\xbb\xbf{"a":1}',
    "trailing_data": b'{"a":1} junk',
    "negative_zero": b'{"a":-0}',
    "leading_plus": b'{"a":+1}',
    "invalid_utf8": b'{"a":"\xff"}',
    "lone_surrogate": b'{"a":"\\ud800"}',
}


def _reference_digest(data: bytes, **kwargs: object) -> str:
    document = harden.loads(data, **kwargs)
    return ri.canonical_record_digest(document)


class HashStream(unittest.TestCase):
    def test_digest_and_size_match_hashlib(self) -> None:
        for payload in (b"", b"hello\n", bytes(range(256)) * 701):
            with self.subTest(size=len(payload)):
                facts = es.hash_stream(io.BytesIO(payload), chunk_size=1000)
                self.assertEqual(facts.digest, hashlib.sha256(payload).hexdigest())
                self.assertEqual(facts.size, len(payload))

    def test_plain_bytes_bytearray_and_memoryview_are_accepted(self) -> None:
        payload = b'{"a":1}'
        expected = hashlib.sha256(payload).hexdigest()
        for source in (payload, bytearray(payload), memoryview(payload)):
            with self.subTest(kind=type(source).__name__):
                self.assertEqual(es.hash_stream(source).digest, expected)

    def test_an_iterable_of_chunks_is_consumed_once(self) -> None:
        chunks = [b'{"a":', b"1}"]
        facts = es.hash_stream(iter(chunks))
        self.assertEqual(
            facts.digest, hashlib.sha256(b'{"a":1}').hexdigest()
        )
        self.assertEqual(facts.media_type, es.MEDIA_JSON)

    def test_a_file_like_stream_is_not_closed(self) -> None:
        stream = io.BytesIO(b"hello")
        es.hash_stream(stream)
        self.assertFalse(stream.closed)

    def test_chunk_size_is_validated(self) -> None:
        with self.assertRaises(ValueError):
            es.hash_stream(b"x", chunk_size=0)
        with self.assertRaises(TypeError):
            es.hash_stream(b"x", chunk_size=1.5)  # type: ignore[arg-type]

    def test_stream_facts_is_frozen(self) -> None:
        facts = es.hash_stream(b"x")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            facts.size = 0  # type: ignore[misc]


class MediaType(unittest.TestCase):
    def test_json_and_json_with_bom_are_distinguished(self) -> None:
        cases = {
            b'{"a":1}': es.MEDIA_JSON,
            b"[1]": es.MEDIA_JSON,
            b'  \n\t{"a":1}': es.MEDIA_JSON,
            b'\xef\xbb\xbf{"a":1}': es.MEDIA_JSON_BOM,
            b'\xef\xbb\xbf  [1]': es.MEDIA_JSON_BOM,
            b'\xef\xbb\xbfnot json': es.MEDIA_OCTET_STREAM,
            b"\xef\xbb": es.MEDIA_OCTET_STREAM,
            b"": es.MEDIA_OCTET_STREAM,
            bytes(range(256)): es.MEDIA_OCTET_STREAM,
        }
        for payload, expected in cases.items():
            with self.subTest(payload=payload[:16]):
                self.assertEqual(es.hash_stream(payload).media_type, expected)

    def test_the_bundle_prefix_wins_over_json(self) -> None:
        payload = b'{"mediaType":"' + NEEDLE + b'.v0.3+json"}'
        facts = es.hash_stream(payload)
        self.assertEqual(facts.media_type, es.MEDIA_SIGSTORE_BUNDLE)

    def test_the_prefix_matches_across_a_256_kib_boundary(self) -> None:
        payload = b" " * (CHUNK - 5) + NEEDLE + b".v0.3+json\"}"
        self.assertEqual(len(payload), CHUNK + len(NEEDLE) + 7)
        # A file-like reader whose read size puts the split inside the needle.
        facts = es.hash_stream(io.BytesIO(payload), chunk_size=CHUNK)
        self.assertEqual(facts.media_type, es.MEDIA_SIGSTORE_BUNDLE)
        self.assertEqual(facts.size, len(payload))
        self.assertEqual(facts.digest, hashlib.sha256(payload).hexdigest())
        # An explicit two-chunk iterable proves the boundary is what matters,
        # not the reader.
        facts = es.hash_stream([payload[:CHUNK], payload[CHUNK:]])
        self.assertEqual(facts.media_type, es.MEDIA_SIGSTORE_BUNDLE)
        self.assertEqual(facts.digest, hashlib.sha256(payload).hexdigest())

    def test_the_prefix_matches_across_tiny_chunks(self) -> None:
        payload = b"x" + NEEDLE + b"y"
        chunks = [payload[start : start + 3] for start in range(0, len(payload), 3)]
        self.assertTrue(all(len(chunk) <= 3 for chunk in chunks))
        self.assertEqual(
            es.hash_stream(chunks).media_type, es.MEDIA_SIGSTORE_BUNDLE
        )

    def test_an_interrupted_prefix_is_not_a_match(self) -> None:
        payload = b"x" * 10 + NEEDLE[:10] + b"!" + NEEDLE[10:] + b"y" * 4
        facts = es.hash_stream(payload)
        self.assertEqual(facts.media_type, es.MEDIA_OCTET_STREAM)
        self.assertNotEqual(facts.media_type, es.MEDIA_SIGSTORE_BUNDLE)


class CanonicalDigestEquivalence(unittest.TestCase):
    def test_accepted_fixtures_match_the_reference_digest(self) -> None:
        for name, data in ACCEPTED.items():
            with self.subTest(name=name):
                self.assertEqual(
                    es.canonical_json_digest(data),
                    _reference_digest(data),
                )

    def test_refused_fixtures_match_the_reference_refusal(self) -> None:
        for name, data in REFUSED.items():
            with self.subTest(name=name):
                with self.assertRaises(harden.Refusal) as reference:
                    harden.loads(data)
                with self.assertRaises(harden.Refusal) as observed:
                    es.canonical_json_digest(data)
                self.assertEqual(observed.exception.code, reference.exception.code)

    def test_big_integers_use_the_same_bound(self) -> None:
        data = b'{"n":' + str(1 << 80).encode("ascii") + b"}"
        with self.assertRaises(harden.Refusal) as observed:
            es.canonical_json_digest(data)
        with self.assertRaises(harden.Refusal) as reference:
            harden.loads(data)
        self.assertEqual(observed.exception.code, reference.exception.code)
        self.assertEqual(
            es.canonical_json_digest(data, integer_bits=128),
            _reference_digest(data, integer_bits=128),
        )

    def test_a_path_is_read_one_record_at_a_time_and_matches_bytes(self) -> None:
        data = ACCEPTED["nested"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "record.json"
            path.write_bytes(data)
            self.assertEqual(
                es.canonical_json_digest(path),
                es.canonical_json_digest(data),
            )
            self.assertEqual(
                es.canonical_json_digest(str(path)),
                es.canonical_json_digest(data),
            )
            self.assertEqual(
                es.canonical_json_digest(path),
                _reference_digest(data),
            )

    def test_the_canonical_form_is_what_is_hashed(self) -> None:
        # Key order and whitespace must not change the digest; only the value.
        compact = b'{"a":1,"b":[2,3]}'
        spaced = b'{ "b" : [2, 3], "a" : 1 }\n'
        self.assertEqual(
            es.canonical_json_digest(compact),
            es.canonical_json_digest(spaced),
        )
        other = json.dumps({"a": 1, "b": [2, 4]}).encode("utf-8")
        self.assertNotEqual(
            es.canonical_json_digest(compact),
            es.canonical_json_digest(other),
        )

    def test_an_unsupported_source_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            es.canonical_json_digest(123)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
