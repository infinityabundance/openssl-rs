#!/usr/bin/env python3
"""Focused controls for the A16 producer's bounded fact cache.

The producer used to memoise whole blob bytes with
``@lru_cache(maxsize=None)``, which retained the ~2.28 GB evidence population.
The replacement caches only a digest, a size and a media-type probe, streams
content through ``GitBlobStream``, and keeps the fact cache explicitly bounded.

These controls exercise the cache directly against synthetic repositories.  No
evidence record is read or written and no Rust build is involved.

Run by name:

    python3 -m unittest forensics.tools.tests.test_a16_fact_cache -v
"""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PRODUCER = REPO / "evidence/a16/build_evidence.py"
MIB = 1024 * 1024
NEEDLE = b"application/vnd.dev.sigstore.bundle"
CHUNK = 256 * 1024


def load_builder():
    spec = importlib.util.spec_from_file_location("a16_fact_cache_builder", PRODUCER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _git(root: Path, *args: str) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, check=False
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed: {proc.stderr.decode('utf-8', 'replace')}"
        )
    return proc.stdout


def _make_repo(root: Path, files: dict[str, bytes]) -> str:
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "test")
    for name, data in files.items():
        (root / name).write_bytes(data)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "fixture")
    return _git(root, "rev-parse", "HEAD").decode().strip()


class FactCacheBehaviour(unittest.TestCase):
    def setUp(self) -> None:
        self.builder = load_builder()
        self.builder._FACTS.clear()
        self.addCleanup(self.builder._FACTS.clear)

    def test_the_unbounded_byte_cache_is_gone(self) -> None:
        source = PRODUCER.read_text(encoding="utf-8")
        self.assertNotIn("@lru_cache", source)
        self.assertNotIn("functools import lru_cache", source)
        self.assertFalse(hasattr(self.builder, "_candidate_blob"))
        self.assertTrue(hasattr(self.builder, "_candidate_facts"))

    def test_facts_refuse_bytes_like_fields(self) -> None:
        for bad in (b"x" * 64, bytearray(b"x" * 64), memoryview(b"x" * 64)):
            with self.assertRaises(TypeError):
                self.builder.BlobFacts(bad, 0, False)  # type: ignore[arg-type]

    def test_a_cached_fact_never_holds_blob_content(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commit = _make_repo(root, {"bundle.json": b'{"mediaType": "' + NEEDLE + b'"}'})
            original = self.builder.REPO_ROOT
            self.builder.REPO_ROOT = root
            try:
                facts = self.builder._candidate_facts(commit, "bundle.json")
            finally:
                self.builder.REPO_ROOT = original
        self.assertTrue(facts.has_bundle_prefix)
        self.assertEqual(len(self.builder._FACTS), 1)
        for key, cached in self.builder._FACTS.items():
            self.assertIsInstance(key, tuple)
            self.assertIsInstance(cached, self.builder.BlobFacts)
            for value in (cached.digest, cached.size, cached.has_bundle_prefix):
                self.assertNotIsInstance(value, (bytes, bytearray, memoryview))
        self.assertLess(
            sum(sys.getsizeof(cached) for cached in self.builder._FACTS.values()),
            4096,
        )

    def test_repeated_lookups_reuse_the_same_fact_object(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = b"hello, bounded blob\n"
            commit = _make_repo(root, {"data.txt": payload})
            original = self.builder.REPO_ROOT
            self.builder.REPO_ROOT = root
            try:
                first = self.builder._candidate_facts(commit, "data.txt")
                second = self.builder._candidate_facts(commit, "data.txt")
            finally:
                self.builder.REPO_ROOT = original
        self.assertIs(first, second)
        self.assertEqual(first.digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(first.size, len(payload))
        self.assertFalse(first.has_bundle_prefix)
        self.assertEqual(len(self.builder._FACTS), 1)

    def test_the_cache_is_bounded_and_evicts_oldest_first(self) -> None:
        maximum = self.builder._FACT_CACHE_MAX
        for index in range(maximum + 16):
            digest = hashlib.sha256(str(index).encode()).hexdigest()
            self.builder._remember_facts(
                (f"{index:040x}", "path"), self.builder.BlobFacts(digest, index, False)
            )
        self.assertEqual(len(self.builder._FACTS), maximum)
        self.assertNotIn(("0" * 40, "path"), self.builder._FACTS)
        self.assertIn((f"{maximum + 15:040x}", "path"), self.builder._FACTS)


class MediaTypeProbe(unittest.TestCase):
    def setUp(self) -> None:
        self.builder = load_builder()
        self.builder._FACTS.clear()
        self.addCleanup(self.builder._FACTS.clear)

    def test_the_probe_spans_a_chunk_boundary(self) -> None:
        prefix = b"x" * 10
        probe = self.builder._PrefixProbe(NEEDLE)
        probe.feed(prefix + NEEDLE[:10])
        probe.feed(NEEDLE[10:] + b"y" * 4)
        self.assertTrue(probe.found)

    def test_the_probe_rejects_an_interrupted_needle(self) -> None:
        probe = self.builder._PrefixProbe(NEEDLE)
        probe.feed(b"x" * 10 + NEEDLE[:10])
        probe.feed(b"!" + NEEDLE[10:])
        self.assertFalse(probe.found)

    def test_streamed_detection_matches_a_real_blob(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            split = b"x" * (CHUNK - 5) + NEEDLE + b"y" * 64
            absent = b"z" * CHUNK + b"y" * 64
            commit = _make_repo(root, {"split.bin": split, "absent.bin": absent})
            original = self.builder.REPO_ROOT
            self.builder.REPO_ROOT = root
            try:
                present_facts = self.builder._candidate_facts(commit, "split.bin")
                absent_facts = self.builder._candidate_facts(commit, "absent.bin")
            finally:
                self.builder.REPO_ROOT = original
        self.assertTrue(present_facts.has_bundle_prefix)
        self.assertFalse(absent_facts.has_bundle_prefix)
        self.assertEqual(present_facts.digest, hashlib.sha256(split).hexdigest())


class BoundedMemory(unittest.TestCase):
    def setUp(self) -> None:
        self.builder = load_builder()
        self.builder._FACTS.clear()
        self.addCleanup(self.builder._FACTS.clear)

    def _measure(self, root: Path, commit: str, names: list[str]) -> int:
        original = self.builder.REPO_ROOT
        self.builder.REPO_ROOT = root
        try:
            tracemalloc.start()
            try:
                for name in names:
                    self.builder._candidate_facts(commit, name)
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
        finally:
            self.builder.REPO_ROOT = original
        return peak

    def test_an_eight_megabyte_blob_stays_under_two_megabytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = (bytes(range(256)) * (8 * MIB // 256))[: 8 * MIB]
            commit = _make_repo(root, {"big.bin": payload})
            peak = self._measure(root, commit, ["big.bin"])
        facts = next(iter(self.builder._FACTS.values()))
        self.assertEqual(facts.size, 8 * MIB)
        self.assertEqual(facts.digest, hashlib.sha256(payload).hexdigest())
        self.assertLess(peak, 2 * MIB, f"peak {peak} B")

    def test_a_synthetic_population_does_not_accumulate_content(self) -> None:
        peaks: dict[int, int] = {}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            population = 50
            files = {
                f"member-{index:02d}.json": bytes([index % 251]) * MIB
                for index in range(population)
            }
            commit = _make_repo(root, files)
            for size in (10, 50):
                self.builder._FACTS.clear()
                peaks[size] = self._measure(
                    root, commit, [f"member-{index:02d}.json" for index in range(size)]
                )
                self.assertEqual(len(self.builder._FACTS), size)
        self.assertLess(peaks[50], 2 * MIB, f"peaks {peaks}")
        # 5x the population must not mean 5x the peak: facts are tiny and the
        # content is released after each blob.
        self.assertLess(peaks[50], peaks[10] + MIB, f"peaks {peaks}")


if __name__ == "__main__":
    unittest.main()
