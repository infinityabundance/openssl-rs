#!/usr/bin/env python3
"""Synthetic suite for ``git_blob_stream.py``.

Each fixture is a throwaway git repository in a temp directory; the real
corpus and the real repository are never inspected.  The fake-git cases run a
small Python script through ``sys.executable`` (no shell, no shebang needed)
to serve a malformed header, a truncated blob or a non-zero exit that a real
``git`` will not produce on demand.

Run by name:

    python3 -m unittest forensics.tools.tests.test_git_blob_stream -v
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import git_blob_stream as gbs  # noqa: E402

MIB = 1024 * 1024
TEXT = b"hello, bounded blob\n"
BINARY = bytes(range(256)) * 7
EMPTY = b""
MEDIUM = bytes(range(256)) * 256  # 64 KiB
BIG = (bytes(range(256)) * (8 * MIB // 256))[: 8 * MIB]  # exactly 8 MiB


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


def _hash_object(root: Path, name: str) -> str:
    return _git(root, "hash-object", name).decode().strip()


def _worktree_files(root: Path) -> set[str]:
    """Every path in the worktree except the repository's own ``.git``."""
    return {
        str(path.relative_to(root))
        for path in root.rglob("*")
        if ".git" not in path.relative_to(root).parts
    }


def _fake_git(directory: Path, body: str) -> list[str]:
    """Write a Python fake `git` and return the argv prefix that runs it."""
    script = directory / "fake_git.py"
    script.write_text("import sys\n" + body, encoding="utf-8")
    return [sys.executable, str(script)]


class DigestAndSize(unittest.TestCase):
    def test_text_binary_empty_match_hashlib_and_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {
                "text.txt": TEXT,
                "binary.bin": BINARY,
                "empty.bin": EMPTY,
                "space name.txt": TEXT,
            }
            _make_repo(root, files)
            with gbs.GitBlobStream(root) as stream:
                for name, content in files.items():
                    oid = _hash_object(root, name)
                    expected = hashlib.sha256(content).hexdigest()
                    for spec in (f"HEAD:{name}", oid):
                        digest = stream.sha256(spec)
                        self.assertEqual(digest.size, len(content), spec)
                        self.assertEqual(digest.digest, expected, spec)
                        meta = stream.metadata(spec)
                        self.assertEqual(meta.oid, oid, spec)
                        self.assertEqual(meta.type, "blob", spec)
                        self.assertEqual(meta.size, len(content), spec)
                        self.assertEqual(
                            b"".join(stream.iter_chunks(spec)), content, spec
                        )
                    # git agrees on the size, and the bytes git serves hash the
                    # same way the file did.
                    served = _git(root, "cat-file", "-p", oid)
                    self.assertEqual(
                        _git(root, "cat-file", "-s", oid).decode().strip(),
                        str(len(content)),
                    )
                    self.assertEqual(hashlib.sha256(served).hexdigest(), expected)

    def test_object_digest_preserves_tree_and_commit_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dir").mkdir()
            (root / "dir" / "leaf.txt").write_bytes(TEXT)
            _make_repo(root, {})
            with gbs.GitBlobStream(root) as stream:
                for spec in ("HEAD", "HEAD:dir"):
                    kind = _git(root, "cat-file", "-t", spec).decode().strip()
                    raw = _git(root, "cat-file", kind, spec)
                    expected = hashlib.sha256(raw).hexdigest()
                    digest = stream.sha256_object(spec)
                    self.assertEqual(digest.digest, expected, spec)
                    self.assertEqual(digest.size, len(raw), spec)
                    self.assertEqual(
                        _git(root, "cat-file", "-s", spec).decode().strip(),
                        str(len(raw)),
                        spec,
                    )
                # The blob-only contract is unchanged: a non-blob still raises,
                # and the stream stays synchronised for the next read.
                for spec in ("HEAD", "HEAD:dir"):
                    with self.assertRaises(gbs.GitProtocolError):
                        stream.sha256(spec)
                self.assertEqual(
                    stream.sha256("HEAD:dir/leaf.txt").digest,
                    hashlib.sha256(TEXT).hexdigest(),
                )

    def test_eight_megabyte_blob_digest_and_sizes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"big.bin": BIG})
            expected = hashlib.sha256(BIG).hexdigest()
            oid = _hash_object(root, "big.bin")
            with gbs.GitBlobStream(root) as stream:
                for spec in ("HEAD:big.bin", oid):
                    digest = stream.sha256(spec)
                    self.assertEqual(digest.digest, expected, spec)
                    self.assertEqual(digest.size, len(BIG), spec)
                    meta = stream.metadata(spec)
                    self.assertEqual(meta.oid, oid, spec)
                    self.assertEqual(meta.size, len(BIG), spec)
                    self.assertEqual(
                        _git(root, "cat-file", "-s", oid).decode().strip(),
                        str(len(BIG)),
                    )


class BoundedMemory(unittest.TestCase):
    def test_tracemalloc_peak_is_one_chunk_and_does_not_grow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"big.bin": BIG})
            expected = hashlib.sha256(BIG).hexdigest()
            with gbs.GitBlobStream(root) as stream:
                stream.sha256("HEAD:big.bin")  # warm the child and buffers
                peaks: list[int] = []
                for _ in range(5):
                    tracemalloc.start()
                    try:
                        digest = stream.sha256("HEAD:big.bin")
                        _, peak = tracemalloc.get_traced_memory()
                    finally:
                        tracemalloc.stop()
                    self.assertEqual(digest.digest, expected)
                    peaks.append(peak)
            # The blob is 8 MiB; the reader must never hold it.  One 256 KiB
            # chunk plus interpreter overhead is far below 2 MiB.
            self.assertLess(max(peaks), 2 * MIB, f"peaks={peaks}")
            # Repeated hashing must not accumulate memory.
            self.assertLessEqual(
                max(peaks[1:]), peaks[0] + 256 * 1024, f"peaks={peaks}"
            )

    def test_iter_chunks_yields_bounded_slices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"big.bin": BIG})
            with gbs.GitBlobStream(root) as stream:
                seen = 0
                largest = 0
                for chunk in stream.iter_chunks("HEAD:big.bin", chunk_size=64 * 1024):
                    seen += len(chunk)
                    largest = max(largest, len(chunk))
                self.assertEqual(seen, len(BIG))
                self.assertLessEqual(largest, 64 * 1024)


class FailClosed(unittest.TestCase):
    def test_missing_path_and_invalid_revision_raise_missing_blob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"text.txt": TEXT})
            with gbs.GitBlobStream(root) as stream:
                for spec in ("HEAD:no-such-file", "no-such-ref", "0" * 40):
                    with self.assertRaises(gbs.MissingBlob, msg=spec):
                        stream.sha256(spec)
                    with self.assertRaises(gbs.MissingBlob, msg=spec):
                        stream.metadata(spec)
                # Missing specs do not desynchronise the stream.
                mapping = stream.sha256_many(
                    ["HEAD:text.txt", "HEAD:no-such-file", "HEAD:text.txt"]
                )
                self.assertEqual(mapping["HEAD:text.txt"].digest,
                                 hashlib.sha256(TEXT).hexdigest())
                self.assertIsNone(mapping["HEAD:no-such-file"])

    def test_content_read_of_non_blob_is_rejected_then_stream_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"text.txt": TEXT})
            with gbs.GitBlobStream(root) as stream:
                with self.assertRaises(gbs.GitProtocolError):
                    stream.sha256("HEAD")
                with self.assertRaises(gbs.GitProtocolError):
                    list(stream.iter_chunks("HEAD"))
                # Metadata of non-blobs is legitimate and does not fail.
                self.assertEqual(stream.metadata("HEAD").type, "commit")
                # The rejected content was drained, so a later read works.
                self.assertEqual(
                    stream.sha256("HEAD:text.txt").digest,
                    hashlib.sha256(TEXT).hexdigest(),
                )

    def test_malformed_header_raises_git_protocol_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"text.txt": TEXT})
            fake = _fake_git(
                root,
                "sys.stdin.buffer.readline()\n"
                "sys.stdout.buffer.write(b'this is not a header\\n')\n"
                "sys.stdout.buffer.flush()\n",
            )
            with gbs.GitBlobStream(root, git=fake) as stream:
                with self.assertRaises(gbs.GitProtocolError):
                    stream.sha256("HEAD:text.txt")

    def test_unknown_type_and_bad_size_are_rejected(self) -> None:
        headers = [
            b"a" * 40 + b" widget 4\nx\nx\nx\nx\n",
            b"a" * 40 + b" blob -1\n",
            b"a" * 40 + b" blob nine\n",
            b"not-hex" + b" blob 3\nabc\n",
        ]
        for header in headers:
            with self.subTest(header=header):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _make_repo(root, {"text.txt": TEXT})
                    fake = _fake_git(
                        root,
                        "sys.stdin.buffer.readline()\n"
                        f"sys.stdout.buffer.write({header!r})\n"
                        "sys.stdout.buffer.flush()\n",
                    )
                    with gbs.GitBlobStream(root, git=fake) as stream:
                        with self.assertRaises(gbs.GitProtocolError):
                            stream.sha256("anything")

    def test_truncated_blob_raises_truncated_blob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"text.txt": TEXT})
            fake = _fake_git(
                root,
                "sys.stdin.buffer.readline()\n"
                "sys.stdout.buffer.write(b'a' * 40 + b' blob 100\\nshort')\n"
                "sys.stdout.buffer.flush()\n",
            )
            with gbs.GitBlobStream(root, git=fake) as stream:
                with self.assertRaises(gbs.TruncatedBlob):
                    stream.sha256("anything")

    def test_nonzero_child_exit_raises_git_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"text.txt": TEXT})
            fake = _fake_git(
                root,
                "sys.stdin.buffer.readline()\n"
                "sys.stderr.write('fake git exploded\\n')\n"
                "sys.stderr.flush()\n"
                "raise SystemExit(3)\n",
            )
            with gbs.GitBlobStream(root, git=fake) as stream:
                with self.assertRaises(gbs.GitError) as caught:
                    stream.sha256("anything")
                self.assertIs(type(caught.exception), gbs.GitError)
                self.assertIn("3", str(caught.exception))

    def test_early_stopped_iterator_is_drained_and_stream_stays_usable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"medium.bin": MEDIUM, "text.txt": TEXT})
            with gbs.GitBlobStream(root) as stream:
                iterator = stream.iter_chunks("HEAD:medium.bin", chunk_size=1024)
                next(iterator)
                iterator.close()  # GeneratorExit: remaining content is drained
                self.assertEqual(
                    stream.sha256("HEAD:text.txt").digest,
                    hashlib.sha256(TEXT).hexdigest(),
                )

    def test_suspended_iterator_blocks_a_second_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"medium.bin": MEDIUM, "text.txt": TEXT})
            with gbs.GitBlobStream(root) as stream:
                iterator = stream.iter_chunks("HEAD:medium.bin", chunk_size=1024)
                next(iterator)
                with self.assertRaises(gbs.GitError):
                    stream.sha256("HEAD:text.txt")
                iterator.close()
                self.assertEqual(
                    stream.sha256("HEAD:text.txt").digest,
                    hashlib.sha256(TEXT).hexdigest(),
                )


class Cleanup(unittest.TestCase):
    def test_close_reaps_child_and_creates_no_worktree_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"text.txt": TEXT})
            before = _worktree_files(root)
            stream = gbs.GitBlobStream(root)
            self.assertIsNone(stream.pid)  # lazy start
            stream.sha256("HEAD:text.txt")
            pid = stream.pid
            self.assertIsNotNone(pid)
            stream.close()
            self.assertIsNotNone(stream.proc.poll())
            if Path("/proc").is_dir():
                self.assertFalse(Path(f"/proc/{pid}").exists(), "child still alive")
            self.assertIsNone(stream._stderr_file)
            self.assertEqual(_worktree_files(root), before)
            stream.close()  # idempotent

    def test_context_manager_reaps_on_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, {"text.txt": TEXT})
            with gbs.GitBlobStream(root) as stream:
                stream.sha256("HEAD:text.txt")
                proc = stream.proc
            self.assertIsNotNone(proc)
            self.assertIsNotNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
