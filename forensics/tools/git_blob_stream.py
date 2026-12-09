#!/usr/bin/env python3
"""Bounded-memory reader for Git blobs via one persistent ``cat-file --batch``.

The tooling in this tree repeatedly hashes evidence blobs at a fixed commit.
The existing helpers (``evidence_currency.batch_sha256``,
``record_identity._blob_digests``, ``consumer_closure.git_blob_hashes``) all run
``git cat-file --batch`` with ``capture_output=True``, so the complete output of
the *whole population* — headers plus every blob — is materialised in memory
before the first digest is computed.  A population containing a large record
therefore needs memory proportional to the population, not to one blob.

This module keeps one ``git cat-file --batch`` child alive and speaks its
line-oriented protocol directly:

    write "<spec>\\n"  ->  flush
    read  "<oid> <type> <size>\\n"   (or "<spec> missing\\n")
    read  exactly <size> bytes
    read  the trailing "\\n"

Only one request is outstanding at a time and content is consumed in
``chunk_size`` slices, so the peak allocation is one chunk regardless of the
blob's size.  The blob is never assembled.

Failure is closed.  The accepted header forms are exactly the two documented
above; a malformed header, an unknown object type, a non-numeric or negative
size, a wrong type for a content read, and content that ends before ``size``
bytes are read all raise a distinct exception rather than yielding a partial
or invented digest.  A child that exits non-zero is reported as ``GitError``
with a bounded stderr excerpt.

The class is a context manager.  ``close()`` closes stdin, waits with a
timeout, then terminates and finally kills the child if it has not exited, so a
failed read cannot leak a process.  Stdout/stderr are pipes and a temporary
file (never the shell); no command is run through a shell.

The object is not thread-safe: one request is in flight at a time.  A consumer
that stops an ``iter_chunks`` iterator early has the remainder drained (still
one chunk at a time) so the protocol stream stays synchronised; a generator
left suspended makes the next request fail rather than desynchronise silently.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import hashlib
import io
import os
import subprocess
import tempfile
from typing import Iterable, Iterator, NamedTuple, Sequence

__all__ = [
    "BlobDigest",
    "BlobMetadata",
    "GitBlobStream",
    "GitError",
    "GitProtocolError",
    "MissingBlob",
    "TruncatedBlob",
]

DEFAULT_CHUNK_SIZE = 256 * 1024
_MAX_HEADER = 4096
_KNOWN_TYPES = (b"blob", b"tree", b"commit", b"tag")
_STDERR_EXCERPT = 64 * 1024


class GitError(RuntimeError):
    """The child process failed, could not be started, or was misused."""


class GitProtocolError(GitError):
    """The child emitted a header or byte sequence the protocol does not allow."""


class MissingBlob(GitError):
    """The requested spec names no object (``<spec> missing``)."""


class TruncatedBlob(GitError):
    """The child stopped before a complete header, blob or terminator arrived."""


class BlobMetadata(NamedTuple):
    """One ``cat-file --batch`` header: object id, type name and byte size."""

    oid: str
    type: str
    size: int


class BlobDigest(NamedTuple):
    """Content digest and size, computed without materialising the blob."""

    digest: str
    size: int


class GitBlobStream:
    """A bounded-memory, fail-closed ``git cat-file --batch`` conversation.

    ``repo`` is the working tree (or bare repository) the child is run in;
    ``git`` may point at an alternative executable (the tests use this to
    serve malformed/truncated protocols without touching the real one).
    """

    def __init__(
        self,
        repo: str | os.PathLike[str] = ".",
        *,
        git: str | Sequence[str] = "git",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        wait_timeout: float = 10.0,
    ) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        if wait_timeout <= 0:
            raise ValueError("wait_timeout must be positive")
        self.repo = os.fsdecode(repo)
        self._git_command = [git] if isinstance(git, str) else list(git)
        if not self._git_command:
            raise ValueError("git command must not be empty")
        self._chunk_size = chunk_size
        self._wait_timeout = wait_timeout
        self.proc: subprocess.Popen[bytes] | None = None
        self._stderr_file: io.BufferedRandom | None = None
        self._busy = False
        self._broken = False
        self._closed = False

    # -- lifecycle ---------------------------------------------------------

    @property
    def pid(self) -> int | None:
        """The child's pid, or ``None`` before start / after reaping."""
        return None if self.proc is None else self.proc.pid

    def _ensure_started(self) -> subprocess.Popen[bytes]:
        if self._closed:
            raise GitError("GitBlobStream is closed")
        if self._broken:
            raise GitError("GitBlobStream is unusable after a protocol failure")
        if self.proc is not None:
            return self.proc
        command = [*self._git_command, "-C", self.repo, "cat-file", "--batch"]
        try:
            # stderr goes to a temporary file: a pipe that nobody drains can
            # deadlock once the child fills it, and the shell is not involved.
            self._stderr_file = tempfile.TemporaryFile()
            self.proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=self._stderr_file,
                close_fds=True,
            )
        except OSError as exc:
            self._close_stderr()
            raise GitError(f"could not start {command!r}: {exc}") from exc
        return self.proc

    def __enter__(self) -> "GitBlobStream":
        self._ensure_started()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False

    def close(self) -> None:
        """Close stdin, reap the child, and terminate/kill if it will not exit."""
        if self._closed:
            return
        self._closed = True
        self._busy = False
        proc = self.proc
        try:
            if proc is not None:
                try:
                    if proc.stdin is not None and not proc.stdin.closed:
                        proc.stdin.close()
                except (BrokenPipeError, OSError):
                    pass
                try:
                    proc.wait(timeout=self._wait_timeout)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                for stream in (proc.stdout, proc.stdin):
                    try:
                        if stream is not None:
                            stream.close()
                    except (OSError, ValueError):
                        pass
        finally:
            self._close_stderr()

    def _close_stderr(self) -> None:
        handle = self._stderr_file
        self._stderr_file = None
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass

    def __del__(self) -> None:  # pragma: no cover - best-effort safety net
        try:
            if getattr(self, "_closed", True) is False:
                self.close()
        except Exception:
            pass

    # -- protocol ----------------------------------------------------------

    def _stdout(self) -> io.BufferedReader:
        proc = self.proc
        assert proc is not None and proc.stdout is not None
        return proc.stdout

    def _stderr_excerpt(self) -> str:
        handle = self._stderr_file
        if handle is None:
            return ""
        try:
            handle.seek(0)
            data = handle.read(_STDERR_EXCERPT)
        except (OSError, ValueError):
            return ""
        return data.decode("utf-8", "replace").strip()

    def _fail_eof(self, context: str, partial: bytes = b"") -> None:
        """Turn an unexpected stream end into the most specific exception."""
        proc = self.proc
        returncode = None if proc is None else proc.poll()
        if returncode is None and proc is not None:
            try:
                returncode = proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                returncode = None
        self._broken = True
        detail = self._stderr_excerpt()
        suffix = f" (stderr: {detail})" if detail else ""
        if partial:
            shown = partial[:80].decode("utf-8", "replace")
            suffix = f" (partial header {shown!r}){suffix}"
        if returncode is not None and returncode != 0:
            raise GitError(
                f"git cat-file exited {returncode} while reading {context}{suffix}"
            )
        raise TruncatedBlob(f"git cat-file stream ended while reading {context}{suffix}")

    def _write_request(self, spec: str) -> None:
        if not isinstance(spec, str):
            raise GitError(f"spec must be str, not {type(spec).__name__}")
        if not spec or "\n" in spec:
            raise GitProtocolError(f"invalid batch spec {spec!r}")
        proc = self._ensure_started()
        assert proc.stdin is not None
        payload = spec.encode("utf-8", "surrogateescape") + b"\n"
        try:
            proc.stdin.write(payload)
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            self._broken = True
            detail = self._stderr_excerpt()
            raise GitError(
                f"could not write {spec!r} to git cat-file"
                + (f": {detail}" if detail else "")
            ) from exc

    def _read_header(self) -> BlobMetadata | None:
        """Return a validated header, or ``None`` for a ``<spec> missing`` line."""
        line = self._stdout().readline(_MAX_HEADER + 1)
        if not line:
            self._fail_eof("header")
        if not line.endswith(b"\n"):
            if len(line) > _MAX_HEADER:
                self._broken = True
                raise GitProtocolError("oversized git cat-file header")
            self._fail_eof("header", partial=line)
        line = line[:-1]
        if line.endswith(b" missing"):
            return None
        parts = line.split(b" ")
        if len(parts) != 3 or not all(parts):
            self._broken = True
            raise GitProtocolError(f"malformed git cat-file header {line!r}")
        oid_raw, type_raw, size_raw = parts
        oid = oid_raw.decode("ascii", "replace")
        if len(oid) not in (40, 64) or any(c not in "0123456789abcdef" for c in oid):
            self._broken = True
            raise GitProtocolError(f"malformed object id in header {line!r}")
        if type_raw not in _KNOWN_TYPES:
            self._broken = True
            raise GitProtocolError(f"unknown object type in header {line!r}")
        if not size_raw.isdigit():
            self._broken = True
            raise GitProtocolError(f"malformed size in header {line!r}")
        return BlobMetadata(oid, type_raw.decode("ascii"), int(size_raw))

    def _begin(self, spec: str) -> BlobMetadata | None:
        if self._busy:
            raise GitError(
                "previous iter_chunks() has not been exhausted or closed"
            )
        self._write_request(spec)
        return self._read_header()

    def _expect_terminator(self, context: str) -> None:
        byte = self._stdout().read(1)
        if byte != b"\n":
            if not byte:
                self._fail_eof(context)
            self._broken = True
            raise GitProtocolError(
                f"missing newline after {context} content (saw {byte!r})"
            )

    def _discard(self, size: int) -> None:
        remaining = size
        while remaining > 0:
            data = self._stdout().read(min(self._chunk_size, remaining))
            if not data:
                self._fail_eof("blob content")
            remaining -= len(data)

    def _discard_quiet(self, size: int) -> None:
        """Drain a partially read blob after the consumer stopped, never raise."""
        try:
            self._discard(size)
            self._expect_terminator("blob")
        except (GitError, OSError, ValueError):
            self._broken = True

    # -- public API --------------------------------------------------------

    def metadata(self, spec: str) -> BlobMetadata:
        """Return ``(oid, type, size)`` for ``spec``.

        The content is drained (one chunk at a time) so the persistent stream
        stays synchronised; it is never retained.  Missing objects raise
        :class:`MissingBlob`.
        """
        header = self._begin(spec)
        if header is None:
            raise MissingBlob(f"no object for spec {spec!r}")
        try:
            self._discard(header.size)
            self._expect_terminator("object")
        except BaseException:
            self._broken = True
            raise
        return header

    def iter_chunks(self, spec: str, *, chunk_size: int | None = None) -> Iterator[bytes]:
        """Yield the blob's content in bounded slices.

        Each yielded value is at most ``chunk_size`` bytes (default: the
        stream's configured size).  The trailing newline is consumed before the
        final yield returns.  If the consumer stops early the remainder is
        drained to keep the protocol in sync.
        """
        size = self._chunk_size if chunk_size is None else chunk_size
        if size <= 0:
            raise ValueError("chunk_size must be positive")
        header = self._begin(spec)
        if header is None:
            raise MissingBlob(f"no object for spec {spec!r}")
        if header.type != "blob":
            # A content read of a commit/tree/tag is a caller error: fail closed
            # after draining so the stream remains usable.
            try:
                self._discard(header.size)
                self._expect_terminator("object")
            except BaseException:
                self._broken = True
                raise
            raise GitProtocolError(
                f"spec {spec!r} is a {header.type}, not a blob"
            )
        self._busy = True
        remaining = header.size
        try:
            while remaining > 0:
                data = self._stdout().read(min(size, remaining))
                if not data:
                    self._fail_eof("blob content")
                remaining -= len(data)
                yield data
            self._expect_terminator("blob")
        except GeneratorExit:
            if remaining > 0:
                self._discard_quiet(remaining)
            raise
        except BaseException:
            if remaining > 0:
                self._discard_quiet(remaining)
            raise
        finally:
            self._busy = False

    def sha256(self, spec: str) -> BlobDigest:
        """Return the SHA-256 of the blob's content and its size, streaming it."""
        digest = hashlib.sha256()
        size = 0
        for chunk in self.iter_chunks(spec):
            digest.update(chunk)
            size += len(chunk)
        return BlobDigest(digest.hexdigest(), size)

    def sha256_object(self, spec: str) -> BlobDigest:
        """SHA-256 of any object's raw content bytes (blob, tree, commit, tag).

        ``<rev>:<directory>`` resolves to a tree, and ``<rev>`` to a commit.
        The historical ``cat-file --batch`` helpers hashed whatever object a
        spec named, so digests that must stay comparable to records produced
        before this module existed use this method; :meth:`sha256` remains
        blob-only and still rejects other types.  Streaming is unchanged: only
        a few chunks are resident at once.
        """
        digest = hashlib.sha256()
        size = 0
        for chunk in self._iter_object_chunks(spec):
            digest.update(chunk)
            size += len(chunk)
        return BlobDigest(digest.hexdigest(), size)

    def _iter_object_chunks(self, spec: str) -> Iterator[bytes]:
        """Yield an object's content in bounded slices, without a type check."""
        header = self._begin(spec)
        if header is None:
            raise MissingBlob(f"no object for spec {spec!r}")
        self._busy = True
        remaining = header.size
        try:
            while remaining > 0:
                data = self._stdout().read(min(self._chunk_size, remaining))
                if not data:
                    self._fail_eof("object content")
                remaining -= len(data)
                yield data
            self._expect_terminator("object")
        except GeneratorExit:
            if remaining > 0:
                self._discard_quiet(remaining)
            raise
        except BaseException:
            if remaining > 0:
                self._discard_quiet(remaining)
            raise
        finally:
            self._busy = False

    def sha256_many(self, specs: Iterable[str]) -> dict[str, BlobDigest | None]:
        """Digest several specs in order, one blob at a time.

        Missing specs map to ``None`` (mirroring the callers this replaces);
        every other failure propagates.  Duplicate specs are hashed once.
        """
        result: dict[str, BlobDigest | None] = {}
        for spec in dict.fromkeys(specs):
            try:
                result[spec] = self.sha256(spec)
            except MissingBlob:
                result[spec] = None
        return result
