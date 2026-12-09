# Git blob stream — bounded-memory reader (2026-12-08)

**Status:** new module; no caller changed. **Source:** branch `staging`, HEAD
`5cb46a38d` (uncommitted; this subagent does not commit). **Files:**
`forensics/tools/git_blob_stream.py` (429 lines),
`forensics/tools/tests/test_git_blob_stream.py` (338 lines), this receipt.

## Design
One persistent `git -C <repo> cat-file --batch` child per stream. Each request
writes one spec line, flushes, reads a header (bounded to 4096 B), exactly
`size` content bytes, then the trailing newline. Content is consumed in 256 KiB
slices, so peak allocation is a few chunks, never the blob or the population.
stderr goes to a temporary file (a full stderr pipe deadlocks); no shell is
used. The class is a context manager: `close()` closes stdin, waits 10 s, then
terminates and kills, so the child is always reaped.

## API
- `sha256(spec) -> BlobDigest(digest, size)` — incremental, no materialisation.
- `iter_chunks(spec, chunk_size=...) -> Iterator[bytes]` — bounded consumer stream.
- `metadata(spec) -> BlobMetadata(oid, type, size)` — header plus drained content.
- `sha256_many(specs) -> dict[str, BlobDigest | None]` — one blob at a time,
  duplicate specs hashed once, missing specs mapped to `None`.

## Fail-closed cases (distinct exceptions)
| Case | Exception |
|---|---|
| `<spec> missing` (missing path, unknown ref, zero oid) | `MissingBlob` |
| malformed/oversized header, bad oid, unknown type, bad size | `GitProtocolError` |
| content read of a commit/tree/tag (drained first) | `GitProtocolError` |
| stream ends before header/content/terminator completes | `TruncatedBlob` |
| child exit non-zero, write to dead child, start failure | `GitError` |
Wrong-type reads, missing objects and early-stopped iterators leave the stream
synchronised; a suspended generator makes the next request raise rather than
desynchronise silently. Each public method returns a complete result or raises.

## Validation
`python3 -m unittest forensics.tools.tests.test_git_blob_stream -v`:
**14 ran, 14 passed, 0 failed (0.48 s)**, plus `py_compile`/AST parse. Fixture repository only; no Rust build; no caller touched.

Measured `tracemalloc` peak hashing an 8 MiB blob over 5 consecutive runs:
`[525184, 525248, 525216, 525216, 525216]` bytes — **max 525,248 B ≈ 0.501 MiB**
(chunk 262,144 B). Repeated runs do not grow; the 8 MiB digest and size match
`hashlib.sha256` and `git cat-file -s`/`-p`. Tests also cover text, binary,
empty, 64 KiB chunk bounds, missing/invalid specs, truncated content, malformed
headers, unknown type/bad size, non-zero exit, reaping (`/proc/<pid>` gone),
idempotent close and an unchanged worktree file set.
## Next callers to migrate
1. `forensics/tools/evidence_currency.py::GitRepo.batch_sha256` — currently
   `capture_output=True` over the whole population.
2. `record_identity.py::_blob_digests` and `consumer_closure.py::git_blob_hashes` — same pattern.
3. A16 cache: `evidence/a16/build_evidence.py::_candidate_blob`/`_blob_reader`
   uses `lru_cache(maxsize=None)` retaining full blob bytes; digest-only paths
   can stream (paths that need bytes stay a separate content consumer).
4. `preservation.py::iter_blobs` streams per blob but yields
   full `bytes`; `iter_chunks` removes the per-blob materialisation.

`metadata()` intentionally content-drains (permitted by the brief) to keep the
single batch stream in sync. Not thread-safe. The `MEM-13` ledger row is not
edited: this batch is scoped to module/tests/receipt, so `evidence_stream.py`
and `bounded_cache.py` remain absent and `MEM-13` stays open.
