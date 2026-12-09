# Incremental verification — facts index, Merkle tree, closure (2026-12-08)
**Source:** `staging`, HEAD `d11358d09904b5cdd8d6d2b4f8c270d3bf022cbb`
(uncommitted; this subagent does not commit or push).
**Changed:** `forensics/tools/{evidence_index,merkle,incremental}.py`; tests
`test_{evidence_index,merkle,incremental}.py` and `test_evidence_currency.py`
(+3); `evidence_currency.py` (opt-in wiring); this receipt. No `src/`, `docker/`,
evidence record, pin or ledger change. Python/git only; no Rust build.

## A. `evidence_index.py` — facts only
Schema `evidence-index/1`: `object_facts(oid PK, sha256, size, media_type)` and
`commit_paths(commit_id, path, oid, PK(commit_id,path))`. Six short columns; no
blob/buffer/document column. `put()` writes both rows in one `BEGIN IMMEDIATE`
transaction on a WAL database with `synchronous=FULL`, so an interrupted write
leaves the whole fact or none. `facts_for(spec, expected_oid=, expected_size=)`
serves a row only when it is internally valid and agrees with a content-free
`git cat-file --batch-check` observation; disagreement removes the row.
`batch_object_checks()` runs one child and reads no content. `invalidate()`,
`rebuild()`; a schema-version mismatch rebuilds (a cache, never an authority).
`stats()` reports rows, hits, misses, writes, conflicts, rebuilds,
`index_errors`. Interrupted-write test: one transaction then `os._exit(1)`
leaves no fact on reopen.

## B. `merkle.py`
Leaf `SHA-256(0x00||digest)`, node `SHA-256(0x01||left||right)`, empty root
`SHA-256(0x02)` — three disjoint domains. Odd nodes are promoted unchanged (no
duplicate-last ambiguity); duplicate values are distinct positions. Stores only
the sorted 32-byte digests plus the 32-byte root. `inclusion_proof(index)` is
positional; tampered sibling, wrong root, absent leaf or malformed proof returns
`False` (no exception). `streaming_root(iterator)` requires sorted input,
rejects out-of-order input, keeps an O(log n) binary-counter frontier, and
agrees with the level-by-level root for 0..16 leaves; 1,000-leaf proofs verify.

## C. `incremental.py`
Edges are `node -> dependencies` (the freeze graph's natural direction).
`reverse_closure` is a visited-set BFS over reverse edges, so cycles terminate.
`affected_plan` returns `changed`, `affected`, `must_reverify` (affected minus
changed leaves), a dependencies-first `order`, and every non-trivial SCC or
self-loop as `cycles`. SCCs use iterative Kosaraju (no recursion limit),
components are sorted and the condensation reversed, so ordering is
deterministic; a 2,000-node cycle terminates. Shuffled edge input gives an
identical plan; acyclic order satisfies every edge.

## D. Wiring (opt-in, default off)
`freshness_report(root, *, index_path=None)`; `--incremental-index PATH`
requires `--freshness`. With `None` the streaming path and output are unchanged
and the index metadata block is omitted. With a path, each full-commit spec is
resolved by one `--batch-check`; a hit returns the stored sha256 only when oid
and size agree, a miss is hashed once per object id and recorded. An index open
failure is exit 2 (fail closed); a per-fact write failure warns once and keeps
the correct in-memory digest. Abbreviated/`HEAD` specs fall back to streaming
and count as `index_ineligible`.

## E. Equivalence and measurement (one run at a time, 4 GiB cap)
Command (cold then warm, same path): `systemd-run --user --scope -p MemoryMax=4G
-p MemorySwapMax=0 /usr/bin/python3 forensics/tools/evidence_currency.py --root .
--freshness --list --incremental-index /tmp/.../facts.sqlite`; `free -g` before:
available **36 GiB**, cap **4 GiB**, no OOM.

| run | class counts | blobs hashed | hits / misses | elapsed | child RSS | cgroup `memory.peak` |
|---|---|---:|---:|---:|---:|---:|
| cold | C5 D20 O25 N1176 I29 | **3548** | 0 / 7779 | 24.77 s | 391,500 KiB (382 MiB) | 347,529,216 B (331 MiB) |
| warm | C5 D20 O25 N1176 I29 | **0** | 7779 / 0 | 21.11 s | 112,064 KiB (109 MiB) | 108,302,336 B (103 MiB) |

Cold hashed 3,548 unique objects (7,779 specs); warm hashed none and served
7,779 facts. Index footprint 3,026,944 B. A third, no-index run at this HEAD
produced identical counts (1,255 scanned), so the index changes cost, not
classification.

**Baseline note (measured).** The quoted `CURRENT=11, DRIFTED=14` belongs to
HEAD `5b7481e92` (candidate `ffb7ec4`). This HEAD contains build-relevant
`6ec302378`, so `candidate(HEAD)=6ec302378` and six observations at `ffb7ec4`
are now `DRIFTED`: 11→5 CURRENT, 14→20. Cold, warm and no-index agree.

## F. Tests (observed)
`test_evidence_index` **13**, `test_merkle` **13**, `test_incremental` **13**,
`test_evidence_currency` **14** — `Ran 53 tests ... OK` under
`systemd-run --scope -p MemoryMax=4G`, `-W error::ResourceWarning`.
`py_compile` clean for all changed modules.

## Limitations and invalidation
- Cache, not authority, not authenticated: transactions prevent partial writes,
  but a corrupted sha256 row that keeps a valid oid/size is not detected.
  Callers pass the git-observed oid and size (the freshness path does).
- Only full 40/64-hex commit specs are indexed; `(commit,path)` is immutable, so
  a link cannot go stale for a fixed commit; new HEADs use new keys.
- `media_type` defaults to `application/octet-stream`; it classifies nothing.
- Merkle proofs cost O(n) transient hashes; only 32 B/leaf is retained.
  `streaming_root` requires sorted input.
- `incremental` consumes a caller-supplied edge map; path→leaf mapping is not
  implemented here.
- `--freshness` writes the named cache only when the flag is used.

## Remaining P3
Wire the index into `classify`/`negative_control` and the independent blob
hashers; derive closure edges from the freeze graph plus a path→leaf map;
persist Merkle roots; add a row checksum if tampering is in scope.

## NOT_RUN
Rust/cargo/clippy, court/Docker, full unittest discovery, release/publish, and
any evidence/pin/ledger mutation. No commit or push.
