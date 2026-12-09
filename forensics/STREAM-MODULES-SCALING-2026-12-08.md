# Stream modules and scaling court (2026-12-08)
**Status:** new modules/tests; **no production caller changed**. Branch `staging`,
HEAD `17a809326`. No commit, push, evidence record, pin or ledger edit; Python/git
only, no Rust build, named tests only.
**New:** `forensics/tools/bounded_cache.py`, `forensics/tools/evidence_stream.py`,
`forensics/tools/tests/{test_bounded_cache,test_evidence_stream,test_memory_scaling}.py`,
this receipt.

## A. `BoundedCache`
- Explicit `max_entries` (deterministic LRU, oldest evicted first) and
  `max_value_bytes` (approximate `sys.getsizeof` sum, traversal bounded by
  `scan_depth`, default 4).
- `bytes`/`bytearray`/`memoryview` refused as values **and keys**, including in
  shallow containers and simple value-object slots/`__dict__`; opaque objects
  refused. Validation precedes mutation, so a refused insert leaves the old value.
- `stats()` -> frozen `CacheStats` (entries, bounds, hits, misses, insertions,
  evictions, rejections, cached bytes); `clear()` empties entries and counters;
  `put()` returns evicted keys. Not thread-safe; not a general object store.

## B. `evidence_stream`
- `hash_stream(stream, chunk_size=262144)`: file-like, bytes-like or chunk
  iterable -> frozen `StreamFacts(digest, size, media_type)`. One pass retaining
  only SHA-256 state, length, a needle tail and a 3-byte BOM buffer; it does not
  close a file-like stream.
- Media: Sigstore prefix `application/vnd.dev.sigstore.bundle` (constant shared
  with `sigstore_bundle`/A16; matched across chunk boundaries and across chunks
  shorter than the prefix) > `application/json+bom` (UTF-8 BOM then `{`/`[`) >
  `application/json` > `application/octet-stream`. Classification is not validation.
- `canonical_json_digest(bytes | path, *, max_bytes, max_depth, integer_bits)`:
  no parsing reimplementation -- `harden.loads` then
  `record_identity.canonical_record_digest`; a path is read once and released.

## C. Equivalence (observed)
Against `record_identity.canonical_record_digest(harden.loads(...))`:
- 9 accepted fixtures (nested, raw/escaped unicode, in-range large int, float,
  top-level array/scalar, empty object, whitespace): identical digests.
- 11 refused fixtures (duplicate key, malformed, NaN/Infinity/-Infinity, BOM,
  trailing data, `-0`, leading `+`, invalid UTF-8, lone surrogate): both raise
  `harden.Refusal` with the **same code**.
- `2**80` refused by both at `integer_bits=64`, accepted with equal digests at
  `128`; key order and whitespace do not change the digest.

## D. Scaling court (`tracemalloc` peak)
64 KiB JSON members through `hash_stream` + a 32-entry cache (512 B value bound),
one run per population, `MemoryMax=4G`:

| members | bytes | peak | elapsed | entries/evictions |
|---:|---:|---:|---:|---:|
| 10 | 655,360 | 200,741 B | 0.001 s | 10 / 0 |
| 100 | 6,553,600 | 213,320 B | 0.005 s | 32 / 68 |
| 1,000 | 65,536,000 | 209,136 B | 0.047 s | 32 / 968 |

Peak is flat: 1,000 members (100x population, 100x bytes) peak within 12,579 B of
the 10-member run, far below the 4 MiB bound. Digests match `hashlib.sha256`;
members classify as JSON; the Sigstore prefix is detected with the split inside a
256 KiB boundary and with 3-byte chunks.

## E. Tests (actual)
- `test_bounded_cache` + `test_evidence_stream` + `test_memory_scaling`:
  **35 ran, 35 OK** (0.107 s).
- `test_record_identity`: **17 ran, 17 OK** (0.295 s); the earlier `test_control_c` failure did not reproduce here.
- `test_evidence_currency`: **11 ran, 11 OK** (0.348 s).
- All under `systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0`;
  `free -g` before: available **37 GiB** (cap 4, reserve 33). No OOM.

## Limitations
JSON handling is **record-bounded**, not corpus-bounded (`harden.loads`, default
`max_bytes` 4 MiB). Media classification reads a prefix/containment, not a
document. The cache content scan is shallow and its size bound approximate, so it
is not safe for arbitrary objects. `hash_stream` is single-threaded.

## NOT_RUN
Rust build/test, `cargo`, court/Docker, full-suite discovery, evidence/pin/ledger
mutation, and production wiring. Neither module is imported by a production caller.

## Next
Wire `canonical_json_digest` into per-record hashing (`evidence_currency`/
`record_identity`) and `hash_stream` + `BoundedCache` into the A16 fact path, one
consumer at a time with the existing differential before each; MEM-05/06/09/13/17
stay open until then.
