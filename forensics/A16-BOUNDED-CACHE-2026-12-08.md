# A16 producer — bounded fact cache (2026-12-08)

**Status:** source-only, uncommitted. Branch `staging`, HEAD `f3ebf7dc4`. No evidence record written; no commit/push; no Rust build; Python/git only.
**Changed:** `evidence/a16/build_evidence.py`, `forensics/tools/tests/test_a16_identity.py` (mock target only), `forensics/tools/tests/test_a16_fact_cache.py` (new), this receipt.

## A. Facts needed per blob, and every call site

| caller | needed | note |
|---|---|---|
| `source_identity` (3 calls/build) | sha256 digest | `tool` + `delegatedTools` |
| `_record_digests` | sha256 digest | three A16 records |
| `_require_executed_tools` | exact bytes | 3 small tools; byte equality kept |
| `_prior_record` | bytes → `json.loads`, released | one record |
| `_blob_reader` → `sb.inventory`/`freeze_population`/`verify_population` | bytes per member | consumer hashes/parses one blob at a time |

Cached facts are only **digest, size, `has_bundle_prefix`**. A git object id is needed by no caller or emitted field, and `GitBlobStream.sha256()` returns only digest/size; an oid would need a second `metadata()` request, so it is absent.
No parsed JSON projection is cached: `sigstore_bundle` is the inventory authority and parses each materialised blob itself, releasing it immediately; the producer has no fact consumer for a projection.

## B. Design

- Deleted `@lru_cache(maxsize=None)` and `_candidate_blob`; the old cache retained the whole ~2.28 GB population (module peak 6.50 GiB; in-process determinism 4.30 GiB, AGENTS §6.1).
- `BlobFacts` is immutable, `__slots__`-scalar, and its constructor raises `TypeError` for any `bytes`/`bytearray`/`memoryview`; it cannot hold content.
- `_FACTS` is an `OrderedDict` LRU bounded at `_FACT_CACHE_MAX = 256` with oldest-first eviction. Seven distinct keys are needed (3 tools + 3 records + prior record); 256 is headroom, independent of population.
- `_facts_from_stream` fuses sha256, size and `_PrefixProbe` in one streamed pass; the probe detects `application/vnd.dev.sigstore.bundle` across 256 KiB chunk boundaries with a 32-byte tail.
- `_candidate_bytes` and `_blob_reader` stream through `GitBlobStream` and retain one blob at most; `_blob_reader` holds one persistent child, closed in `build` and `_declared_population` (`finally`).
- Missing/unreadable objects still raise `SystemExit` with the previous fail-closed message; identity validation is unchanged.

## C. Semantics and expected output deltas

Membership logic, JSON structure, digests, sizes and refusals are unchanged: `test_two_runs_are_byte_identical_and_match_committed` emits bytes identical to the committed records at `FULL_COMMIT`.

At a **fixed source commit**, A16 output is unchanged. No A16 field hashes `evidence/a16/build_evidence.py`: `sourceIdentity.tool` names `sigstore_bundle.py` (plus `harden.py`, `dsse.py`). Re-emitting at the new commit `S` changes only `sourceIdentity.baseCommit`/`baseCommitShort` in the three records; tool digests do not change.
The producer **is** build-relevant to the currency/A11 candidate rule (`evidence_currency.BUILD_RELEVANT_PATHS` includes `evidence/*/build_evidence.py`), so A11 must be re-emitted.

## D/E. Tests and measurement

- `test_a16_fact_cache`: **10 ran, 10 OK** (bytes-free facts, max-plus-16 eviction, repeated lookup returns the same object, cross-chunk probe, 8 MiB bound, 50-member synthetic population).
- `test_a16_identity`: **10 ran, 10 OK**.
- `test_sigstore_bundle` named controls (identity, determinism in process, two-run byte equality, location independence, frozen population, growth, parsing): **23 ran, 23 OK**. No test was skipped or refused; none requires the working-tree producer to equal a commit (only the three hashed tools are checked, and they are untouched).
- `tracemalloc`, new fact path: 8 MiB blob peak **920,644 B** (0.88 MiB); 10×1 MiB peak **923,215 B**; 50×1 MiB peak **937,663 B**; cache current 17,386 B for 50 facts. Peak is flat (+14,448 B for 5× population).
- Real population, `build(FULL_COMMIT)` twice in one process (1285 members, ~2.28 GB streamed twice): `VmHWM` **90,824 KiB** (88.7 MiB) from 24,172 KiB. `ru_maxrss` is unusable (the tool parent's hiwater is inherited).
- A real producer run (`main` writing records) is deferred to the post-commit re-emission; the existing test's `main` runs wrote only to temp directories at the committed `FULL_COMMIT`.

## F. Next sequence (post-commit; orchestrator)

1. Commit `S` (producer + tests + this receipt).
2. `python3 evidence/a16/build_evidence.py --out evidence/a16 --source-commit <S>`.
3. Commit `S1` (the A16 records).
4. `python3 evidence/a11/build_evidence.py --out evidence/a11 --source-commit <S1>`.

## NOT_RUN

Full test suite; Rust/cargo/court/Docker; mutation of evidence, pins or ledger; producer re-emission (deferred to step 2); `preservation.iter_blobs` streaming (named in `forensics/GIT-BLOB-STREAM-2026-12-08.md`; out of scope).
