# Memory court + persisted Merkle root + incremental plan (2026-12-08)

**Status:** wires existing mechanisms; no producer/evidence change. Branch
`staging`, HEAD `2bf893e33` (uncommitted; this subagent does not commit).
**Files:** `forensics/tools/evidence_index.py`, `evidence_currency.py`,
new `memory_court.py`; tests `test_evidence_index.py` (+6),
`test_evidence_currency.py` (+1), new `test_memory_court.py`; this receipt.
No `src/`, `docker/`, `evidence/**`, pin or ledger change. Python/git only.

## A. Persisted Merkle root
Leaf set (`evidence-index/1:object_facts(oid,sha256)`): one leaf per
`object_facts` row, `leaf = SHA-256(b"evidence-index/1/leaf\x00" || oid_ascii ||
b"\x00" || sha256_ascii)`; `merkle.py` then sorts and applies its 0x00/0x01/0x02
domains. Empty set = `merkle.EMPTY_ROOT = SHA-256(0x02)`.
`put()`/object-fact `_discard()`/`_clear()` delete `merkle_root`,
`merkle_leaves`, `merkle_domain` in the *same* transaction (O(1) invalidation);
`close()` and `freshness_report()` persist the root with one O(n) pass.
API: `current_root()`, `persist_root()`, `verify_root() -> RootCheck`,
`proof(oid) -> ObjectProof` (self-verifying). `verify_root()` raises
`EvidenceIndexError` on a root or leaf-count mismatch; a missing/other-domain
root returns `matches=False` (nothing to compare, not a pass). Verified on the
court index: `matches=True leaves=3542`, one `proof(...).verify() == True`.
Tests: empty root defined, root stable across reopen and insertion order,
per-object proof, tampered row raises, new fact invalidates the stored root.

## B. Incremental plan (report-only, no skipping)
`Repo` records `spec -> oid` (`--batch-check`) and the object ids newly `put`
this run. `_freshness_report` builds `record -> [input object ids]` and calls
`incremental.affected_plan(edges, changed)`, reporting `changed_objects`,
`records_with_inputs`, `affected_records`, `unaffected_records`,
`must_reverify_records`, `cycles`, `skipped_records: 0`, `mode: report-only`.
**No record is skipped.** Currency also depends on `observed_at`/candidate and
the record's own bytes, not only its input object facts, so a fact-closure skip
would be unsound; the plan is reuse evidence, not a filter. All five named
suites and the court run show cold/warm classifications identical.

## C. `memory_court.py`
`run --cap 4G [--cold-warm] [--artifact PATH] -- CMD...` builds
`systemd-run --user --scope --quiet -p MemoryMax=<bytes> -p MemorySwapMax=0 --`
around an in-scope probe (`--probe`) that runs the target, then reports peak RSS
(`RUSAGE_CHILDREN`), cgroup-v2 `memory.peak`, `memory.events` (oom), elapsed and
exit code on a `MEMORY_COURT_JSON ` sentinel. The outer merges probe + metrics
(`blobs hashed`, hits/misses, plan counts, classifications, Merkle root) and
`--artifact` sizes, emitting one JSON document. Unit tests inject a mock runner;
systemd is not required for them. cgroup peak is the scope aggregate; peak RSS
is the target's `ru_maxrss` (they are distinct quantities).

### Observed court run (one command at a time)
Command: `memory_court.py run --cap 4G --cold-warm --artifact
/tmp/memcourt-2bf893e33/facts.sqlite -- /usr/bin/python3
forensics/tools/evidence_currency.py --root . --freshness --incremental-index
/tmp/memcourt-2bf893e33/facts.sqlite`. Host `available` 33 GiB; cap 4 GiB;
`oom_kill=0` both runs.

| run | elapsed | peak RSS | cgroup peak | blobs hashed | hits/misses | artifact B | changed objects | affected / unaffected records |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| cold | 23.212 s | 421,056,512 (401.6 MiB) | 390,000,640 (372.0 MiB) | 3542 | 0 / 7757 | 3,063,808 | 3542 | 37 / 42 (of 79) |
| warm | 20.019 s | 113,885,184 (108.6 MiB) | 110,379,008 (105.3 MiB) | 0 | 7757 / 0 | 3,063,808 | 0 | 0 / 79 |

Classifications identical cold/warm: `CURRENT=14, DRIFTED=13,
OBSERVED_ON_OTHER_LINEAGE=30, NO_OBSERVATION=1176, INCONSISTENT=22` (1255).
Merkle root identical both runs:
`48d048cb572df7ac7a697af25bff38ad3f5fa06957c8af1669bab83a1dda02c1`.
The count differs from the earlier receipt's 3548 at `d11358d0` because HEAD
moved; the invariant (cold == warm classification, warm hashes nothing) holds.

## D. Tests (actual, 4 GiB scope where run)
`test_evidence_index` **19**, `test_merkle` **13**, `test_incremental` **13**,
`test_evidence_currency` **28**, `test_memory_court` **10** — **83 ran, OK**.
`py_compile` clean for every changed module.

## Residual / limitations
- Root is unkeyed: tamper-evident, but a writer who rewrites the root defeats it.
- `current_root`/`proof` are O(n) transient hashes; 32 B/leaf persisted.
- Plan is report-only (B); unresolved/non-checkable inputs add no leaves.
- Court captures target stdout; cgroup peak needs cgroup-v2 `memory.peak`.

## NOT_RUN
Rust/cargo/clippy, Docker court, full unittest discovery, release/publish, and
any evidence/pin/ledger mutation. No commit or push.
