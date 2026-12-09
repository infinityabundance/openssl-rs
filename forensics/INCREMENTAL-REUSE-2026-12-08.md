# Record-level freshness reuse (MEM-12) — 2026-12-08

**Source:** `staging`, HEAD `38b0acb45` (uncommitted; no commit or push). **Changed:**
`forensics/tools/{evidence_index,evidence_currency}.py`, tests `test_{evidence_index,evidence_currency}.py`,
this receipt. No `src/`, `docker/`, evidence record, pin or ledger change; no Rust build.

## A. `record_states` (`evidence_index.py`)
`record_states(record_id PK, state_key, record_digest, observed_commit, candidate,
inputs_digest, classification, result_json)` is written in one `BEGIN IMMEDIATE`
transaction (WAL, `synchronous=FULL`). `RECORD_STATE_SCHEMA = "record-state/1"`: a
mismatch empties only `record_states` (object facts and their Merkle domain unchanged);
a `SCHEMA_VERSION` bump clears both. A malformed row is deleted, never served.
Counters: `state_hits/misses/invalid/writes/rebuilds`.

## B. State key (`evidence_currency.py`)
`state_key = SHA-256(canonical{STATE_KEY_VERSION, path, record-bytes sha256, resolved
observation commit, pre-work-marker, candidate(HEAD), ancestor(observed, HEAD),
inputs})`, where `inputs` is the sorted list of `(path, recorded sha256, oid@observed,
sha256@observed, oid@HEAD, sha256@HEAD)` for every declared input. `candidate(observed)`
is absent by design: it is a pure function of the immutable resolved commit. Reuse
requires an exact key match; otherwise the record is recomputed and the row replaced.
Reported as `records_reused` / `records_recomputed` / `records_unreusable`.

**Soundness.** Classification reads exactly: record bytes, resolved observation,
candidate at HEAD, observation ancestry, input content at the observation and at HEAD,
`candidate(observed)`, and `validate()` reasons. Each is in the key, or is a pure function
of a keyed value (`candidate(observed)`), or is guarded by a refusal (validation).
`STATE_KEY_VERSION` binds the key to the rule set.

**Refusals (fail closed, always recompute).** An input whose `(oid, sha256)` at the
observation or HEAD was not established this run (absent, unresolvable, non-indexable,
index error); a pre-work-marked record (identity overridden, not read from bytes);
`supersedes` present, or `subject_source == generated_at` (validation would resolve
commits or hash inputs outside the key); a malformed stored row, key/path/digest
disagreement, or unparsable result payload.

## C. Cold/warm on the real corpus (4 GiB cap)
`memory_court.py run --cap 4G --cold-warm --artifact ... -- /usr/bin/python3
forensics/tools/evidence_currency.py --root . --freshness --incremental-index ...`.
Host `available` **33 GiB**, cap **4 GiB**, `oom_kill=0` both runs.

| run | classifications | reused / recomputed / unreusable | states | blobs hashed | hits/misses | elapsed | peak RSS | cgroup peak |
|---|---|---|---:|---:|---:|---:|---:|---:|
| cold | CURRENT=14 DRIFTED=13 OBSERVED_ON_OTHER_LINEAGE=30 NO_OBSERVATION=1176 INCONSISTENT=22 | 0 / 1255 / 43 | 1212 | 3542 | 0 / 7757 | 24.15 s | 402.6 MiB | 387.6 MiB |
| warm | CURRENT=14 DRIFTED=13 OBSERVED_ON_OTHER_LINEAGE=30 NO_OBSERVATION=1176 INCONSISTENT=22 | 1212 / 43 / 43 | 1212 | 0 | 7757 / 0 | 20.70 s | 126.2 MiB | 122.2 MiB |

Classifications are identical cold/warm and match the expected population (1255); the
Merkle root is identical (`adef8fdd…`; facts unchanged); artifact 4,071,424 B. Warm
reuses **1212 of 1255** records with **zero** blob hashes; the 43 recomputations are
exactly the refused records. Warm elapsed is dominated by the shared passes
(reading/parsing 1,255 records, one `cat-file --batch-check` over 7,757 specs, index
lookups); reuse removes per-record classification and `git log` candidate work, not
those. `tree=dirty` is this subagent's uncommitted edits; classification reads HEAD.

## D. Tests (observed, 4 GiB scope, by name)
`test_evidence_index` **25**, `test_evidence_currency` **37**, `test_incremental` **13**,
`test_memory_court` **10** — all OK; `py_compile` clean. New tests: identical state
reuses; record-bytes/input-fact/candidate changes recompute; unresolved input never
reuses; evidence-only HEAD move keeps reuse; record-state and index schema bumps
rebuild; cold/warm results equal field-by-field for CURRENT, DRIFTED and NO_OBSERVATION.

## Residual
- The state cache is unauthenticated like the fact cache: a forged row carrying the
  *current* key is not detected. It is a cache, never evidence.
- A build-relevant commit moves `candidate(HEAD)` and invalidates every state (intended
  cost model); refused records (43) recompute every run; deleted records keep stale rows.

## NOT_RUN
Rust/cargo/clippy, Docker court, full unittest discovery, release/publish, and any
evidence/pin/ledger mutation. No commit or push.
