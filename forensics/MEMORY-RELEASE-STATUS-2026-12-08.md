# Memory/release task status update (2026-12-08)

**Status:** docs-only; branch `staging`, HEAD `2cd99cbca`; no build/test, no
evidence/pin change, no commit/push. **Changed:** `docs/TASKS-2026-12-08-MEMORY-RELEASE.md`,
`docs/TODO-LEDGER.json`, `docs/TODO-LEDGER.md`, this receipt. **Build-relevant last
commit:** `6ec302378` (A16 producer), so `candidate(HEAD)=6ec302378`.

## Statuses changed (MEM-01..19)

| id | from | to | evidence (short) |
|---|---|---|---|
| MEM-01 | OPEN | DONE | A16 bounded `BlobFacts` LRU; `A16-BOUNDED-CACHE` §B/D |
| MEM-02 | OPEN | DONE | `batch_sha256` → `GitBlobStream`; `CURRENCY-STREAMING` |
| MEM-03 | OPEN | DONE | `_blob_digests` → `GitBlobStream`; `RECORD-IDENTITY-STREAMING` |
| MEM-04 | OPEN | DONE | `--freshness` streamed; cold 331 / warm 103 MiB; `INCREMENTAL-VERIFICATION` §E |
| MEM-05 | OPEN | PARTIAL | `hash_stream` fused, not wired; `STREAM-MODULES-SCALING` §B/D |
| MEM-06 | OPEN | PARTIAL | `canonical_json_digest` equivalence-proven, not wired; §C |
| MEM-07 | PARTIAL | PARTIAL | A16 path added; other producers not audited |
| MEM-08 | OPEN | PARTIAL | oid dedup in opt-in index; default still spec-string; `INCREMENTAL-VERIFICATION` §E |
| MEM-09 | OPEN | PARTIAL | A16 bounded; `BoundedCache` unwired; per-run caches remain |
| MEM-10 | OPEN | DONE | SQLite `evidence-index/1`; `INCREMENTAL-VERIFICATION` §A/D |
| MEM-11 | OPEN | PARTIAL | `merkle.py` tested; not persisted/used; §B |
| MEM-12 | OPEN | PARTIAL | `affected_plan` tested; not used to skip; §C |
| MEM-13 | OPEN | DONE | all six modules/tests exist; `GIT-BLOB-STREAM`; `STREAM-MODULES-SCALING` |
| MEM-14 | OPEN | DONE | persistent `cat-file --batch` reader; `GIT-BLOB-STREAM` |
| MEM-15 | OPEN | PARTIAL | equivalence gate built (9 accept / 11 refuse); no consumer switched §C |
| MEM-16 | OPEN | DONE | per-invariant evidence in task doc §6.3 |
| MEM-17 | OPEN | PARTIAL | synthetic court flat; RSS/cgroup/anon/file-cache/cold-warm not in-court §D |
| MEM-18 | OPEN | DONE | M0–M7 defined §6.1; current M4; M5–M7 not claimed |
| MEM-19 | PARTIAL | DONE | targets met, candidate-scoped §6.2 |

`MEM-07` stays PARTIAL (no audit across all producers). No DONE rests on a defect
citation alone: each cites a receipt/module/test.

## Counts (JSON recount = summary)

Before: DONE 77 / OPEN 61 / PARTIAL 8 / CLOSED 4 / NOT_RUN 3 / BLOCKED 8 (161).
After: **DONE 87 / OPEN 44 / PARTIAL 15 / CLOSED 4 / NOT_RUN 3 / BLOCKED 8 (161)**.

## Validation (observed)

- `json.load('docs/TODO-LEDGER.json')`: parses; 161 items.
- `docs_consistency.ledger_findings(json, md)`: **failures=[]**, 1 note (2 curated aliases, unchanged).
- `docs_consistency.py --negative-control`: **ok** (count and item-id perturbations both detected).
- Task doc: §6.1 M0–M7, §6.2 targets, §6.3 invariants, §6.4 `CURRENT` 11→5.

## NOT_RUN

Rust build/test, `cargo`, clippy, court/Docker, full unittest discovery,
`--freshness` re-run, evidence/pin mutation, commit/push.
