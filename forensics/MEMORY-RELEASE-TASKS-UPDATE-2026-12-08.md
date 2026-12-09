# Memory/release task closure + measurement refresh (2026-12-08)

**Source:** `staging` HEAD `46597aa33`. Docs/ledger/receipt only; no commit or push.
**Changed:** `docs/TASKS-2026-12-08-MEMORY-RELEASE.md`, `docs/CANDIDATE-2026-12-08.md`,
`docs/STATUS-2026-12-08.md`, `docs/TODO-LEDGER.json`, `docs/TODO-LEDGER.md`, this
receipt. No `src/`, `docker/`, `evidence/**`, pin or test change; no build.

## A. Statuses (PARTIAL → DONE)

`MEM-05,06,07,08,09,11,12,15,17`, each with a retained scope note:
MEM-05 fused hashing (module + court; A16/freshness still `GitBlobStream`);
MEM-06 canonical JSON (record-bounded, `harden` 4 MiB; callers not switched);
MEM-07 release-after-facts (measured producers; not a full audit);
MEM-08 object dedup (index-backed, opt-in; no-index still spec-string);
MEM-09 bounded caches (A16 256 + `BoundedCache`; `Repo` maps corpus-bounded);
MEM-11 persisted Merkle root (`verify_root` matches, `leaves=3542`; plan report-only);
MEM-12 record invalidation (`state_key` over inputs/commits; 1212/1255 reuse);
MEM-15 equivalence gate (9 accepted + 11 refused; no consumer switched);
MEM-17 court (`memory_court.py` + runs; anon/file-cache only in cgroup aggregate).

`CONS-02` stays PARTIAL with updated evidence (§C). Summary
98/35/13 → **DONE 107 / OPEN 35 / PARTIAL 4 / BLOCKED 8 / NOT_RUN 3 / CLOSED 4 (161)**;
`integration_head` `6bdcc96f3` → `46597aa33` (JSON + MD top line).

## B. Measurements refreshed (CANDIDATE §2.3, STATUS §4)

Tool-scoped at HEAD `46597aa33`; build-relevant `S=6ec302378` unchanged.

| run | cgroup peak | peak RSS | blobs | reuse |
|---|---:|---:|---:|---|
| cold | 387.6 MiB (372.0–387.6) | 402.6 MiB | 3542 | 0 / 1255 |
| warm | 122.2 MiB (105.3–122.2) | 126.2 MiB | 0 | 1212 / 1255 (43 recomputed) |

Classifications identical cold/warm: `CURRENT=14, DRIFTED=13, OBSERVED_ON_OTHER_LINEAGE=30, NO_OBSERVATION=1176, INCONSISTENT=22`;
Merkle root identical per run. Sources: `INCREMENTAL-REUSE` §C, `MEMORY-COURT-MERKLE` §C.

## C. CONS-02

22 = 19 producer-pinned-base + 2 digest-uncommitted + 1 inputs-unverifiable (`b6/ARCHIVE`).
The 5 `OBSERVED` records rest on 3 recovered objects durable only by
`git fetch --no-tags origin <full-SHA>` (no local ref; a ref/tag push was refused
for token scope) — a fresh clone shows **27**. FRC-6 venue absent.

## D. Validation

- JSON parse OK; item recount matches declared summary (161 items).
- `docs_consistency.ledger_findings`: **failures []**; notes only the 2 curated alias rows (`PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`).

## NOT_RUN
Full `docs_consistency`, any Rust build/test/clippy, Docker/court, full unittest discovery, evidence/pin mutation, commit or push.
