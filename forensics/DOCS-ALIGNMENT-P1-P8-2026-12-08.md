# DOCS-ALIGNMENT P1–P8 — 2026-12-08 (recorded 2026-12-09)
**Unit:** P6 docs identity alignment. `staging` HEAD `09366ef27`
(`09366ef276b928484d0af261a2bf9bb347c0b852`), candidate `6ec302378`. Docs/JSON
only: no build/test/court/`--freshness`, no commit or push; `src/` untouched.

## Files
- `STATUS-2026-12-08.md` — header → `09366ef27`; new §9 outcomes; §§3/3.1/4/6/7
  mark counts measured at `4cba1f2e4` and P8-stale; no gate-green claim.
- `CANDIDATE-2026-12-08.md` — header → `09366ef27`; P8 caveat and refreeze order.
- `CHECKPOINT.json` — `source_commit` → `09366ef27`; notes,
  `active_obligation.source_head`/statement, `docs_gate`, `next_task.note`.
- `TASKS-2026-12-08-MEMORY-RELEASE.md` — header → `09366ef27`; `REL-01` BLOCKED,
  `REL-06`/`REL-07` DONE (identity/document), `ENV-01` PARTIAL.
- `HANDOFF-2026-12-08.md` — header → `09366ef27`, body left as the historical
  `e1c2c7228` record.
- `REMAINING-TODOS-2026-12-08.md` — header → `09366ef27`; §F marked corrected;
  stale TLS13 line references removed.
- `TODO-LEDGER.json`/`.md` — `integration_head` → `09366ef27`; REL-06/07 evidence
  refreshed; TLS13 next/evidence corrected. No ledger status moved.
## Contradictions fixed
1. `REL-01`: TASKS OPEN → **BLOCKED** (ledger already BLOCKED).
2. `REL-06`/`REL-07`: TASKS OPEN → **DONE** (identity/document); ledger evidence
   refreshed from `6bdcc96f3`/`CURRENT=14…22` to `09366ef27`/`CURRENT=15…23`
   (measured at `4cba1f2e4`).
3. `ENV-01`: TASKS §11 OPEN → **PARTIAL** (documented, not installed).
4. `TLS13-RESUMPTION-GROUP`: `record_session_kex_group` already wired; only the
   client PSK/ticket offer remains. Status stays OPEN.
5. All five identity headers name `09366ef27`; candidate stays `6ec302378`.

## P1–P8 outcomes (full table in STATUS §9)
ACC-52 mapping **not complete** (0/6 §52 satisfied; missing link: candidate-bound
consumer execution). CBOM hybrid edges **refused** (graph cannot supply them;
projecting would add 5 false edges). Formal lemmas **stated, not proved**. Curl
closure **refused at a non-candidate pair** (`STALE_HASH` + `DANGLING_EDGE`).
Ownership INHERENT **ACCEPT-WITH-CONDITIONS** (C1–C6; not executed). Option D
**executed**, ETP SCC still **PARTIAL**. Perf declaration **corrected**
(`ECDSA_SIG_free` added). **P8 invalidates 12 `a11/SCAN.json` and 6
`a16/INVENTORY.json` references until the refresh.**

## Validation
- `json.load` on `CHECKPOINT.json` and `TODO-LEDGER.json`: **OK**; 161 items,
  summary == recount.
- `docs_consistency.ledger_findings`: **failures = []**; one pre-existing note
  (curated aliases `PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`).
- Full `docs_consistency.py` gate **NOT_RUN**; no gate-green claimed.

## Next order (not run here)
A13 build edge: rebuild `libcrypto.so.3` to `fd25cc9e…`, re-emit A13, then
`--refreeze` → `etp-t9`/`etp-t12` → A16 → A11 → gate; until then the gate stays red
and the A16/A11 populations are not current.
