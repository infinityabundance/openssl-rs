# REL-05 / EVMECH / CONS-01 status and candidate doc — 2026-12-08

**Source:** `staging` HEAD `eaf057dbe` (evidence tip); build-relevant candidate
`6ec302378`. Docs-only: no Rust build/test, no court/Docker, no evidence or pin
change, no commit/push. **Changed:** `docs/TASKS-2026-12-08-MEMORY-RELEASE.md`,
`docs/TODO-LEDGER.{json,md}`, `docs/CHECKPOINT.json`, new
`docs/CANDIDATE-2026-12-08.md`, this receipt. No `evidence/**` file touched.
## Statuses changed (each cites a receipt)

| id | from → to | evidence |
|---|---|---|
| EVMECH-01 | OPEN → DONE | two independent worktrees, byte compare, `NONDETERMINISTIC` on difference (`SNAPSHOT-ISOLATION` §A/E) |
| EVMECH-02 | PARTIAL → DONE | write denial verified; `unshare`+`mount --bind`+`remount,ro` selects on `EROFS`; restricted env (§B/C) |
| EVMECH-03 | OPEN → DONE | `PREPARED→PROMOTING→COMMITTED`/`ROLLED_BACK` journal, one promotion, recovery before dirty guard (`TRANSACTIONAL-EVIDENCE`) |
| EVMECH-04 | OPEN → DONE | closure bound to `(path,sha256)`; committed vs overlay sources; exit-2 refusals (`DIGEST-PREREQUISITE-CLOSURE` §A–C) |
| EVMECH-05 | OPEN → DONE | `parse_porcelain_v1_z` returns both rename endpoints; temp-repo proof + old-slice control (`DIRTY-TREE-NUL-PARSING`) |
| EVMECH-06 | PARTIAL → DONE | `_overlay_identity(commit, overlays)`; manifest `overlayIdentity`+`overlay[]` (`SNAPSHOT-ISOLATION` §D) |
| CONS-01 | OPEN → DONE | index/Merkle/closure cold/warm equivalence: cold 3,548 hashed/24.77 s/331 MiB, warm 0/21.11 s/103 MiB, same classes (`INCREMENTAL-VERIFICATION` §A–C/E) |
| REL-05 | PARTIAL → DONE | ordered re-observation at `6ec302378`; final CURRENT=12/DRIFTED=13; pins 10/0/0 (`CHAIN-FINAL-*`) |

`REL-04` stays **PARTIAL**: ABI fingerprint re-emitted/current (`ABI-FINGERPRINT-REEMIT`;
`--check` PASS, agree=372/disagree=0), but the single-ownership witness audit and
split-DSO build/L4-L7 evidence are build-venue `NOT_RUN`. `REL-01/02/03/06/07`, `PROMO-*`, `CONS-02/03` unchanged.
**Open sub-decision named:** literal Option D (`generated_at` beside the observed
identity) is **not** adopted (2 evidence files carry it); the generic rebase
remains the separate `EVIDENCE-REBASE-DECISION` row.
## Candidate doc and checkpoint fields

- `docs/CANDIDATE-2026-12-08.md`: identity (`6ec302378`, tip `eaf057dbe`,
  `src_fingerprint 68897a0d…`), measured results (CURRENT/DRIFTED, A16 1285/1285,
  A11 1288/1288/1109 strict, memory peaks, test counts), explicit **NOT
  re-measured** list (library suite, courts, CT, performance, split build).
- `CHECKPOINT.json`: `source_commit` → `eaf057dbe…`; `active_obligation` →
  `CANDIDATE-2026-12-08-MEMORY-RELEASE` (old record in `prior_active_obligation`);
  CT `evidence_applicability` rows annotated “NOT executed”; `next_task` →
  CONS-02 / REL-06 / REL-07 / PROMO blockers (old under
  `superseded_next_task_2026_12_08`); `deferred_next_task` points at the doc.
## Validation (observed)

- `json.load(docs/CHECKPOINT.json)`: OK, 42 top-level keys.
- `json.load(docs/TODO-LEDGER.json)`: OK, 161 items; summary == recount:
  **DONE 95 / OPEN 39 / PARTIAL 12 / BLOCKED 8 / NOT_RUN 3 / CLOSED 4 (161)**.
- `docs_consistency.ledger_findings(json, md)`: **failures=[]**; one note = the
  same 2 curated aliases (`PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`), unchanged.
- Diff bounded to `docs/` plus this receipt (4 modified, 2 new files).
## NOT_RUN

Rust build / fmt / clippy / `cargo test --lib`; CI, downstream, curl and OpenSSH courts; CT
execution; competitive performance; split-pair build/link; full unittest discovery (§24.3);
real production re-emission; `src_fingerprint` recomputation (quoted, unchanged since `a86024f45`).
