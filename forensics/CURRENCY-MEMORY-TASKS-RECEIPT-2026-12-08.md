# Receipt — memory/release task list and ledger append (2026-12-08)

Source: `staging` @ `497d7cfad`; ledger `integration_head` `b198cbdf3`; last
build-relevant `c9eac5264`; `src_fingerprint 68897a0d…`. Docs/Python inspection
only — no build, court, Docker, `--freshness`, commit or push.

## Files (bytes / lines)
- `AGENTS.md` 57,114
- `docs/TODO-LEDGER.json` 200,378 / 1,030; `docs/TODO-LEDGER.md` 162,115 / 260
- `docs/HANDOFF-2026-12-08.md` 15,815 / 217; `docs/CHECKPOINT.json` 146,194 / 1,718
- `forensics/tools/evidence_currency.py` 68,999 / 1,679
- `forensics/tools/record_identity.py` 18,552 / 524
- `evidence/a16/build_evidence.py` 46,887 / 1,346
- `forensics/tools/harden.py` 54,477

## Defects (exact)
- `build_evidence.py:802` `@lru_cache(maxsize=None)` on `_candidate_blob`; `:825`
  returns `result.stdout` — unbounded raw-blob cache.
- `evidence_currency.py:440-481` `batch_sha256`: `capture_output=True` `:448-454`,
  `io.BytesIO(completed.stdout)` `:455`; loop `:471-479` chunks memory, not the pipe.
- `record_identity.py:390-430` `_blob_digests` via `_git_bytes` (`:366-379`,
  `capture_output` `:371-373`), `io.BytesIO(out)` `:401`.
- `evidence_currency.py:412-428` `dirty_paths` applies `text[3:]` to every NUL field
  — rename source path corrupted; both endpoints not handled.
- `record_identity.py:356-358` `canonical_record_digest` materialises the record via
  `_canonical_bytes` (`:338-341`) — not streaming.

## Existing streaming path
Streaming exists for the corpus parse, not git blobs. `classify()` drops each record
(`evidence_currency.py:611-645`, `afdf9a227`, "4.08 GB to 256 MiB");
`evidence_graph.build_graph` likewise (`b73730aca`). `freshness_report()` (`:877`)
streams the corpus but hashes via buffered `repo.batch_sha256(specs)` at `:994`
(`Repo._run` captures full output `:316-328`). The 14.08 GiB `--freshness` peak is
buffered cat-file output: `--freshness` does not use a streaming blob path.

## Ledger changes
- JSON: `statuses` gains `PARTIAL`; `summary` total 161, DONE 77, OPEN 61, PARTIAL 8,
  BLOCKED 8, NOT_RUN 3, CLOSED 4. Appended 41 items: `MEM-01..19` (19), `REL-01..07`
  (7), `PROMO-01..05` (5), `CONS-01..03` (3), `EVMECH-01..06` (6), `ENV-01` (1).
  No existing status changed.
- MD: summary updated; §K adds 41 rows, one per id.

## Validation (observed)
- JSON parses; 161 items; ids unique; recount matches `summary`.
- MD projection: five counted statuses and total match; no JSON id lacks a row;
  `PARTIAL` is accepted by `docs_consistency.py:1089-1092`.

## NOT_RUN
Any Rust build/test, court, Docker, CT gate, or `evidence_currency.py --freshness`
(14.08 GiB; `AGENTS.md` §6.1).
