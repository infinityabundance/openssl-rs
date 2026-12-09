# RECEIPT — remaining-TODO plan — 2026-12-09

Planning/verification subagent. `staging` @ `090686c35`; candidate `6ec302378`. Python/git/docs only; no build, test, court, Docker or `--freshness`; nothing committed or pushed. Host `available` not measured for heavy work because no heavy command ran.

## Counts (JSON items, n=161)

- Before: DONE 107 / OPEN 34 / PARTIAL 4 / BLOCKED 9 / NOT_RUN 3 / CLOSED 4.
- After the `ENV-01` correction (plan §B/§F): DONE 106 / OPEN 34 / **PARTIAL 5** / BLOCKED 9 / NOT_RUN 3 / CLOSED 4.
- Non-DONE/CLOSED inventory: **51** (34 OPEN + 5 PARTIAL + 9 BLOCKED + 3 NOT_RUN). The brief's "107/34/4/9" shorthand omits CLOSED 4 + NOT_RUN 3; it is not a different total.

## Deliverables

- `docs/REMAINING-TODOS-2026-12-08.md` — all 51 rows by status with requirement, current evidence, exact next action, flags (a) no build, (b) build venue, (c) crates.io token, (d) Docker/court, (e) owner decision, and files touched.
- Ledger reference: `remaining_plan` field (JSON) and a line in `TODO-LEDGER.md`; the only status change is `ENV-01` DONE→PARTIAL, with its own evidence and the host observation cited.

## Batches executable here (Python/docs/git only; none claimed done)

- **P0** this plan/receipt + ledger reference (docs/JSON).
- **P1** `ACC-51` checklist → `ACC-52` mapping (docs from receipts; closing stays build-gated).
- **P2** `CBOM-DEPS` derive hybrid→base edges in `cbom_export.py` or record why the graph cannot supply them; `cbom_check.py`.
- **P3** `FORMAL-ARITH` lemma statements + proof plan (proving stays build/toolchain-gated).
- **P4** `DS-SAFECOMPAT-CURL` `consumer_closure.py` at the on-disk pair; court record only, no `SAFE_COMPATIBLE`.
- **P5** `SPLIT-EVIDENCE-REBIND-OWNERSHIP` reviewer adjudication (not the author).
- **P6** docs identity alignment to HEAD + the 805-test receipt; re-dirties `etp6/MANIFEST`, `--refreeze` last, A13 edge remains; owner sign-off.
- **P7** `EVIDENCE-REBASE-DECISION` (owner) → currency/circular/b85c closure + non-A13 `PROMO-05`, one ordered chain.
- **P8** `PERF-WORKLOAD-TIMED-OPS-DECLARATION` (owner) → edit `WORKLOADS.json` + regenerate five pins.
- Venue-gated, not runnable here: build `b` (REL-01..04, CI-STRATUM-PHASE24, PROMO-01/04, CONS-03, RT/SPLIT/SSL/CT/TLS13/PKI-PQ rows), token `c` (PROMO-02), Docker `d` (CI-PATH/CI-GUARD, courts), external/owner `e` (DIV-*, FRF venue, merge).

## Contradictions recorded (not repaired except `ENV-01`)

1. `ENV-01` DONE while its own evidence says installation was NOT performed; TASKS §11 says OPEN; host has `cargo`/`rustc`→`rustup`, no `rustup.real`. Corrected to PARTIAL.
2. TASKS lists REL-01 OPEN (ledger BLOCKED) and REL-06/REL-07 OPEN (ledger DONE, scoped to identity/document).
3. Identity headers: TASKS `46597aa33`, ledger/STATUS `4cba1f2e4`, HEAD `090686c35`, HANDOFF `e1c2c7228`; the declared tip is five commits behind HEAD (four evidence/forensics-only).
4. Count shorthand sums to 154 because CLOSED/NOT_RUN are omitted; the ledger summary names all six.
5. `TLS13-RESUMPTION-GROUP` says to store `session.kex_group`, but OPEN-TRIAGE-2026-12-05 records `record_session_kex_group` already wired; only the client PSK offer remains.
6. REL-06/REL-07 evidence cites `6bdcc96f3` and 14/13/30/22; STATUS at `4cba1f2e4` says 15/13/28/23.
7. `PROMO-05` mixes `inconsistent-at-base=5` with `23 INCONSISTENT`; different metrics, same number.
8. No summary-vs-recount contradiction; `FINAL-BLOCKERS-2026-12-08.md` agrees with STATUS §3/§7.

## Validation

- `json.load` parses `docs/TODO-LEDGER.json`; 161 items; `summary` equals the recount.
- `docs_consistency.ledger_findings` → `failures=[]`; one note (2 curated aliases `PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`).

## NOT_RUN

Full `docs_consistency.py` gate (A13 edge and the documented `etp6/MANIFEST` re-dirtying remain; this ledger edit adds the known re-dirtying and `--refreeze` was not run), any Rust build/test, courts, Docker, CT, performance, P1000, `--freshness`, and every batch in plan §E.

Diff bound: `docs/REMAINING-TODOS-2026-12-08.md`, this receipt, and the ledger pair (summary counts, `remaining_plan`, `ENV-01` correction). No other file changed.
