# Evidence rebase decision — executed (2026-12-08, recorded 2026-12-09)

Read-only adjudication. Verification HEAD `286598608` (`staging`); the decision was executed at the chain identities below. Docs/JSON only: no build, no court, no evidence record changed, no commit/push.

## A. Options and evidence

| option | statement | evidence / viability |
|---|---|---|
| **A** | Re-base every record onto one identity and re-earn it | Not viable as a blanket: only `etp-t4/SAFETY-SITES` declares its *generation* commit; 12/16 are observation points, 3 pre-work markers. Re-stamping is false for 15/16 (`RE-FREEZE-PLAN §Identity fields`). |
| **B** | Verify each record at its declared base, records unchanged | Not viable: for A15/A17/B8 the base is a pre-work marker (record/producer absent; `PIN-RECONCILIATION §C`); reproduction at declared identities failed for A19 0/4, A20 2/4, A16 2/3 (`§B`). |
| **C** | Verify at each record's introducing commit | Not a clean fix: `--identity=introducing` leaves 19 records that never reproduce even at their introducing commit (`RE-FREEZE-PLAN §Executed introducing-identity experiment`). |
| **D** | Keep `observed_at`, add `generated_at`; verify at `generated_at` | Only option consistent with field meaning (generated-at 1, observed-at 12, pre-work 3). Executed in its ordered re-observation form. |

## B. Decision actually executed — Option D (ordered re-observation)

Not a proposal: the chain ran and installed its records. `ABI-fingerprint → B8+A19 @ S=942d80987 → A20+A21 @ S=a45da79c5 → A16 @ S=f77f1b08d → A11 @ S=1550dedf5`, then the etp6/MANIFEST refreeze and A16/A11 re-pins. Each pass recorded an **overlay identity** and a **digest-bound closure**: B8/A19 overlay `d95e82b7` (deps 2, entries 2, committed 2); A20/A21 `990a51c7` (13/60); A16 (16/131); A11 (17/136); determinism `runs=[0,0]`; `pin_resolvability --strict` `resolved=10 missing=0 drift=0` at each S.

`CURRENT` is candidate-based: a record declaring S is current iff S is an ancestor of HEAD and `candidate(S)==candidate(HEAD)` (candidate = newest build-relevant commit ≤ rev; `src`, `Cargo.toml/.lock`, `build.rs`, `evidence/*/build_evidence.py`). Final measured set at `52cba1ea5` (candidate `6ec302378`; identical at `4cba1f2e4`): **CURRENT=15, DRIFTED=13, OBSERVED_ON_OTHER_LINEAGE=28, NO_OBSERVATION=1176, INCONSISTENT=23**; DRIFTED changed inputs 0/13.

## C. Achieved / residual (explicit)

- **Achieved:** the six chain generators plus ABI fingerprint re-observed at a real declared identity; member digests verified against S blobs and installed tree (A16 1285/1285, A11 1288/1288); CURRENT rose 12→15 after the manifest refreeze.
- **Build-gated — A13:** recorded DSO `fd25cc9e` vs on-disk `0ba5490f`; needs the rebuild then `build_evidence.py` (not run).
- **Not re-observed (non-chain families):** a12/a14/a18/a22/a23/a24, b3/b5/b6/b7, frc*, performance-frontier, etp-t6/etp-t12, plus the new `etp-t9/DEPENDENCIES` inconsistency. They remain DRIFTED/INCONSISTENT, named, not suppressed.
- **Caveat:** the literal two-field `generated_at` beside `observed_at` is **not universally adopted** (2 evidence files carry it); the executed form advances `observed_at`/pins by re-observation.

## D. Adjacent cycle items (verified, not inflated)

- **EVIDENCE-CIRCULAR-DEPENDENCY-ETP → PARTIAL, not DONE.** The ETP 8-node SCC is unchanged: `claims`→`RECONCILIATION` (`b8c11c86`, current) and `TRACEABILITY.hazard_register`→`HAZARDS` (`2d777b12`, current) hold, but `RECONCILIATION.traceability.sha256_after` `8ce6881f` ≠ current TRACEABILITY `84d65171`; the two prescribed record edits were not applied. The separate proven results — the etp6 MANIFEST→consumer cycle does not exist (`MANIFEST-CYCLE-RESOLUTION`) and the tools↔evidence cycle was broken by pins-as-data + runtime-derived test identity (`TOOL-EVIDENCE-CYCLE`) — do not discharge the ETP SCC.
- **EVIDENCE-LATENT-CYCLE-B85C → OPEN (latent).** The b85c ledger still carries stale `freeze_sha256` `63169cd1` (current freeze `b08131b1`); the producer fix was not applied. Unrelated to the etp6/tool cycles.

## E. Ledger changes and validation

`EVIDENCE-REBASE-DECISION` OPEN→**DONE**; `EVIDENCE-CURRENCY-CLASSIFICATION` OPEN→**DONE**; `EVIDENCE-CIRCULAR-DEPENDENCY-ETP` OPEN→**PARTIAL** (residual named); `EVIDENCE-LATENT-CYCLE-B85C` stays **OPEN** (latent). Counts `DONE 108 / OPEN 31 / PARTIAL 6 / CLOSED 4 / NOT_RUN 3 / BLOCKED 9` (161).

`json.load(docs/TODO-LEDGER.json)`: OK, 161 items, summary == recount. `docs_consistency.ledger_findings(json, md)`: **failures=[]**, one note (the 2 curated aliases `PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`), unchanged.
**NOT_RUN:** Rust build/fmt/clippy/test, courts, freshness re-scan, A13 rebuild, full unittest discovery. This receipt claims no promotion and no gate-green.
