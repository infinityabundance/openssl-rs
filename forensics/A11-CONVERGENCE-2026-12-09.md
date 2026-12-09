# A11 convergence re-emission — 2026-12-09 (S = `24545019b`)
S = `24545019b5c58e5a0c5b177d16827a425e686fec` (branch `staging`, HEAD = S). No commit/push.
Python/git only; no Rust build; host `available` 21 GiB. Orchestrator commits and pushes.
## A. Re-emission — deterministic
`freeze_all.py --reemit --identity 24545019b… --only A11 --snapshot-base /var/tmp/a11-snap-24545019b`
(disk-backed). `rc=0`; `A11 identity=24545019b INSTALLED runs=[0, 0] deterministic=True
inputs=d09a1144e6db`; closure `generators=1 dependencies=17 entries=136 committed=17 overlay=0`.
Installed `SCAN.json`, `DIFFERENTIAL.json`, `CONTROLS.json`; `git diff --stat evidence/a11`
= 3 files, 22 insertions, 22 deletions.
## B. Population and frozen scan
- Working tree **1288/1288**; S's committed blobs (`git cat-file blob S:path`) **1288/1288**
  (0 bad, 0 missing). `baseCommit` = `frozenAtCandidate` = S; `tool.sha256` `f05d7fe9…` =
  current `harden.py`.
- `harden.py scan --frozen` → `PH_OK population=FROZEN files=1288 examined=1109 strictOk=1109
  skippedSize=179 refused=0 newSinceRecord=0` (`rc=0`). Absolute-path scan: **0 hits** (all 3).
## C. Pin advance — data only
`--advance A11=S` (`rc=0`): `declared`/`full` = S; prior `2bb2727ca…` appended to `superseded`
(5 kept). All 484 tool `.py`/`.sh` byte-identical before/after; only `pin_manifest.json` changed.
`--strict` → `rc=0`, `resolved=10 missing=0 drift=0 manifest_problems=0`.
## D. Named tests — all OK (319 tests, 0 failures)
`test_harden` 72 · `test_sigstore_bundle` 62 · `test_evidence_currency` 41 ·
`test_record_identity` 17 · `test_pin_resolvability` 25 · `test_freeze_reemit` 34 ·
`test_freeze_order` 12 · `test_freeze_all` 10 · `test_release_gate` 46.
## E. Gates — exact
- `release_state.py` → `rc=1`, 1 refusal `[RS_TREE_EQUIVALENCE_UNPROVEN] 0.0.65` (build
  `b36977a` vs test-baseline `4d93c93`); pre-existing, unchanged by this diff.
- `release_gate.py --require-freeze-time` → `rc=1`, `REFUSED (37 items)` = 19
  `RG_CLAIM_UNCERTIFIABLE_EVIDENCE` + 11 `RG_CLAIM_HISTORICAL_EVIDENCE` + 7 singles
  (`RG_THRESHOLD_UNMET`, `RG_POLICY_DENIED`, `RG_PACKAGE_MISSING`, `RG_INSTRUMENT`,
  `RG_DOCS` [same `RS_TREE_EQUIVALENCE_UNPROVEN`], `RG_AUTHORISATION_REFUSED`,
  `RG_AUDIT_IDENTITY_MISMATCH`); all pre-existing, unrelated to A11.
- `docs_consistency.py` (once) → `rc=1`: instrument-controls **0 NEW**, 583 `STALE-BASELINE`
  notes; `generated-obj-table` UNAVAILABLE (absent inputs, report-not-fail); the only FAIL is
  the same `[RS_TREE_EQUIVALENCE_UNPROVEN]` release-state line.
## F. Change set and residual
Tracked: `evidence/a11/{SCAN,DIFFERENTIAL,CONTROLS}.json` + `pin_manifest.json` (+ this receipt).
No `src/`, tool, test, baseline or other item's evidence changed. Residual: pre-existing
`RS_TREE_EQUIVALENCE_UNPROVEN` baseline mismatch and the `tsc-smi-fallbacks` `cc`-version
mismatch (`RG_INSTRUMENT`) remain, unrelated to A11.
