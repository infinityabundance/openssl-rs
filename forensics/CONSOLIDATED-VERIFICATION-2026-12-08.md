# Consolidated verification — 2026-12-08

- Branch `staging`, source HEAD `015e88e50`.
- Host `available` before run: **33 GiB** (`free -g`). Each module/gate executed
  under `systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0 --collect`,
  one at a time. Python `/usr/bin/python3` (3.14), named modules only (no discovery).
- Working tree clean before and after (`git status --porcelain` = 0 lines). No
  evidence or source changes were produced; this receipt is the only diff.

## Module results (37/37 present and run)

| # | module | ran | result | tests |
|---|--------|-----|--------|-------|
| 1 | test_git_blob_stream | yes | OK | 15 |
| 2 | test_evidence_stream | yes | OK | 17 |
| 3 | test_bounded_cache | yes | OK | 14 |
| 4 | test_memory_scaling | yes | OK | 4 |
| 5 | test_evidence_index | yes | OK | 25 |
| 6 | test_merkle | yes | OK | 13 |
| 7 | test_incremental | yes | OK | 13 |
| 8 | test_memory_court | yes | OK | 10 |
| 9 | test_evidence_currency | yes | OK | 37 |
| 10 | test_record_identity | yes | OK | 17 |
| 11 | test_evidence_inconsistency | yes | OK | 18 |
| 12 | test_a16_fact_cache | yes | OK | 10 |
| 13 | test_a16_identity | yes | OK | 10 |
| 14 | test_a19_identity | yes | OK | 9 |
| 15 | test_a19_pin | yes | OK | 5 |
| 16 | test_a20_identity | yes | OK | 8 |
| 17 | test_a21_identity | yes | OK | 12 |
| 18 | test_a11_identity | yes | OK | 14 |
| 19 | test_b8_identity | yes | OK | 5 |
| 20 | test_freeze_all | yes | OK | 10 |
| 21 | test_freeze_observed_at | yes | OK | 14 |
| 22 | test_freeze_order | yes | OK | 12 |
| 23 | test_freeze_reemit | yes | OK | 34 |
| 24 | test_freeze_snapshot | yes | OK | 18 |
| 25 | test_pin_resolvability | yes | OK | 17 |
| 26 | test_corrections | yes | OK | 58 |
| 27 | test_policy_engine | yes | OK | 40 |
| 28 | test_verification_summary | yes | OK | 42 |
| 29 | test_continuous_enforcement | yes | OK | 43 |
| 30 | test_harden | yes | OK | 71 |
| 31 | test_sigstore_bundle | yes | OK | 61 |
| 32 | test_prerequisite_gate | yes | OK | 8 |
| 33 | test_release_gate | yes | OK | 39 |
| 34 | test_docs_consistency_unavailable | yes | OK | 15 |
| 35 | test_earned_trust | yes | OK | 28 |
| 36 | test_split_artifact_check | yes | OK | 9 |
| 37 | test_abi_signature_manifest | yes | OK | 20 |

**Totals:** 37/37 modules ran, 37 OK, 0 failed, **795 tests, 0 failures/errors.**

## Gates (one invocation each)

- `docs_consistency.py` — **FAIL** (1 instrument-controls-baseline problem).
  First failing assertion:
  `STALE: forensics/instrument-controls-baseline.json: forensics/tools/instrument_controls.py
  exited 1; an instrument-defect finding is absent from the known-findings baseline: ...
  NEW: evidence/etp6/MANIFEST.json :: forensics/tools/evidence_determinism.py;
  RESULT: FAIL (1 new finding(s) absent from the baseline)`.
  This is a substantive baseline/finding mismatch (a new occurrence absent from
  the known-findings baseline, plus stale baseline entries); not a trivially
  unupdated fixture. Not repaired per instructions.
- `pin_resolvability.py --strict` — **PASS**:
  `resolved=10 missing=0 drift=0 manifest_problems=0`.

## NOT_RUN / not a pass

- `docs_consistency.py` emitted `UNAVAILABLE: generated-obj-table` and several
  `generated-sources: NOT_RUN` items (`obj_table`, `nid_leaf`, `apps_tables`,
  `ml_dsa_tables`, `ml_kem_tables`) because the pinned authority build inputs
  are absent. The default run tolerates these; **this is not a pass** — release
  qualification must run with `--require-inputs`.
- No listed module was absent or skipped.

## Note on stderr noise

`test_a16_identity`, `test_a21_identity`, `test_a11_identity` printed expected `--source-commit must be a 7-40 character hex commit` usage errors during negative-control cases; all suites still reported `OK`.
