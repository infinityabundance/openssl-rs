# Final certification 2 — named verification set (2026-12-09)

Source identity: branch `staging`, HEAD `7a4d58b41`. Worktree clean before and after; only this receipt is added.
Memory: host `available` 19 GiB; §24.4 cap `min(4G, 19-8)` = **4G**, host reserve 15 GiB. Each module ran alone in
`systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0`; Python/git only, no Rust builds. No §24 incident.

## Modules (`python3 -m unittest forensics.tools.tests.<module>`; count / result)

| module | n | | module | n | | module | n | | module | n |
|:--|--:|:-:|:--|--:|:-:|:--|--:|:-:|:--|--:|
| test_git_blob_stream | 15 | OK | test_a16_fact_cache | 10 | OK | test_freeze_order | 12 | OK | test_docs_consistency_unavailable | 15 | OK |
| test_evidence_stream | 17 | OK | test_a16_identity | 10 | OK | test_freeze_reemit | 34 | OK | test_earned_trust | 28 | OK |
| test_bounded_cache | 14 | OK | test_a19_identity | 9 | OK | test_freeze_snapshot | 18 | OK | test_split_artifact_check | 9 | OK |
| test_memory_scaling | 4 | OK | test_a19_pin | 5 | OK | test_pin_resolvability | 25 | OK | test_abi_signature_manifest | 20 | OK |
| test_evidence_index | 25 | OK | test_a20_identity | 8 | OK | test_corrections | 58 | OK | test_benchmark_trend | 10 | OK |
| test_merkle | 13 | OK | test_a21_identity | 12 | OK | test_policy_engine | 40 | OK | test_performance_admission | 17 | OK |
| test_incremental | 13 | OK | test_a11_identity | 14 | OK | test_verification_summary | 42 | OK | test_performance_classification | 23 | OK |
| test_memory_court | 10 | OK | test_b8_identity | 5 | OK | test_continuous_enforcement | 43 | **FAILED (2)** | test_analyse_bench_api | 35 | OK |
| test_evidence_currency | 41 | OK | test_freeze_all | 10 | OK | test_harden | 72 | OK | test_cbom | 4 | OK |
| test_record_identity | 17 | OK | test_freeze_observed_at | 14 | OK | test_sigstore_bundle | 62 | OK | | | |
| test_evidence_inconsistency | 18 | OK | | | | test_prerequisite_gate | 8 | OK | | | |
| | | | | | | test_release_gate | 46 | OK | | | |

## Totals

42/42 named modules present and run; none absent. **905 tests: 903 passed, 2 failed, 0 errors** — 41 modules OK,
1 FAILED. vs `FINAL-CERTIFICATION-2026-12-08.md` (894 at `84e4c4744`): +7 `test_release_gate`, +4
`test_evidence_currency` = 905. `test_sigstore_bundle` (29.6 s) and `test_harden` (35.8 s) completed at the
4 GiB cap without OOM.

## Gates / guards

- `pin_resolvability.py --strict`: **RC=0**, `resolved=10 missing=0 drift=0 manifest_problems=0`.
- `docs_consistency.py`: **RC=1 — not a pass.** Instrument controls clean (0 unexpected/new findings; 583
  `STALE-BASELINE (no longer occurs)` notes). Sole refusal: `RS_TREE_EQUIVALENCE_UNPROVEN` 0.0.65 — build
  measured `b36977a6` vs `test-baseline.json` `4d93c937`. No green claim.
- Generated sources: **NOT_RUN** (`obj_table`, `nid_leaf`, `apps_tables`, `ml_dsa_tables`, `ml_kem_tables`;
  authority inputs absent). Tool states UNAVAILABLE is not a pass; `--require-inputs` not run.

## Residual (recorded, not repaired)

1. `test_continuous_enforcement` (2 failures, one cause): committed `evidence/b8/ENFORCEMENT.json` has
   `digests.gate = 5a97476f…` for `forensics/tools/release_gate.py`; derived digest is `f23940f4…`. Record
   emitted at `a45da79c5` (12-08 21:54); `release_gate.py` changed at `c9874d008` (12-09 13:57). **B8 record
   stale** — needs re-emission under the §22 freeze. Other B8 digests (`document`, `nonClaims`, `schema`,
   `tool`) match. Identity defect only.
2. RS_TREE 0.0.65 release-state refusal remains open.
3. Five generated-source inputs absent; `--require-inputs` qualification NOT_RUN.
4. Rust library suite, `clippy`, `fmt`: **NOT_RUN** (Python-only scope, no Rust builds).

## Scope

No source, tool, or evidence file was edited during or after the gate. Diff is bounded to this receipt
(`?? forensics/FINAL-CERTIFICATION-2-2026-12-09.md`).

## Addendum — post-repair (2026-12-09)

Residual 1 is **closed**: B8 was re-emitted at `7a4d58b41` (same commit as this receipt's identity), embedding
`digests.gate = f23940f4…`, and `forensics.tools.tests.test_continuous_enforcement` now runs **43/43 OK** with the
producer check at `CE_OK`. The re-emission changed `evidence/b8/{ENFORCEMENT,PENDING,SCHEMA}.json`, and both A16 and
A11 declare a dependency on B8, so their recorded B8 digests are now stale; a downstream A16 → A11 re-freeze is
required before `instrument-controls` is clean again. Residuals 2–4 stand unchanged.
