# Final certification — named verification set (2026-12-08)

Source identity: branch `staging`, HEAD `84e4c4744`. Worktree clean before and after; the only file added is this receipt.
Memory: host `available` 26 GiB; every module ran in `systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0`, one at a time, named-module invocations only. Python/git only; no Rust builds.

## Modules (`python3 -m unittest forensics.tools.tests.<module>`)

| module | tests | result |
|:--|--:|:--|
| test_git_blob_stream | 15 | OK |
| test_evidence_stream | 17 | OK |
| test_bounded_cache | 14 | OK |
| test_memory_scaling | 4 | OK |
| test_evidence_index | 25 | OK |
| test_merkle | 13 | OK |
| test_incremental | 13 | OK |
| test_memory_court | 10 | OK |
| test_evidence_currency | 37 | OK |
| test_record_identity | 17 | OK |
| test_evidence_inconsistency | 18 | OK |
| test_a16_fact_cache | 10 | OK |
| test_a16_identity | 10 | OK |
| test_a19_identity | 9 | OK |
| test_a19_pin | 5 | OK |
| test_a20_identity | 8 | OK |
| test_a21_identity | 12 | OK |
| test_a11_identity | 14 | OK |
| test_b8_identity | 5 | OK |
| test_freeze_all | 10 | OK |
| test_freeze_observed_at | 14 | OK |
| test_freeze_order | 12 | OK |
| test_freeze_reemit | 34 | OK |
| test_freeze_snapshot | 18 | OK |
| test_pin_resolvability | 25 | OK |
| test_corrections | 58 | OK |
| test_policy_engine | 40 | OK |
| test_verification_summary | 42 | OK |
| test_continuous_enforcement | 43 | OK |
| test_harden | 72 | OK |
| test_sigstore_bundle | 62 | OK |
| test_prerequisite_gate | 8 | OK |
| test_release_gate | 39 | OK |
| test_docs_consistency_unavailable | 15 | OK |
| test_earned_trust | 28 | OK |
| test_split_artifact_check | 9 | OK |
| test_abi_signature_manifest | 20 | OK |
| test_benchmark_trend | 10 | OK |
| test_performance_admission | 17 | OK |
| test_performance_classification | 23 | OK |
| test_analyse_bench_api | 35 | OK |
| test_cbom | 4 | OK |

## Totals

42/42 named modules ran; all present, none absent. **894 tests, 0 failed, 0 errors.** Per-module sums reconcile to 879 (runner log) + 15 (`test_git_blob_stream`) = 894.
`test_sigstore_bundle` (62 tests, 29.3 s) completed at the 4 GiB cap without OOM, consistent with the post-streaming re-measurement; no §24.4 incident.

## Gates / guards

- `pin_resolvability.py --strict`: **RC=0**, `resolved=10 missing=0 drift=0 manifest_problems=0`.
- `docs_consistency.py`: **RC=1 — not a pass.** Exactly the anticipated new instrument-defect pair `evidence/a13/ARTEFACT.json :: evidence/etp-t12/RUN.json` (reported as 2 new findings), plus stale-baseline notes. No green claim for this gate.
- `docs_consistency.py` generated-source checks: **NOT_RUN** (authority inputs absent) — `obj_table`, `nid_leaf`, `apps_tables`, `ml_dsa_tables`, `ml_kem_tables`; and it notes UNAVAILABLE is not a pass.

## NOT_RUN

- Rust library suite (`cargo test --lib`), `clippy`, `fmt` — out of scope here (Python-only verification; no Rust builds).
- `docs_consistency.py --require-inputs` release qualification and generated obj table / nid leaf / CLI tables / ML-DSA / ML-KEM — required source absent.
## Scope

No source, tool, or evidence file was edited after the gate. Diff is bounded to this receipt.
