# FINAL CONSOLIDATED VERIFICATION — 2026-12-08

- Branch `staging` @ `30c108ccf`; interpreter `python3` 3.14.10 (`/usr/bin/python3.14`).
- Isolation: each run `systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0`, sequential, one at a time.
- Host `free -g` before/after: `available` 29 GiB (floor met); no OOM, no incident, no incident receipt.
- Invocation `python3 -m unittest forensics.tools.tests.<module>`; no Rust builds, no baselines written; tree clean apart from this receipt.

## Named modules (37/37 run)

| module | tests | result |
|---|---|---|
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
| **total** | **805** | **37/37 OK, 0 failures, 0 errors** |

## Gate result (as observed)

`docs_consistency.py` → exit 1. One hard FAIL, expected and only the A13 pair:
- `instrument-controls-baseline`: `RESULT: FAIL (2 new finding(s) absent from the baseline)`; both are the A13 pair (read-only per class): `consumer_cascade: evidence/a13/ARTEFACT.json -> evidence/etp-t12/RUN.json`; `receipt_overshoot: evidence/a13/ARTEFACT.json :: evidence/etp-t12/RUN.json`. (`link_permissive` 0 new; `consumer_cascade` 1 new, 40 stale; `receipt_overshoot` 1 new, 532 stale.)
- `UNAVAILABLE` (tolerated by default, **not a pass**): `generated-obj-table` — `obj_table`/`nid_leaf`/`apps_tables`/`ml_dsa_tables`/`ml_kem_tables` generators refuse; authority build inputs absent. Release qualification must re-run `--require-inputs`.

## Strict guard (as observed)

`pin_resolvability.py --strict` → exit 0: `resolved=10 missing=0 drift=0 manifest_problems=0`.

## NOT_RUN

- `generated-obj-table` sub-generators (5): `obj_table`, `nid_leaf`, `apps_tables`, `ml_dsa_tables`, `ml_kem_tables` — absent authority inputs.
- No module NOT_RUN; all 37 executed and passed.
