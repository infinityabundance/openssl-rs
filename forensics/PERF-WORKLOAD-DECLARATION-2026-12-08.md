# PERF-WORKLOAD-DECLARATION — `ecdsa256` timed operations

2026-12-09 at `staging` HEAD `fc2f8c62a` (file named `2026-12-08` per the batch brief). Python/git only: no build, no benchmark run, **no benchmark claim**.

## Requirement
`forensics/performance/WORKLOADS.json` (`openssl-rs/performance/workloads/v1`) declares per workload "the ordered set of exported operations whose calls are inside the timed region"; two rows are a trend only when `workload_id` **and** `timed_operations` are identical.

## Mismatch (verified against the authority harness)
`courts/performance-frontier/pfp5/bench_pfp5.c`: `measure` (L297-357) is the timed region; its `t0..t1` loop (L349-357) calls `step()`. Eight of nine rows match (`mx_step` L391-395 `BN_mod_exp_mont_consttime`; `dh_step` L468-471 `DH_compute_key`; `rsa_step` L771-775 `RSA_private_encrypt`). `ecdsa256` uses `ec_step` (L927-935), which calls `api.ECDSA_do_sign` (L929) **and** `api.ECDSA_SIG_free` (L933); `ECDSA_SIG_free` is dynamically loaded (LOAD L225), i.e. exported. The registry declared only `["ECDSA_do_sign"]`. PFP-11's sign+verify pair is a different harness/workload and is unrelated.

## Decision and change
Resolution (a): make the declaration match the timed region. `ECDSA_SIG_free` is result disposal, not signing, but it is an exported call inside the timed loop, so the registry's own rule includes it.
- `WORKLOADS.json` `ecdsa256.timed_operations` → `["ECDSA_do_sign", "ECDSA_SIG_free"]` (only line changed).
- M-A1's `workload_identity` derives from this registry (PFP-66 §1) and was re-stamped by that deterministic transform: only the `ecdsa256` operations list changed; all numeric leaves are identical; PFP-11 is byte-identical.
- The five declared pins were advanced to the final file; because the four claim records' digests are themselves pinned by ARMS, the forced ARMS references (`arms[0/1/2].measurement.record`, `producer.inputs[0]/[7]`) and the M-A1 references (`arms[8].measurement.record`, `producer.inputs[65]`) were re-bound. `arms[6]` (PFP-5 measurement-time identity/population) is untouched at `1d33143a`.
- Pins, each verified equal to its referent: WORKLOADS `a55447e7`, M-A1 `f597eb8b`, PFP-0 `f12fd77e`, PFP-0-refreeze `af0842bf`, PFP-1 `014afa97`, PFP-2 `3b7102e5`, ARMS `ee0b6d90`.

## Determinism
The transformation was run twice from pristine copies into separate output trees; `diff -r` reported identical output. The PFP-66 re-stamp reproduced PFP-11 byte-for-byte and changed only the M-A1 operations list.

## Validators and named tests (actual results)
- `performance_admission.py check`: 1 accepted, 0 refused (exit 0).
- `performance_classification.py check`: 4 accepted, 0 refused (exit 0).
- `test_performance_admission.py` 17/17, `test_performance_classification.py` 23/23, `test_benchmark_trend.py` 10/10, `test_analyse_bench_api.py` 35/35 — all OK.
- All changed JSON parses; `docs_consistency.ledger_findings`: `failures=[]` (2 pre-existing curated alias notes).

## Ledger
`PERF-WORKLOAD-TIMED-OPS-DECLARATION` → **DONE** (declaration requirement fully satisfied). Recount: DONE 108→109, OPEN 31→30; JSON and markdown row/summary updated.

## Residual (recorded, not hidden)
The re-pin invalidates 12 SHA-256 references in `evidence/a11/SCAN.json` and 6 in `evidence/a16/INVENTORY.json` (ARMS, M-A1, four claims). Those populations were **not** regenerated here; they remain owned by the pending `EVIDENCE-REBASE-DECISION` ordered re-emission, and must not be hand-edited. `CONS-03` still needs a build venue. No benchmark was run and no performance result is claimed.
