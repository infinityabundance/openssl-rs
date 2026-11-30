# `evidence/frc3/alloc-failure/` — allocation-failure differential artefacts

Read `evidence/frc3/ALLOC-FAILURE-DIFFERENTIAL.md` first. This file is the map of
the retained raw data.

## Layout

```
harness/alloc_failure.c    C driver: fixed P-256 key + digest, warm-up, one
                           measured operation, JSON row per run.
harness/alloc_preload.c    LD_PRELOAD interposer on the libc allocation entry
                           points; failure trace + short backtrace to stderr.
harness/leak_probe.c       Minimal create/free-N-keys probe for the baseline leak.
scripts/build.sh           Builds alloc_failure.{A,B,C} (each against that
                           subject's headers) and alloc_preload.so, in the court.
scripts/sweep.py           Baseline, sweep, valgrind, stress and native probe;
                           writes raw/ and sweep.json.
scripts/symbolize.py       addr2line over the preload backtraces (unstripped DSOs).
scripts/analyze.py         Human-readable tables (sequences, mapping, per-index).
scripts/report_data.py     Final checks: verification, B/C equality, leaks, aborts.
scripts/anomalies.py       Ad-hoc dump of the anomalous preload rows.
scripts/chains.py          Full caller chains for selected preload rows.
scripts/inspect.py         Early inspection helper (kept for the record).
build/                     Harness binaries + build.identity / build.binaries.
raw/<subject>/             Per (entry point, axis):
                             <op>.<mode>.baseline.json   counts + sequence
                             <op>.<mode>.sweep.jsonl     one row per index
                             <op>.<mode>.valgrind-baseline.json
valgrind/                  One log per failing run (161) + leak-probe (4).
sweep.json                 Combined machine record (schema below).
```

## `sweep.json` schema

```
schema            "openssl-rs/frc3/alloc-failure-differential/v1"
subjects          {A,B,C} -> {label, sha256, build_id, library}
baselines[]       {subject, op, mode, library, library_sha256, build_id,
                   prefix_nonzero, live_warm, count_stable, n_allocations,
                   counts, sequence[]}
sweeps{key}[]     key = "<subject>/<op>/<mode>"; one row per failure index:
                   fail_index, injection_hit, calls, failed_index,
                   failed_size, allocs_after_failure, live_warm, live_after,
                   live_delta_vs_control, matches_control_outcome,
                   ret_nonnull, ret_int, r_null, s_null, r_bits, s_bits,
                   kinv_null, rp_null, kinv_bits, rp_bits, siglen,
                   buf_changed, verified, err_count, errors[],
                   process_status, process_returncode,
                   valgrind{definitely_lost_bytes, definitely_lost_delta,
                            indirectly_lost_bytes, error_summary, error_kinds,
                            baseline_definitely_lost_bytes, log},
                   stress{per_op_leak, live_series, tail_increments, ...}   (preload)
                   failed_caller_offset, failed_caller_symbol,
                   failed_backtrace_offsets, failed_backtrace_symbols        (preload)
native_crosscheck A/sign -> {status, reason, malloc_failures_spec, observed,
                             configuration_witness}
```

`verified`: 1 = `ECDSA_do_verify` accepted the output; 0 = rejected; -1 = not
applicable (no signature, or no parseable length); -2 = DER did not parse.

## Re-running

```sh
export OPENSSL_RS_COURT_NAME=openssl-rs-frc3-allocfail
export OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1
export OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g
bash docker/openssl-rs-court.sh up
bash docker/openssl-rs-court.sh exec sh  evidence/frc3/alloc-failure/scripts/build.sh
bash docker/openssl-rs-court.sh exec python3 evidence/frc3/alloc-failure/scripts/sweep.py all
bash docker/openssl-rs-court.sh exec python3 evidence/frc3/alloc-failure/scripts/symbolize.py
```

`symbolize.py` needs the unstripped DSOs:
`court/frc4/canonical-candidate/libcrypto.so.3.unstripped-6a38e84f…` (B) and
`court/frc4/fix/candidate/libcrypto.so.3.unstripped` (C); A's prefix DSO carries
its symbols.
