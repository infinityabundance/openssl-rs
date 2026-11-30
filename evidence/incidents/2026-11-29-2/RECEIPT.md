# Incident 2026-11-29-2 — LLVM allocation failure during the alloc-failure fix test build

## Classification

Per §24.1, a compile killed by memory exhaustion is an incident even when the
kernel OOM line is not the mechanism. This was a `rustc` LLVM allocation failure
in the court, SIGABRT (signal 6). The court cgroup was also at its cap:
`memory.peak = 4,294,967,296` B and `memory.max = 4,294,967,296` B, so the
ceiling was enforced at the same moment.

## Receipt

| field | value |
|---|---|
| date | 2026-11-29 |
| venue | `openssl-rs-court` (image `openssl-rs-court:1`), `bash docker/openssl-rs-court.sh exec …` |
| command | `bash docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 cargo test --lib -- --test-threads=4` (default `/work/target`, incremental on, profile `test` with `debug=2`) |
| host `available` before | **20 GiB** (`free -g`: `Mem: 45 25 19 …`; swap `45/45` used) |
| cap | **4 GiB cgroup** (`memory.max=4294967296`, `memory.swap.max` equal), `RLIMIT_DATA` **4 GiB** (`ulimit -d 4194304`); derived under §24.4 as `min(4g, available − 8g) = min(4g, 12) = 4g`, floor 2g met |
| observed failure | `rustc-LLVM ERROR: out of memory / Allocation failed`; `signal: 6, SIGABRT`. `memory.events` after: `oom=2 oom_kill=2`; `memory.peak=4294967296` (the cap). The debug-`2` test-profile codegen for the whole crate is the known ~4.03 GiB user, at the cap |
| what was lost | one compile. No source change, no evidence file and no measurement was lost |
| reduced unit that replaced it | the same full-suite target built with `CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_INCREMENTAL=0` (no debug info in the test binary; `cfg(test)` and test behaviour unchanged), then run with `--test-threads=4` |
| retry discipline | **not retried at the same or a larger size.** The reduced recipe was used for every later full-suite run |

## Related incidents

Same class as `2026-11-25-4`, `2026-11-27-1` and `2026-11-29-1`
(`rustc`/LLVM allocation failures at the court cap). The mitigation there —
reduced debug info and no incremental compilation — is the one used here. This
receipt also records that the reduced profile is the one that produced the
gate counts reported in this batch.

The post-fix verification runs (raw-heap sweep, leak probe) used the separate
`openssl-rs-frc3-allocfail` court (image `openssl-rs-court-tools:1`, 4 GiB cap)
because it carries valgrind 3.19.0. It shares the bind-mounted `/work` tree
with the build court.
