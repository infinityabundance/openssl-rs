# Incident 2026-11-30-2 — LLVM allocation failure on a test build that did not receive the reduced profile

This is the §24.6 receipt for the `rustc` OOM met while first running the two new
deterministic-entry tests in this batch. No source change, evidence file or
measurement was lost; the same tests then compiled and passed under the reduced
profile the recent incidents already forced.

## Classification

Per §24.1, a compile killed by memory exhaustion is an incident. This was a
`rustc` LLVM allocation failure in the court, SIGABRT (signal 6), not a kernel
OOM kill (`memory.events` was not newly incremented by this run).

## Receipt

| field | value |
|---|---|
| date | 2026-11-30 |
| venue | `openssl-rs-court` (image `openssl-rs-court:1`), `bash docker/openssl-rs-court.sh exec …` |
| command | `bash docker/openssl-rs-court.sh exec cargo test --lib ec::ecdsa_ossl::tests::the_deterministic -- --test-threads=2` |
| host `available` before | **14 GiB** (`free -g`: `Mem: 45 31 13 0 1 14`; swap `45/45` used) |
| cap | **4 GiB cgroup**, `RLIMIT_DATA` 4 GiB; derived under §24.4 as `min(4g, available − 8g) = min(4g, 6) = 4g`, floor 2g met. |
| observed failure | `rustc-LLVM ERROR: out of memory / Allocation failed`; `signal: 6, SIGABRT`. The rustc argv recorded `-C debuginfo=2 -C incremental=/work/target/debug/incremental`: the reduced-profile variables were exported on the host but **not forwarded** through `docker exec` (the launcher only forwards its own guard variables), so the default test profile was used. |
| what was lost | one compile. No source change, no evidence file and no measurement was lost. |
| reduced unit that replaced it | the same command with the reduced profile applied **inside** the container: `bash docker/openssl-rs-court.sh exec env CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 cargo test --lib …`. It compiled in 20.91 s and both tests passed (2 passed / 0 failed). Every subsequent build in this batch used `env … CARGO_PROFILE_* …` explicitly, including the release archive build (`CARGO_PROFILE_RELEASE_DEBUG=2`). |
| retry discipline | **not retried at the same or a larger size.** The reduced profile is the recipe reported in `evidence/frc3/ADJUDICATION-1d3aac93.md` §18. |

## Related incidents

Same class as `2026-11-25-4`, `2026-11-27-1`, `2026-11-29-1`, `2026-11-29-2`,
`2026-11-29-3` and `2026-11-30-1` (the last records the identical ~4.0 GiB
debug-`2` test-profile peak). The new detail here is the transmission gap: the
reduced profile must be passed through `docker exec` explicitly, not merely
exported on the host.
