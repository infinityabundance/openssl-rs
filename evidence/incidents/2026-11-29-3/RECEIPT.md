# Incident 2026-11-29-3 — LLVM allocation failure during the word-predicate test build

This is the §24.6 receipt for the build failure met while verifying the
value-based `BN_is_one`/`BN_is_word`/`BN_abs_is_word`/`BN_get_word` repair. No
source change, evidence file or measurement was lost.

## Classification

Per §24.1, a compile killed by memory exhaustion is an incident even when the
kernel OOM line is not the mechanism. This was a `rustc` LLVM allocation failure
in the court, SIGABRT (signal 6). The cgroup was at its cap at the same moment
(`memory.peak = memory.max = 4,294,967,296` B) while `memory.events` stayed
`oom=2 oom_kill=2` (unchanged), so the per-process `RLIMIT_DATA` bound before the
cgroup OOM counter.

## Receipt

| field | value |
|---|---|
| date | 2026-11-29 |
| venue | `openssl-rs-court` (image `openssl-rs-court:1`), `bash docker/openssl-rs-court.sh exec …` |
| command | `bash docker/openssl-rs-court.sh exec env CARGO_BUILD_JOBS=4 cargo test --lib -- --test-threads=4 --exact bn::bignum::tests::the_word_predicates_compare_the_value_not_the_limb_count` (default `/work/target`, incremental on, profile `test` with `debug=2`) |
| host `available` before | **19 GiB** (`free -g`: `Mem: 45 26 17 0 1 19`; swap `45/45` used) |
| cap | **4 GiB cgroup** (`memory.max=4294967296`, `memory.swap.max` equal), `RLIMIT_DATA` **4 GiB** (`ulimit -d 4194304`); derived under §24.4 as `min(4g, available − 8g) = min(4g, 11) = 4g`, floor 2g met |
| observed failure | `rustc-LLVM ERROR: out of memory / Allocation failed`; `signal: 6, SIGABRT`. `memory.peak=4294967296` (the cap), `memory.events` after: `oom=2 oom_kill=2` (unchanged from the committed FRC-3 receipt), `max 9822667` reclaim hits at the cap. This is the debug-`2` test-profile codegen for the whole crate, the known ~4.03–4.88 GiB user |
| what was lost | one compile. No source change, no evidence file and no measurement was lost |
| reduced unit that replaced it | the same target built with `CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_INCREMENTAL=0` (no debug info in the test binary; `cfg(test)` and test behaviour unchanged), then run with `--test-threads=4` |
| retry discipline | **not retried at the same or a larger size.** The reduced recipe is the one used for every later focused and full-suite run in this batch |

## Related incidents

Same class as `2026-11-25-4`, `2026-11-27-1`, `2026-11-29-1` and
`2026-11-29-2` (`rustc`/LLVM allocation failures at the court cap). The
mitigation — reduced debug info and no incremental compilation — is the one used
here, and it is the recipe that produced the gate counts reported in
`evidence/frc3/ADJUDICATION-1d3aac93.md` §14.5.
