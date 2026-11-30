# Incident 2026-11-30-1 — LLVM allocation failure during a temporary probe test build

This is the §24.6 receipt for the build failure met while testing the public
`BIGNUM` operations that a fixed-width `r`/`s` would expose. No source change,
evidence file or measurement was lost; the probe was temporary and was removed
after the measurement.

## Classification

Per §24.1, a compile killed by memory exhaustion is an incident even when the
kernel OOM line is not the mechanism. This was a `rustc` LLVM allocation failure
in the court, SIGABRT (signal 6). `memory.peak` reached the 4 GiB cap
(`4,294,967,296` B) while `memory.events` stayed `oom=2 oom_kill=2` (unchanged
from the committed FRC receipts), so the per-process bound preceded the cgroup
OOM counter.

## Receipt

| field | value |
|---|---|
| date | 2026-11-30 |
| venue | `openssl-rs-court` (image `openssl-rs-court:1`), `bash docker/openssl-rs-court.sh exec …` |
| command | `bash docker/openssl-rs-court.sh exec sh -c 'cd /work; CARGO_BUILD_JOBS=4 cargo test --lib bn::probe_fixedwidth -- --nocapture --test-threads=4'` (temporary `#[cfg(test)]` probe, default `/work/target`, incremental on, profile `test` with `debug=2`) |
| host `available` before | **14 GiB** (`free -g`: `Mem: 45 31 13 0 1 14`; swap `45/45` used) |
| cap | **4 GiB cgroup** (`memory.max=4294967296`, `memory.swap.max` equal), `RLIMIT_DATA` **4 GiB** (`ulimit -d 4194304`); derived under §24.4 as `min(4g, available − 8g) = min(4g, 6) = 4g`, floor 2g met. §6.1's measured-profile floor for a debug test build (`available >= cap + 12 GiB`) would have refused at 14 GiB; §24.4 is the declared operative rule where they differ. |
| observed failure | `rustc-LLVM ERROR: out of memory / Allocation failed`; `signal: 6, SIGABRT`. `memory.peak=4294967296` (the cap); `memory.events` after: `oom=2 oom_kill=2` (unchanged), `max 9885770` reclaim hits at the cap. This is the known ~4.0 GiB debug-`2` test-profile codegen for the whole crate. |
| what was lost | one compile. No source change, no evidence file and no measurement was lost. |
| reduced unit that replaced it | the same single test with `CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_INCREMENTAL=0` (no debug info in the test binary; `cfg(test)` and test behaviour unchanged). It compiled and ran, and the reduced recipe is the one used for every focused and full-suite run, and for the ctgrind binary, in this batch. |
| retry discipline | **not retried at the same or a larger size.** The reduced profile is the recipe reported in `evidence/frc3/ADJUDICATION-1d3aac93.md` §16. |

## Later heavy command in the same batch

The release unstripped companion (`court/frc4/canon2_build.sh item3 …`) ran
separately, one command at a time, at the same 4 GiB cap with host `available`
17 GiB. Its sampled peak was **3,451,359,232 B (3.21 GiB)**; `memory.events`
stayed `oom=2 oom_kill=2`. That is a different (release `debug=2`) profile with
its own on-record peak and did not hit the cap.

## Related incidents

Same class as `2026-11-25-4`, `2026-11-27-1`, `2026-11-29-1`, `2026-11-29-2` and
`2026-11-29-3` (`rustc`/LLVM allocation failures at the court cap). The
mitigation — reduced debug info and no incremental compilation — is the one used
here.
