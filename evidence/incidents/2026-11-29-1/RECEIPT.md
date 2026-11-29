# Incident 2026-11-29-1 — LLVM allocation failure during a court test build

This is the separate §24.6 receipt for the incident recorded in
`evidence/frc3/REVIEW-typednonce.md` §I. The review noted that §24.6 was not
satisfied because the incident had been left only inside the review document;
this file supplies the missing receipt. No source or evidence was lost.

## Classification

Per §24.1, a compile killed by memory exhaustion is an incident even when the
cgroup OOM counter does not move. This was a `rustc` LLVM allocation failure in
the court, SIGABRT (signal 6), with no cgroup OOM.

## Receipt

| field | value |
|---|---|
| date | 2026-11-29 |
| venue | `openssl-rs-court` (image `openssl-rs-court:1`), `bash docker/openssl-rs-court.sh exec …` |
| command | `bash docker/openssl-rs-court.sh exec cargo test --lib -- --test-threads=4 review_typednonce_probe` (a temporary `#[cfg(test)]` probe, default `/work/target`, incremental on) |
| host `available` before | **21 GiB** (`free -g`: `Mem: 45 23 20 0 …`; swap `45/45` used) |
| cap | **4 GiB cgroup** (`memory.max=4294967296`, `memory.swap.max` equal), `RLIMIT_DATA` **4 GiB**; derived under §24.4 as `min(4g, available − 8g) = min(4g, 13) = 4g`, floor 2g met. §6.1 rule 2 (`available < 24 GiB → no build`) would have refused; §24.4 is the declared operative rule where they differ. |
| observed failure | `rustc-LLVM ERROR: out of memory / Allocation failed`; process ended with `signal: 6, SIGABRT`. No cgroup OOM: `memory.events` `oom=2 oom_kill=2` before and after (unchanged from the committed FRC-3 receipt), though `memory.events` shows `max 9774072` reclaim hits at the 4 GiB cap. The LLVM/process limit bound before the cgroup OOM counter. |
| what was lost | one compile. No source change, no evidence file and no measurement was lost. |
| reduced unit that replaced it | the same probe test with `-C debuginfo=0`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=/tmp/review-tn-target`; it succeeded in **20.22 s** and the probe passed. |
| retry discipline | **not retried at the same or a larger size.** The reduced build was reused for the mutation experiment and the second full-suite run; no command was re-run at the failing size. |

## Follow-up in this session (2026-11-29, typednonce-guard batch)

The §24.6 closure batch used the reduced recipe from the start: `-C
debuginfo=0`, `CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=4`, and a host-disk
target directory (`/work/court/frc3/typednonce-guard-target`) rather than the
default `/work/target`. Host `available` was 19–22 GiB at each step and the cap
was 4 GiB under §24.4. No build in this session failed or was retried at a
larger size.

## Related incidents

Same class as `evidence/incidents/2026-11-25-4` and `2026-11-27-1` (LLVM/rustc
allocation failures at the court cap). The mitigation there — reduced debug
info, no incremental, disk-backed target — is the one used here.
