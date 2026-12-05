# Incident 2026-12-02-1 — P1000 re-measurement OOM at the 4 GiB court

Governed by `AGENTS.md` §24.1 (memory-incident stop-work) and §24.6 (incident
receipt). This is a court-cgroup OOM, not a host OOM; the host stayed healthy.

## The command

    OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
      sh docker/openssl-rs-court.sh exec \
      python3 forensics/tools/downstream_p1000_run.py --measure

Purpose: rebind the phase-24.12 P1000 run to the candidate identity the 24.11
freeze had just re-measured at the current install (`e7ca50c4…`, 0.0.54). The
freeze `--measure` (one recipe-backed holdout family) had completed first.

## Memory before and at the cap

| quantity | value |
|---|---|
| host `available` before the command | ~29 GiB (`free -g` at session start; no other heavy command running) |
| §24.4 cap `min(4g, available-8g)` | 4 GiB |
| court cap (enforced) | `memory.max` = 4,294,967,296 B |
| cgroup `memory.peak` | 4,295,245,824 B (4.00 GiB) |
| cgroup `memory.current` after | 4,137,598,976 B (3.85 GiB) |
| host reserve left | positive; host was not under pressure (33 GiB available after) |

## OOM evidence

    memory.events: max 3083196, oom 3, oom_kill 2
    docker OOMKilled: true

The run stopped after recording P1000 rank ~391; the tail of the log is
`strata-18-20-24-p1000-measure.txt`. Exit code 1. This is a **cgroup OOM kill**,
not an `RLIMIT_DATA` abort and not a Python `MemoryError`, so the §24.2 rule
applies: the same command must **not** be re-run at the same or a larger size.

## What was lost

- The 24.12 `p1000-run.json` re-measurement. `cmd_measure` writes only on success,
  so `forensics/downstream/p1000-run.json` was not modified.
- The 24.11 freeze re-measurement had already written `candidate-freeze.json` at
  the new identity (`e7ca50c4…`, rerun appended). With the P1000 companion run
  incomplete, leaving it would have broken `RT-P1000-RUN` (identity mismatch) and
  `DOWNSTREAM-1000-SEAL`, so it was reverted to `HEAD` to keep one coherent
  candidate identity. The successful re-measurement is recorded here, not
  committed as a half-rebind.

## Reduced unit that replaced it

No retry. The freeze (`24.11 --measure`, one recipe-backed family) is the only
re-measurement this session can honestly finish. The P1000 rebind is deferred to
a SEAL-tier run in an 8 GiB-capped court (the venue the committed
`resource_limits` already name: `memory_max 8589934592`) on a later day, per
§24.2/§24.4.

## Modules subsequently run

- `forensics/tools/run_courts.py --phase 18 --phase 20` (court, not a full
  discovery): exit 0.
- `forensics/tools/run_courts.py --phase 18 --phase 20 --phase 24`: exit 1,
  blocked only by `RT-CANDIDATE-FREEZE` (this incident) and the tolerated
  `DOWNSTREAM-1000-SEAL` quarantine.

No `unittest discover` and no unbounded test discovery was run.
