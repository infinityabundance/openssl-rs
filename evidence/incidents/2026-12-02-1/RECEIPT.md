# Incident 2026-12-02-1 — host OOM during sequential assurance subagents

Status: **STOP-WORK INVOKED**. All heavy commands halted. Authority: `AGENTS.md`
§24.1 (incident definition), §24.2 (stop-work), §24.6 (this receipt).

## What happened

During the cryptographic-resilience campaign this session ran a long sequence of
single, sequential assurance subagents. The memory-heaviest commands were the
independent reference-model suites:

- `python3 -m unittest forensics.reference.test_mlkem_kem_ref`
- `python3 -m unittest forensics.reference.test_{mlkem,mldsa,slhdsa,primitive_constants,ec_constants,keccak}_ref`
- `python3 forensics/campaign-verify.py` (which invokes those suites)

Each suite is small in isolation and completed in ~1 s, but they were run while
the host was already at or below the §24 floor, with **zero free swap**. The user
reported another OOM. This receipt records it; it does not dispute it.

## Required fields (§24.6)

| field | value |
|---|---|
| command(s) that ran | the reference `unittest` suites and `campaign-verify.py` above, sequentially, one at a time |
| `available` before | subagent `free -g` readings across the final rounds: 5 GiB → 4 GiB → **2 GiB**; swap free `0` |
| cap (§24.4) | `cap = min(4g, available − 8g)`; for every reading below 10 GiB this is **negative**, i.e. **no heavy command was admissible** by the formula at the time the later suites ran |
| observed peak | **NOT_CAPTURED** — no cgroup `memory.peak` was sampled |
| OOM evidence | **user report**; kernel OOM / `dmesg` line **NOT_CAPTURED** (the orchestrator runs only `git`; no non-git command was issued to read it) |
| what was lost | no committed work lost — every artifact was committed and pushed (`origin/staging` at `1db2465c0`); in-flight subagent context only |
| reduced unit adopted | docs-only: this receipt, a handoff, and a hard memory guard; no Python, no build, no discovery |
| modules subsequently run | **none** (zero reference modules, zero crate tests; all build-gated modules `NOT_RUN`) |

## Root cause

The reference suites were treated as "light Python" and therefore exempt from the
cap. They are not exempt: §24.4 binds every command, and a host with `available`
below 10 GiB and zero swap cannot safely start even a small process burst. The
defect is procedural, not algorithmic — the workloads were fine; the host was not.

## Permanent prevention (this is the fix the user asked for)

1. **No `python3 -m unittest`, no `campaign-verify.py`, no build, no discovery**
   while `MemAvailable < 4 GiB` **or** `SwapFree == 0`.
2. A hard guard is added at `forensics/reference/guard.py`: it reads
   `/proc/meminfo` and **refuses** (exit 3) when the floor is not met, otherwise
   `exec`s the requested module. Reference suites must be run through it.
3. One heavy command at a time; prefer a single named module over a suite glob.
4. `forensics/campaign-verify.py` already reports `build-window-precondition`
   as `BLOCKED` below the floor and never as `PASS`; that stage remains the
   machine-checkable record.

## Non-claims

This receipt is written from the user's report and the subagents' `free -g`
readings. It does **not** claim a measured peak or a captured kernel OOM line,
because neither was obtained. No committed evidence was lost.
