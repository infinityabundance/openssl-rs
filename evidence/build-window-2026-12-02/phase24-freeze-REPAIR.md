# Phase-24 candidate-freeze repair (SEAL-tier bounded run)

Branch `integrate/pq-repairs`, source HEAD `d72c60d9c`. No commit/push (orchestrator
commits). No `src/` changes.

## Objective

`CI-STRATUM-PHASE24` was blocked by `RT-CANDIDATE-FREEZE`: the committed
`forensics/downstream/candidate-freeze.json` recorded `identity_hash 72e9b232…`
(crate `0.0.46`), but the live install derives `e7ca50c4…` (`0.0.54`). The freeze
`--measure` succeeded earlier, but its companion `downstream_p1000_run.py --measure`
was OOM-killed on a 4 GiB court (`oom_kill=2`, rank ~391). This run re-measures both
at the current committed install so the frozen identity reproduces.

## Memory budget (AGENTS.md §6.1 / §24 deviation)

- Host `available` before the heavy command: **32 GiB** (checked with `free -g`).
- Court: `openssl-rs-court-freeze`, cgroup `OPENSSL_RS_COURT_MEM=8g`
  (`memory.max=8589934592`), `OPENSSL_RS_COURT_MEMSWAP=8g` (no swap),
  `OPENSSL_RS_COURT_DATA=12582912` KiB (**12 GiB** per-process `RLIMIT_DATA`).
- Host reserve with the 8 GiB cap: **~24 GiB** (≥ the required 20 GiB).
- **Recorded §24.4 deviation:** the operative §24.4 cap is
  `min(4g, available-8g)=4g`; this run uses the §6.1 maximum **8 GiB** because the
  4 GiB court genuinely OOM-killed the same workload. One heavy command at a time;
  `/proc/pressure/io` was low (~0.2–1.3 avg10) before the run. The cap was not
  exceeded and the run was not retried at a larger size.

## Ordering note (forced by the tools)

`downstream_p1000_run.py` calls `_assert_frozen_candidate()` and **refuses** when the
live install identity differs from `candidate-freeze.json`. The freeze therefore had
to be re-measured **first** to rebind the identity, then the P1000 run could assert
against it. (The task listed P1000 first; the tool's own guard forces this order.)

## Identity before / after

| artefact | before (HEAD) | after |
|---|---|---|
| `candidate-freeze.json` `candidate_identity.identity_hash` | `72e9b2329d1d711f625990669a6511dc223458302b49a4945787c4952a22fda5` (`0.0.46`) | `e7ca50c4686d2ccb2408ebf84f76bbf0be9522d6de403cd538b4cf4d5fd8b3c1` (`0.0.54`) |
| `p1000-run.json` `candidate_identity.identity_hash` | `72e9b232…` (`0.0.46`) | `e7ca50c4686d2ccb2408ebf84f76bbf0be9522d6de403cd538b4cf4d5fd8b3c1` (`0.0.54`) |

Both now equal the identity derived from the committed install
(`libssl=11ec312106d0dc9e…`, `libcrypto=836b367539246e4b…`, headers/pkgconfig/modules,
crate `0.0.54`, container `openssl-rs-court:1`/`linux`). Legacy install committed as
provenance: `d72c60d9cdf6317982e092c660ebc0b1690e9558`.

The freeze preserves its immutable `first_run` (by design): the 200-family holdout's
fresh measurement is recorded under `reruns[11]` — `measurable=42, reaches=42`,
verdicts `PASS 27 / PARTIAL 15 / NOT_APPLICABLE 20 / FAIL 0`. The recorded
`first_run`/`counts` remain the original run's, as the tool's immutable-first-run rule
requires. `RT-CANDIDATE-FREEZE` re-derives `identity_hash=e7ca50c4…` and passes.

## Measurements and cgroup evidence

### 24.11 `downstream_candidate_freeze.py --measure`
- exit **0**; fresh holdout = 42 measurable / 42 reach baseline; 0 findings; control honest.
- cgroup `memory.peak = 6734868480` (6.27 GiB), `memory.events` `oom=0 oom_kill=0`
  (first court, `docker-aa193a72…`).

### 24.12 `downstream_p1000_run.py --measure`
- exit **0**; wall time `elapsed_seconds = 7758.632` (~2 h 9 m).
- counts: families=1000, recipe_backed=307, measurable=226, reaches_baseline=223,
  patches=0; verdicts `PASS 203 / FAIL 3 / PARTIAL 20 / NOT_APPLICABLE 774 / UNKNOWN 0`.
- ladder: L2=260 L3=233 L4=225 L5=202 L6=186 L7=184.
- cgroup `memory.peak = 8589934592` (**peaked at the 8 GiB cap**),
  `memory.events` `max=114861`, **`oom=0 oom_kill=0`** (second court,
  `docker-7707789426f1…`). The run saturated the 8 GiB cap and was throttled/reclaimed
  (`max` events) but was **not** OOM-killed — unlike the 4 GiB run. So 8 GiB is the
  measured requirement floor; no margin is claimed.

## Court result (`python3 forensics/tools/phase24_courts.py`) — 17/19 pass

Passing: RT-RANKING-SOURCES, RT-CANDIDATE-UNIVERSE, RT-AUTHORITY-CENSUS,
RT-FAMILY-FREEZE, RT-HOLDOUT-PARTITION, RT-BUILD-LINK-ATLAS,
RT-RUNTIME-FUNCTIONAL-ATLAS, RT-FAILURE-MINIMIZATION, RT-HIGH-VALUE-TIER,
RT-HOSTILITY-AUGMENTATION, **RT-CANDIDATE-FREEZE**, **RT-P1000-RUN**,
RT-ATLAS-RECONCILIATION, RT-FRF-CLOSURE, RT-BLOCKER-LEVERAGE.

To keep the plane coherent after the P1000 counts changed, these pure derivations were
regenerated (each verified by its own findings + sensitivity control):
`downstream_reconciliation.py --measure`, `downstream_blockers.py --measure`,
`downstream_recipe_campaign.py --measure`, `downstream_close_batch.py --measure`, then
the generated docs `render_biggest_movers.py` and `render_seal_census.py`.

### Remaining failures (exact, not fabricated)

1. **RT-BLOCKER-REMEDIATION** — the committed 24.17 record still says
   `still-blocked:libssh` with `missing_tool: cmake` ("the venue still admits no
   cmake"). The **current** build tool now installs a pinned cmake via its
   `_VENUE_CMAKE_AUX` seam (added 2026-12-01, commit `29a5816d8`), so libssh now builds
   to `L7-functional` and its partition class is `none` (resolved). The record is
   genuinely stale. Fixing it means reclassifying that historical action (preserving
   *why* it was believed still-blocked and noting resolution by the later cmake
   admission) — a SEAL adjudication, deliberately not rewritten here.

2. **DOWNSTREAM-1000-SEAL** — **genuine, cannot pass honestly at this candidate.** The
   seal's closure requires the candidate to reach the authority baseline for *every*
   measurable family, but the current run has **3 `DROP_IN_FAIL`** of 226:
   - `nmh`: authority `L4-linked`, candidate `L1-admitted-source` (configure fails:
     "checking for library containing opendir… none required").
   - `partclone`: authority `L7-functional`, candidate `L5-loaded` (restored payload
     SHA-1 mismatch).
   - `xilinx-bootgen`: authority `L7-functional`, candidate `L5-loaded` (consumer did
     not sign the fixture).
   Also `L4-linked (225) < measurable (226)`, and the hand-authored
   `docs/PHASE-24-DOWNSTREAM-1000-SEAL.md` markers/bound-roots are stale relative to
   the new plane. `all_pass` is therefore **False (17/19)** and is reported as such.

## Tool change made (documented, not a threshold change)

`forensics/tools/downstream_reconciliation.py`: the `typed_rate_disagrees_with_verdicts`
sensitivity mutation hardcoded `FAIL.count = 3`, which now equals the genuine FAIL
count (3), making the mutation a **no-op** (control silently stopped testing). Changed
to derive `FAIL.count + 1`, so the mutation can never collide. The detector
(`rates` vs re-derived) is unchanged; this strengthens, not weakens, the control.

## Exact commands

```sh
# court (8 GiB cgroup, 12 GiB RLIMIT_DATA)
OPENSSL_RS_COURT_NAME=openssl-rs-court-freeze OPENSSL_RS_COURT_MEM=8g \
OPENSSL_RS_COURT_MEMSWAP=8g OPENSSL_RS_COURT_DATA=12582912 \
  sh docker/openssl-rs-court.sh up

# 24.11 freeze (first: rebinds identity)
OPENSSL_RS_COURT_NAME=openssl-rs-court-freeze OPENSSL_RS_COURT_MEM=8g \
OPENSSL_RS_COURT_MEMSWAP=8g OPENSSL_RS_COURT_DATA=12582912 \
  sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
    python3 forensics/tools/downstream_candidate_freeze.py --measure \
    > /work/evidence/build-window-2026-12-02/phase24-freeze-candidate-measure.txt 2>&1'

# 24.12 full P1000
OPENSSL_RS_COURT_NAME=openssl-rs-court-freeze OPENSSL_RS_COURT_MEM=8g \
OPENSSL_RS_COURT_MEMSWAP=8g OPENSSL_RS_COURT_DATA=12582912 \
  sh docker/openssl-rs-court.sh exec sh -c 'cd /work && \
    python3 forensics/tools/downstream_p1000_run.py --measure \
    > /work/evidence/build-window-2026-12-02/phase24-freeze-p1000-measure.txt 2>&1'

# pure derivations + generated docs, then courts (see logs)
#   downstream_reconciliation.py --measure; downstream_blockers.py --measure;
#   downstream_remediation.py --measure (fails: libssh); downstream_recipe_campaign.py --measure;
#   downstream_close_batch.py --measure; render_biggest_movers.py; render_seal_census.py
#   python3 forensics/tools/phase24_courts.py
```

## Logs (this directory)

- `phase24-freeze-candidate-measure.txt`
- `phase24-freeze-p1000-measure.txt`
- `phase24-freeze-courts.txt` (initial, before re-derivation)
- `phase24-freeze-courts-final.txt` (after plane re-derivation)
- `phase24-freeze-courts-final2.txt` (**authoritative final, 17/19**)

No threshold was lowered, no identity hash was hand-edited, and no pass is claimed that
the instruments did not report.
