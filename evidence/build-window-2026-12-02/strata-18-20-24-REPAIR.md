# Strata 18 / 20 / 24 CI repair — 2026-12-02 (integrate/pq-repairs @ cdbb6f820)

Bounded repair; no commit or push. Court: `docker/openssl-rs-court.sh` at the
§24.4 cap of 4 GiB; host `available` started at ~29 GiB. One heavy command at a
time. Logs in this directory.

## Where the failures came from

All three strata committed court records that were **stale relative to the head
they were read at**, not source defects introduced by the pq-repair branch:

- phase 18's committed `measured` footprint block predated the ssl unsafe
  removal; the live scan is now ssl shipped 3668 < the 3735 bound.
- phase 20's committed register/census was from before the Phase-18 census moved
  18→21 recorded divergences; the live census is 63962 residual records. Its
  `inputs[]` also still hashed the old `artifacts/phase18/COURTS.json`.
- phase 24's derived planes (`failures.json`, `high-value-tier.json`,
  `reconciliation.json`) were stale against the committed 24.7 atlas, and the
  candidate install was rebuilt (0.0.46 → 0.0.54) without re-running 24.11/24.12.

The "reproduction mismatch" in `run_courts.py` was therefore the committed file
not being the file the authority-derived run writes, exactly as designed.

## Per stratum

### Phase 18 — HOSTILE-BOUNDARY-REGISTER → DONE

- Regenerated `artifacts/phase18/COURTS.json` with
  `python3 forensics/tools/phase18_courts.py` at `cdbb6f820`.
- All 5 courts pass. Register: 29 surfaces (1 hardened / 18 measured /
  10 not-claimed), no drift; shipped core unsafe 52382 / boundary 5705 of 58087,
  test-only 5253 excluded. ssl shipped = 3668, below the 3735 bound.
- `run_courts.py --phase 18 --phase 20` exit 0; phase 18 reproduced "in every
  field".

### Phase 20 — CUSTODIAN-BOUNDARY-REGISTER → DONE

- Regenerated `artifacts/phase20/COURTS.json` at head. `CUSTODIAN-BOUNDARY-REGISTER`
  and `RT-CUSTODIAN-RESIDUALS` pass with **63962** live residual records (0
  un-dispositioned, 334 UNKNOWN, 0 UNKNOWN intersecting; control honest). The
  63960 figure was the stale committed record; 63962 is the live census and is
  not a new repair-induced residual.
- The only failing courts are the two pre-existing quarantined items
  (`RT-RECEIPT-CLOSURE`, `RT-SUBSTITUTION-WITNESS`); both signatures match the
  manifest and their exit conditions are **not** met, so they stay quarantined.
- `run_courts.py --phase 18 --phase 20` exit 0 (2 tolerated).

### Phase 24 → 17/19 pass; OPEN on RT-CANDIDATE-FREEZE

Regenerated the pure derived planes through their own `--measure` entry points,
in dependency order:

1. `downstream_failures.py --measure` → `failures.json`; the 132 unclassified
   atlas leftovers are now classified/preserved (findings 0, control honest).
2. `downstream_high_value.py --measure` → `high-value-tier.json`; carried rows
   now agree with the committed 24.7 rows (findings 0).
3. `downstream_reconciliation.py --measure` → `reconciliation.json` (findings 0).
4. Updated the two changed bound roots in
   `docs/PHASE-24-DOWNSTREAM-1000-SEAL.md` §11 (atlas root
   `42da2107…`, residual root `8dd56f73…`) from `seal_bound_roots`, so the seal
   document again carries every derived marker.

Result: `RT-FAILURE-MINIMIZATION`, `RT-HIGH-VALUE-TIER` and
`RT-ATLAS-RECONCILIATION` **pass**. Their three quarantine entries' exit
conditions ("the court passes and the record is regenerated") are met, so the
entries were removed from `docs/CI-QUARANTINE.json`.

Remaining, genuine:

- **RT-CANDIDATE-FREEZE (blocking).** Recorded `identity_hash` 72e9b232… (crate
  0.0.46, libcrypto 1c03ec0a…) does not reproduce from the current committed
  install (derived e7ca50c4…, crate 0.0.54, libcrypto 836b3675…). The 24.11
  freeze `--measure` **succeeded** at the current install (identity e7ca50c4…,
  holdout 1 recipe-backed / 199 venue-limited, rerun appended). Its 24.12 P1000
  companion `--measure` was **OOM-killed** at the 4 GiB court after rank ~391
  (`memory.peak` 4.00 GiB, `oom_kill=2`) — see
  `evidence/incidents/2026-12-02-1/RECEIPT.md`. Per §24.2 it was not retried at
  the same or larger size; the partial freeze rebind was reverted so one
  coherent identity remains. The court therefore still fails with a changed
  derivation, its quarantine signature no longer matches, and it blocks. This is
  a SEAL-tier 24.11+24.12 re-measurement in an 8 GiB-capped court, not a bounded
  CI edit.
- **DOWNSTREAM-1000-SEAL (quarantined, signature matches).** The genuine
  180/181 baseline result (xilinx-bootgen DROP_IN_FAIL), 819/1000
  NOT_APPLICABLE and the five non-claims. Exit condition not met; entry kept.

## Verification

    run_courts.py --phase 18 --phase 20            -> exit 0 (2 tolerated)
    run_courts.py --phase 18 --phase 20 --phase 24 -> exit 1
        phase 18: all_pass, exact reproduction
        phase 20: regen exact; 2 quarantined failures tolerated
        phase 24: 17/19 pass; DOWNSTREAM-1000-SEAL tolerated;
                  RT-CANDIDATE-FREEZE BLOCKING (identity drift, changed signature)

`docs/TODO-LEDGER.md`/`.json` updated: PHASE18 DONE, PHASE20 DONE, PHASE24 OPEN
with the precise blocker. No threshold was lowered, no verdict edited, no
blocking item was quarantined to pass, and no `src/` file was changed.
