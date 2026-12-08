# Memory incident — 2026-12-08-4

Classification: AGENTS.md §24.1 — a cgroup OOM kill (`rc 137`, `SIGKILL`) of a
process during a heavy command. Enforced cap did its job; the host was not at
risk.

Source identity: repository `/home/user/DEV/openssl-rs`, branch `staging`,
session of the A11 re-emission at `S = e37a68db3` (HEAD `6daa6fc12`).
Recorded in `forensics/PHASE2-REEMISSION-E37A68DB3.md` §F, row 5 (second
attempt, 8 GiB).

All values below are transcribed from that receipt; anything not recorded there
is marked `NOT_RECORDED` rather than inferred.

## §24.6 fields

| field | value |
|---|---|
| **command** | `python3 forensics/tools/evidence_currency.py --freshness` |
| **`available` before** | 45–46 GiB (46 GiB at start; never below 45 GiB throughout, per §F) |
| **cap** | 8 GiB (`MemoryMax=8G`, `MemorySwapMax=0`) |
| **observed peak** | `NOT_RECORDED` — neither process peak RSS nor cgroup `memory.peak` was captured |
| **OOM evidence** | `rc 137` (`SIGKILL`); §F classifies the four capped events as "killed by their own cap". The kernel OOM line itself is `NOT_RECORDED` for this event. |
| **what was lost** | the aborted freshness scan's output; no evidence record was produced by this attempt. No repository data and no host state were lost — contained in the scope cgroup. |
| **reduced unit that replaced it** | the same scan at a 24 GiB cap (OK, cgroup peak 9.83 GiB), which measured the requirement; then a re-run at a 12 GiB cap (OK, above the measured peak) |
| **modules subsequently run** | the 15 named modules (§D), all OK, 433 tests, 0 failures, 0 errors — see the list at the end of this receipt |

Host reserve: `available` remained 45–46 GiB; because the peak was not captured,
the exact `cap + peak` headroom cannot be reconstructed beyond that figure.

## Why 8 GiB was not enough (measured, not guessed)

`evidence_currency.py --freshness` parses every evidence record and peaks at
9.83 GiB / 10,553,618,432 B, which is above the 8 GiB cap applied here. This
attempt and the 6 GiB attempt in `2026-12-08-3` are both below the requirement
and are known-insufficient.

## Modules subsequently run

After the measured caps were established, these 15 named modules ran (one
process per module, `MemoryMax=8G`, `MemorySwapMax=0`), all OK, 433 tests total
(0 failures, 0 errors):

`test_harden` (69), `test_a11_identity` (14), `test_sigstore_bundle` (61),
`test_verification_summary` (42), `test_corrections` (58),
`test_policy_engine` (40), `test_freeze_order` (12), `test_freeze_reemit` (13),
`test_freeze_all` (10), `test_freeze_observed_at` (14),
`test_freeze_snapshot` (18), `test_pin_resolvability` (17),
`test_evidence_currency` (5), `test_record_identity` (17),
`test_continuous_enforcement` (43).

## Claim discipline

This receipt is not a pass for anything. Per §24.7 no suite result is `PASS` on
the strength of an interrupted run; the 433-test total above is the later,
separately observed run, not this attempt.
