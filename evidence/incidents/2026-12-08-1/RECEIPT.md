# Memory incident — 2026-12-08-1

Classification: AGENTS.md §24.1 — a cgroup OOM kill of a process during a heavy
command. Enforced cap did its job; the host was not at risk.

Source identity: repository `/home/user/DEV/openssl-rs`, branch `staging`,
session of the A11 re-emission at `S = e37a68db3` (HEAD `6daa6fc12`).
Recorded in `forensics/PHASE2-REEMISSION-E37A68DB3.md` §F, row 1.

All values below are transcribed from that receipt; anything not recorded there
is marked `NOT_RECORDED` rather than inferred.

## §24.6 fields

| field | value |
|---|---|
| **command** | `python3 -m unittest forensics.tools.tests.test_sigstore_bundle` — all 61 tests in the module |
| **`available` before** | 45–46 GiB (46 GiB at start of the session; never below 45 GiB throughout, per §F) |
| **cap** | 6 GiB (`MemoryMax=6G`, `MemorySwapMax=0`) |
| **observed peak** | `NOT_RECORDED` — neither process peak RSS nor cgroup `memory.peak` was captured |
| **OOM evidence** | kernel OOM killer inside the enforced scope, quoted in §F: `systemd[…] run-p155381-i150932.scope: The kernel OOM killer killed some processes in this unit`, timestamp `03:32:46` |
| **what was lost** | the aborted run's result; no evidence record was produced by this attempt. No repository data and no host state were lost — the kill was contained in the scope cgroup. |
| **reduced unit that replaced it** | first the single in-process test `test_the_producer_is_deterministic_in_process` at a 12 GiB cap (cgroup peak 4.30 GiB, OK), which measured the in-process requirement; then the full module at an 8 GiB cap (cgroup peak 6.50 GiB, OK, 58.3 s) |
| **modules subsequently run** | the 15 named modules (§D), all OK, 433 tests, 0 failures, 0 errors — see the list at the end of this receipt |

Host reserve: `available` remained 45–46 GiB; because the peak was not captured,
the exact `cap + peak` headroom cannot be reconstructed beyond that figure.

## Why 4 GiB was not enough (measured, not guessed)

The module hashes the whole 2,275,645,166-byte (≈ 2.28 GB) evidence population.
Python does not return those arenas to the OS, so the in-process test retains
~4.3 GiB and the later subprocess tests add ~2.3 GiB in the same cgroup; the
module peaks at 6.50 GiB. A 6 GiB cap is therefore known-insufficient for this
module. See `2026-12-08-2` for the companion in-process measurement.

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
