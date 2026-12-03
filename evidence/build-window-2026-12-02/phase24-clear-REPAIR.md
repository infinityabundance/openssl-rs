# Phase-24 clear (RT-BLOCKER + 3 seal DROP_IN_FAIL)

Source identity: `staging` @ `e15fd7ed6`. No commit/push. No `src/` change.
Court: existing `openssl-rs-court` (cgroup 4 GiB, `/work` = the checkout); one heavy
command at a time. Host `available` was 16 GiB before each run, so the §24.4 cap is
4 GiB. The full P1000 plane was **not** regenerated: it needs 8 GiB and has not been
re-measured since the host fell below the §6.1 8 GiB + 12 GiB floor; the three
families were re-run individually instead. No pass is claimed that a court did not
report.

## A. libssh blocker (stale claim — verified, corrected)

Committed evidence `forensics/downstream/p1000-run.json` has `verdict:p1000:libssh`:
authority and candidate both `L7-functional`, `DROP_IN_PASS`, `residual: none`; the
build/link recipe is `recipe:libssh:0.10.6` via CMake. The pinned-cmake admission is
`_VENUE_CMAKE_AUX` + `_LATE_RECIPE_OVERRIDES["libssh"]` (`29a5816d8`).

`forensics/tools/downstream_remediation.py`: the stale
`still-blocked:libssh` / `missing_tool: cmake` action is replaced by
`recipe-fix:libssh` (`still_blocked: false`, no `missing_tool`), preserving why the
earlier venue believed it blocked. The sensitivity-control mutation that clears a
still-blocked flag now uses its dual (mark a resolving action still-blocked) when no
still-blocked action remains, so the detector stays exercised.

`blocker-remediation.json` regenerated: `still_blocked_actions=0`, `findings=0`,
`control honest=True`. `RT-BLOCKER-REMEDIATION` now passes.

## B. The three DROP_IN_FAIL — diagnosis and disposition

Re-run: `downstream_runtime.py --measure --only nmh,partclone,xilinx-bootgen
--reuse-committed --reuse-previous-candidate --output court/phase24-runtime-diag.json`
(fresh builds/runs for the three; the other rows are reused and are not a
candidate-bound aggregate). Log: `phase24-clear-diag-runtime.txt`.

| family | p1000 reason | re-run (same candidate) | disposition |
|---|---|---|---|
| nmh | configure failed (`...opendir... none required`) base L4→candidate L1 | **L7-functional, reached** | not reproducible; transient full-run step, not recipe/fixture |
| partclone | torrent SHA-1/restore (`open_target error(2)`) L5 | **L7-functional, reached** | not reproducible; transient target-open, not recipe/fixture |
| xilinx-bootgen | consumer did not sign fixture L5 | **L5-loaded** (reproduces) | genuine, root-caused below |

### xilinx-bootgen root cause (genuine, consumer private-layout UB)

One bootgen binary built from pristine `xilinx-bootgen_2022.2`, run with the *same*
fixture:

- candidate `libcrypto.so.3` → exit **139 (SIGSEGV)** in
  `Key::ParseOpenSSLKey(FILE*)` ← `Key::ParseSecret` ←
  `AuthenticationContext::ParsePSKeyFile` ← `ZynqMpBootImage::Add`
  (`phase24-clear-diag-xilinx-bt.txt`).
- authority `libcrypto.so.3` → exit **0**, `Bootimage generated successfully`
  (`phase24-clear-diag-xilinx.txt`).

The source ships a copy of OpenSSL 1.1.0's private `struct bignum_st` in
`xil-bignum.h` and directly dereferences `RSA_get0_n/d/e(...)->d`. That layout is
not part of the OpenSSL 3 ABI; BIGNUM is opaque. The authority happens to preserve
the offset, the candidate's Rust BIGNUM does not, so bootgen reads a bad `d` and
`memcpy` faults. This is UB in the consumer, not a candidate public-ABI/crypto
regression. It cannot be fixed in the fixture or recipe without patching the
pristine source (forbidden); it is recorded as a bounded `DROP_IN_FAIL`
(consumer-private-layout), not hidden.

## C. Court verdict

- `phase24_courts.py` (log `phase24-clear-courts.txt`): **18/19 pass**. Only
  `DOWNSTREAM-1000-SEAL` fails, with 9 instrument findings: 7 stale hand-authored
  seal-doc markers/hashes and 2 genuine — `223/226` measurable families reach the
  authority baseline (xilinx L5 vs L7; nmh/partclone's plane rows are the transient
  ones above) and `L4-linked 225 < measurable 226`.
- `run_courts.py --phase 24` (log `phase24-clear-run-courts.txt`): exit 1,
  `BLOCKING run_courts/phase24/DOWNSTREAM-1000-SEAL`. It also reports the stale
  quarantine entries `q-courts-phase24-rt-candidate-freeze` and
  `q-courts-phase24-downstream-1000-seal` as RESOLVED (signature changed) and due
  for removal; they were left in place here (no CI-config edit in this batch).

The seal is left failing honestly: it cannot pass while a measurable family is below
its authority baseline, and the seal document cannot truthfully carry the derived
"all 226" marker. `all_pass` is **not** claimed.

## Logs

`phase24-clear-baseline.txt` (before), `phase24-clear-remediation.txt`,
`phase24-clear-diag-runtime.txt`, `phase24-clear-diag-xilinx.txt`,
`phase24-clear-diag-xilinx-bt.txt`, `phase24-clear-courts.txt`,
`phase24-clear-run-courts.txt`.
