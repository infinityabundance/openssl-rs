# cios4_equiv_full_width — bounded execution, no mathematical verdict

Identity: `staging` `cfc7bed53`. Subject harness: `cios4_equiv_full_width`
(`src/bn/arith.rs:5860-5891`, byte-identical to the FRC-5 candidate source
`d6b0c395` for these spans). This receipt records the first execution of the
harness, which had been committed but never run
(`evidence/frc/FRC-1-2-4-DECOMPOSITION.md` item 1.17).

## Verdict

**`VERIFICATION:- FAILED` — `BLOCKED_INFEASIBLE`.** The run did **not**
establish the `N=4` identity. The only reported error is the oracle loop's
unwinding assertion:

```
Check 618: kani_proofs::reduce_512.unwind.0
         - Status: ERROR
         - Description: "unwinding assertion loop 0"
         - Location: evidence/frc5/cios4-full-width/cios4_extract.rs:204
SUMMARY:
 ** 0 of 618 failed (13 unreachable)
VERIFICATION:- FAILED
Verification Time: 83.828995s
```

The summary reports `0 of 618 failed (13 unreachable)` and no assertion in
`mont_mul_cios_fixed` failed; the sole ERROR is the unwinding assertion. The
post-loop oracle assertions are nevertheless not a verdict when the loop is not
fully unwound. This is not a counterexample to the identity; it is a harness
limitation. The harness's `#[kani::unwind(256)]` did not fully unwind
the oracle's 256-iteration `reduce_512`; CBMC stopped at iteration 256
(`kani.log:5485`). The same callee-scope limitation was recorded for Lemma 1 in
`evidence/performance-frontier/campaigns/PFP-53/RECEIPT.md`.

## Command and bound

```
bash docker/openssl-rs-court.sh exec sh evidence/frc5/cios4-full-width/run.sh
  inner: kani-driver evidence/frc5/cios4-full-width/cios4_extract.rs \
           --harness cios4_equiv_full_width
```

* Instrument: Kani 0.68.0 (standalone), CBMC 6.11.0, rustc 1.100.0-nightly
  (8925ea358 2026-08-20), toolchain `nightly-2026-08-21`.
* `cargo kani` is absent from the pinned bundle (`no such command: kani`), so
  the standalone driver is the only path; the extraction is described below.
* Bound: `KANI_TIMEOUT=600` s (the committed runner's default in
  `evidence/frc/p256-harnesses/run.sh`), **not extended**. The run completed in
  **85 s** (verification time 83.83 s); it did not hit the bound.
* Court: `openssl-rs-court:1`, cgroup `memory.max` = 4,294,967,296 B (4 GiB),
  `RLIMIT_DATA` = 4 GiB. Host `available` immediately before the run: 12 GiB;
  `cap = min(4g, 12g - 8g) = 4g`, floor met.
* Observed peak: sampled cgroup `memory.current` **4,283,785,216 B (3.99 GiB)**.
  `memory.peak` reads 4,294,967,296 B but is cumulative and not reset-able on
  this host. `memory.events` `max` moved 82,770 → 82,773 (three reclaims at the
  cap); `oom` and `oom_kill` stayed 0. The run fits 4 GiB only barely.
* Log: `evidence/frc5/cios4-full-width/kani.log` (1,228,597 B; summary
  8602-8609, unwinding line 5485).

## What the extraction is, and what it is not

The pinned Kani bundle has no `cargo-kani`, so the in-crate
`cargo kani --harness cios4_equiv_full_width` path is unavailable. The
standalone driver takes one file. `cios4_extract.rs` is a mechanical copy of:

* `mul_add_carry` (`src/bn/arith.rs:1825-1830`),
* `mont_mul_cios_fixed` (`src/bn/arith.rs:2058-2129`),
* the `kani_proofs` module and harness (`src/bn/arith.rs:5753-5892`),
* `constant_time_select` (`src/runtime/constant_time.rs:128-130`).

Mechanical changes only: `super::` call spelling; `value_barrier` is the
identity (the established substitution in
`evidence/frc/p256-harnesses/01_mont_reduce_into.rs:19-22`); and `core::` is
spelled `std::` because the standalone driver has no implicit `core` extern.
No `src/` file changed.

## What it establishes / does not establish

**Establishes:** an executed, bounded, candidate-bound record that the
committed single-query harness does not discharge the `N=4` identity on this
venue, and that the failure is the oracle's unwinding assertion rather than a
counterexample.

**Does not establish:** the `N=4` identity (item 1.17 stays outstanding); any
deployed width (the FRC-5-reachable CIOS widths are 6/9/32/48/64, and P-256
uses SOS+REDC, not CIOS); anything about the shipped DSO (Kani names source
compiled by its rustc, not the DSO bytes).

**Sites flipped: 0.** No FRC-5-reachable operation uses `N=4`; even a pass would
flip 0 deployed sites. This is stated plainly because an `N=4` result must not
be presented as production width.

## Why no retry

The run was not retried with `--default-unwind 257` or a larger cap. It already
reached the 4 GiB cap, and AGENTS.md section 24 forbids retrying at the same or
a larger size after a cap event. The successor is a decomposed oracle (or a
proof assistant), not more bit-blasting — the same conclusion PFP-53 reached for
Lemma 1.

## Machine record

`evidence/frc5/cios4-full-width/RESULT.json`. The status record
(`evidence/frc/FRC-ITEM-STATUS.json`) moves FRC-1 item 1.17 from `NOT_RUN` to
`BLOCKED_INFEASIBLE` with `qualifier: unwinding_assertion`.
