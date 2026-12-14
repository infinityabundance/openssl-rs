# P-256 optimisation attempts — three measured negatives (2026-12-11)

**Status: RECORDED NEGATIVE RESULTS. All three changes were tried, measured,
and reverted; the tree is unchanged.** This document exists so the work is not
repeated. Three negatives are a result, not a failure: each one closes a
plausible lever with evidence, and the pre-set adoption bar was fixed before any
number was taken.

Branch `staging`, HEAD `526ba13ec` at record time. Measurements are timing-only
on the local host; they are not a competitive verdict and not a cryptographic
claim. The field kernel cited is the 4-limb P-256 representation in this tree.

## The adoption bar (set before measurement)

For every experiment the rule was the same and was written down before the run:
**adopt the change only if it reproduces a speedup on the operation that would
be adopted, with no regression on the production workload that exercises it.**
Concretely, the targeted operation must beat the current implementation across
repeated runs and the end-to-end fixed-base / verify path must not get slower.
A change that wins only in isolation but loses end-to-end does not pass.

All three experiments failed that bar. None was kept.

---

## Experiment 1 — dedicated complete `a = -3` doubling

**Hypothesis.** Replace the current doubling, which calls `rcb_add(P, P)`
(14 multiplications, 0 squarings), with the dedicated complete `a = -3`
doubling of RCB Algorithm 6 (10 multiplications + 3 squarings). Four fewer field
multiplications should show up as time.

**Implementation.** A dedicated complete doubling for the P-256 curve constant
`a = -3`, using the RCB Algorithm 6 schedule, wired into the fixed-base path.
Differential test against the existing `rcb_add(P, P)` route for the identity,
`G`, `-G`, a point with `Z = 2`, a point with `y = 0`, `2G`, and a random
scalar; `table_mul` output unchanged for 64 scalars.

**Measured (pre-set bar: faster targeted op, no end-to-end regression):**

| workload | current | dedicated doubling | ratio |
|---|---:|---:|---:|
| fixed-base `table_mul` | 109,976 ns | 115,771 ns | 0.95x |
| doubling-only | 578.3 ns | 611.8 ns | 0.945x |

Reproduced across three runs. Both measurements are slower.

**Verdict: reverted.** The differential passed, but the change lost on both the
operation and the end-to-end path.

**Cause.** Montgomery squaring in this tree costs the same as a multiplication —
`S` is implemented as `wide_mul_into(a, a)` — so "four fewer multiplications" is
not four fewer multiply-cost units: the three squarings are priced as three
multiplications. The schedule therefore performs about the same work, and the
dedicated doubling has a worse serial dependency chain, which is where the loss
comes from.

---

## Experiment 2 — dedicated 4-limb squaring

**Hypothesis.** A dedicated 4-limb squaring computes 6 cross products (doubled)
plus 4 squares = 10 products instead of 16, so squaring should be materially
cheaper than `mul(a, a)`. Apply it to the Mont, Solinas and Arch kernels.

**Implementation.** A dedicated 4-limb squaring applied to all three P-256 field
kernels.

**Differential evidence.** 11 edge cases, 9 carry-stressing patterns and 512
random values — bit-identical to `mul(a, a)` on all three kernels (Mont,
Solinas, Arch).

**Measured (bar: faster targeted op, no end-to-end regression):**

| workload | current | dedicated squaring | ratio |
|---|---:|---:|---:|
| squaring | 21.85 ns | 20.70 ns | 1.05x |
| fixed-base `kG` | 118.8 us | 121.4 us | 0.98x |
| ECDSA sign | — | — | 1.004x |

The isolated squaring is ~5% cheaper, but the production paths are flat to
slightly slower.

**Verdict: reverted.** The targeted operation passed; the end-to-end workloads
did not, so the bar was not met.

**Cause.** The REDC reduction step itself performs a fixed 16 products, which
caps the theoretical end-to-end gain at about 1.23x even if the multiply stage
were free. More importantly, the production fixed-base path performs essentially
no squarings except inside the inversion, so a cheaper squaring barely touches
the measured workload. The tree's squaring being no cheaper than multiplication
is a real inefficiency, but fixing it is only worthwhile if the reduction is also
changed to make the gain measurable.

---

## Experiment 3 — constant-time binary extended-GCD inversion

**Hypothesis.** Replace the Fermat inversion (`p - 2` exponentiation: 256
squarings + 128 multiplies, since `p - 2` has Hamming weight 128) with a
constant-time binary extended-GCD inversion: a fixed 1024 iterations, with a
proven bound.

**Implementation.** A constant-time binary extended-GCD inversion with a fixed
1024-iteration bound.

**Differential evidence.** Bit-identical to the Fermat inverse for 1,200 random
values plus edge cases, across all three kernels.

**Measured (bar: faster targeted op, no end-to-end regression):**

| workload | Fermat | binary ext-GCD | ratio |
|---|---:|---:|---:|
| inversion | 10,666 ns | 15,316 ns | 0.70x |
| affine export | 10,890 ns | 16,951 ns | 0.64x |
| verify | — | — | 0.983x |

**Verdict: reverted.** The change is correct but substantially slower, and the
end-to-end verify regressed.

**Cause.** The Arch kernel's field operations are cheap enough that 384 hardware
field operations (the Fermat schedule) beat 1024 masked 4-limb
shift/compare/subtract steps. The fixed iteration count, which is what makes the
GCD route constant-time with a proven bound, is also what makes it lose here.

---

## Correction — the "70 microseconds" affine-export figure

An earlier in-process probe attributed about **70 microseconds** to the affine
export. That figure was wrong. The direct measurement recorded here puts the
Fermat inversion at about **10.7 us** and the affine export at about **10.9 us**.
`to_affine` is therefore roughly **three percent** of a 361 us verify, not a
fifth.

The correction matters because it redirects the work: the affine export is not
where the ECDSA verify time goes, so optimising it cannot close the gap. This is
the same reason Experiment 3 was never going to move the end-to-end number much
even before it lost on the isolated measurement.

---

## Conclusion — where the lever actually is

The three experiments rule out **formula-level** and **inversion-level** changes
as the lever:

- a different complete doubling formula does not help because squaring is priced
  as multiplication here (Experiment 1);
- a dedicated squaring does not help because the reduction, not the multiply
  stage, dominates and the production path barely squares (Experiment 2);
- a different inversion algorithm does not help because the fixed-iteration GCD
  schedule is more expensive than 384 cheap field operations (Experiment 3).

**The lever is the field kernel's per-operation cost** — about **21 nanoseconds
per 4-limb multiplication** in this tree, against OpenSSL's `nistz256` assembly.
Closing the P-256/ECDSA gap needs a **faster fixed-width field kernel**: ADX/MULX
scheduling of the multiply chain, and a dedicated squaring paired with a cheap
reduction. Different formulas will not get there.

The tree's squaring costing the same as multiplication is a genuine inefficiency
worth fixing — but only if the reduction is changed at the same time so the gain
becomes measurable. A squaring change on its own is not worth adopting, as
Experiment 2 shows.

## What this prevents

- Re-trying a dedicated complete doubling schedule to "save four
  multiplications" in a tree where squaring is not cheaper than multiplication.
- Re-trying a dedicated squaring without first making the reduction cheaper.
- Re-trying a constant-time extended-GCD inversion to beat Fermat by operation
  count while the constant-time iteration bound dominates.
- Re-measuring the affine export as if it were a fifth of verify time.

Every one of these can now be rejected from evidence instead of re-implemented.
