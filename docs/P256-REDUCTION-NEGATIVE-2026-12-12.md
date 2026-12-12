# P-256 specialised Montgomery reduction — a fourth measured negative (2026-12-12)

**Status: RECORDED NEGATIVE RESULT. The change was implemented, measured, and
reverted; the tree is unchanged.** This record exists so the work is not
repeated, and so the remaining direction is stated once.

**Why a separate document.** The earlier record,
`docs/P256-OPTIMISATION-ATTEMPTS-2026-12-11.md`, is titled and counted as *three*
negatives (formula- and inversion-level). This fourth result is reduction-kernel
work with a different cause and a different conclusion, so it is recorded here
rather than folded into that arithmetic. The earlier document remains the record
of those three experiments.

Branch `staging`, source HEAD `74fb44b80` at record time. Measurements are
timing-only on the local host; they are not a competitive verdict and not a
cryptographic claim.

## The adoption bar

The same pre-set bar as the earlier experiments: **adopt only if the change
reproduces a speedup on the operation that would be adopted, with no regression
on the production workload that exercises it.** A change that wins only in
isolation but loses end-to-end does not pass.

## Hypothesis

The generic REDC performs a fixed number of reduction products per multiply.
For P-256 the prime has `n0 = 1` and a specific limb structure, so a specialised
Montgomery reduction can exploit them:

- the quotient digit is the low limb;
- each row is an exact `u128` shift/subtract combination;
- the reduction product count falls from **20 to 0** for the P-256 modulus,
  and from **36 to 16** per multiply overall.

The expectation was that removing the reduction multiplies would show up as
time on multiply, squaring and the fixed-base path.

## Implementation

A P-256-specialised REDC exploiting `n0 = 1` and the prime's limb structure,
wired into the P-256 field kernel.

## Differential evidence

Bit-identical to the generic path on all cases:

| input class | cases |
|---|---:|
| adversarial accumulators | 8 |
| random non-canonical 9-limb values | 2,048 |
| genuine 4×4 products | 2,048 |
| **values compared** | **4,104** |

Each value was checked with one and with two conditional subtractions, giving
**8,208 comparisons**, all bit-identical.

## Measured (pre-set bar: faster targeted op, no end-to-end regression)

| workload | current | specialised REDC | ratio |
|---|---:|---:|---:|
| 4-limb multiply | 27.07 ns | 34.71 ns | **1.28× slower** |
| squaring | 23.88 ns | 30.00 ns | slower |
| fixed-base `kG` | 119.4 us | 137.6 us | slower |
| ECDSA sign | — | — | ~1.12× slower |
| ECDSA verify | — | — | ~1.12× slower |

**Verdict: reverted.** The change lost on every measured operation and on both
end-to-end paths.

## Cause — the useful part

`MODULUS` and `N0` are `const`, so **LLVM already constant-folds the generic
REDC**: each multiply by a constant modulus limb becomes a single `imul`, and
the compiler strength-reduces where profitable. Replacing three `imul`s per step
with roughly **twelve shift/add micro-ops** increases front-end pressure and
does not reduce the real work. The separated reduction was already optimal in
the form the compiler emits for this shape.

**Conclusion: pure-Rust separated REDC cannot beat the compiler's
constant-folded version.** This closes the separated-REDC direction with
evidence. The remaining path is a **fused CIOS kernel**, which requires
`mulx`/`adcx` and therefore assembly or intrinsics; that is a different class of
change and is not attempted here.

## What this prevents

- Re-implementing a separated Montgomery reduction in Rust for P-256 on the
  theory that fewer reduction products means less time, when the `const`
  modulus is already folded by the optimiser.
- Treating "20 → 0 reduction products" as a win without measuring; it is a
  source-level count, not a timing result.
- Pursuing a pure-Rust fix for the per-operation field cost; the remaining lever
  is a fused CIOS kernel.
