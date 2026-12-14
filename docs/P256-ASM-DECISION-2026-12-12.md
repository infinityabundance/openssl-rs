# P-256: keep the fused-CIOS Rust kernel; the asm! fork (decision, 2026-12-12)

## Decision

The shipped P-256 field-multiply path stays the **fused-CIOS Rust kernel** added in
`3e071f8d8` (`mulx` + `adcx` intrinsics inside one `#[target_feature]` boundary,
with a generic fallback). **No `asm!` kernel is added in this cycle.**

## What the record says

- Pure-Rust P-256-specialised reduction: **1.28× slower**; closed as a direction
  (`docs/P256-REDUCTION-NEGATIVE-2026-12-12.md`). LLVM already folds the
  `const` modulus multiplies to single `imul`s.
- Fused CIOS with explicit carry chains: **multiply 23.949 → 16.354 ns (−31.7%)**,
  fixed-base `k·G` **−17.1%** (`docs/P256-FUSED-CIOS-2026-12-12.md`).
- The remaining per-multiply gap to nistz256 is roughly **2.5×**. The project's
  own runs (PFP-46…48) measured the intrinsic route at no further gain, so what
  remains is a **compiler gap**: LLVM will not emit the exact paired
  `adcx`/`adox` schedule a hand-written kernel can.

## Why not asm! now

A hand-written P-256 field multiply is *unsafe Rust at a narrow boundary*, and it
would be the most trustworthy form **only if** its machine code carried a
correctness proof. The project's standard (§0, §9) is that unsafe code lives in a
narrow abstraction with a sound interface; a kernel whose bytes are not proven is
not automatically better than safe Rust compiled by an unverified LLVM — it is a
different, smaller artifact that still needs evidence.

The honest framing: `asm!` moves the trust question from "is the compiler
correct?" to "is this 40-instruction kernel correct?", which is a *better*
question but only once it is answered with a machine-checked or exhaustive
differential proof over the kernel's bytes. That machinery is not wired into this
repository for a 4-limb Montgomery multiply today.

## What would change the decision

An `asm!` kernel is admissible only when it carries all of:

1. **machine-code correctness evidence** — a machine-checked proof of the emitted
   kernel (s2n-bignum-style) or an exhaustive/structured differential over its
   instruction semantics, not just random-input testing;
2. **constant-time instrumentation** of the kernel itself (not a structural
   argument), at a named arch/compiler/profile;
3. **a runtime fallback** to the fused-CIOS Rust path and a forced-fallback test
   with identical results;
4. **a measured improvement that is worth the added trust surface** — a 2×
   multiply was the original bar, but it is **not** the deciding gate. A smaller
   improvement is admissible when (1) is satisfied and the end-to-end operation
   improves materially; the proof, not the speedup, is what admits an `asm!`
   kernel. A fast kernel without a proof is rejected at (1) regardless of speed.

Until (1) exists, this fork remains open and unshipped. Recording it as a
decision, not another experiment.

## Classification

The fused-CIOS kernel is `BOUNDARY_COVERED` (one intrinsic boundary, one documented
`SAFETY` contract, a fallback, 100k-pair differential + KAT). It is **not**
`SAFETY_DISCHARGED` for constant-time behaviour: no instrument has run on it, and
`p256-fused-mul` is a named `SKIP` under valgrind 3.19 (its virtualised CPUID
never exposes BMI2/ADX).
