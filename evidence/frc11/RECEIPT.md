# FRC-11 — one machine-checked property of a bounded P-256 primitive (status: PARTIAL)

```yaml
task:            FRC-11 (docs/FRC-TODO.md)
primitive:       mul_add_carry(a: u64, b: u64, c: u64, d: u64) -> u128
source:          src/bn/arith.rs lines 1814-1819 (doc comment 1805-1812, #[inline(always)] 1813)
source_identity: commit 44d558007d27a04dbaeb1931e697cc72a9aa06f4
instrument:      Kani 0.68.0 (standalone) + CBMC 6.11.0 (bundled rustc nightly-2026-08-21)
verdict:         PARTIAL — positive check SUCCESSFUL, mutation control FAILED, artefact link NOT_RUN
date:            2026-11-28
```

## 1. The primitive and its line range

The bounded primitive is the named multiply-accumulate helper
`mul_add_carry` at `src/bn/arith.rs` **lines 1814-1819**:

```rust
fn mul_add_carry(a: u64, b: u64, c: u64, d: u64) -> u128 {
    (a as u128)
        .wrapping_mul(b as u128)
        .wrapping_add(c as u128)
        .wrapping_add(d as u128)
}
```

The doc comment (L1805-1812) states the intended contract: `a*b + c + d`, with
maximum `(2^64-1)^2 + 2*(2^64-1) = 2^128 - 1`, so the arithmetic cannot
overflow.

Relationship to the P-256 field kernel: `src/ec/p256.rs` performs the identical
multiply-accumulate **inline** in `wide_mul_into` (L613-618) and
`mont_reduce_into` (L720-725), using the same `u128` `wrapping_mul`/`wrapping_add`
column-accumulator shape; it does not call the named `mul_add_carry` by name.
The named helper is the canonical primitive the task asks for, and its operation
is exactly the one the P-256 field kernel executes.

## 2. The theorem (stated from the code, not from a false candidate)

The task's candidate asserted `carry <= 1`. **That is false for this primitive.**
`mul_add_carry` returns a `u128`, and its callers split it as
`lo = v as u64`, `hi = (v >> 64) as u64`; `hi` is the full high 64-bit half, in
`[0, 2^64)`, not bounded by 1. The true contract was therefore stated and proved
instead.

**Domain.** The full declared input domain: every 4-tuple `(a, b, c, d)` with
`a, b, c, d ∈ [0, 2^64)`. No input is excluded; no precondition is assumed.

**Theorem.** For all `a, b, c, d ∈ [0, 2^64)`, with
`v = mul_add_carry(a, b, c, d)`, `lo = v as u64`, `hi = (v >> 64) as u64`:

1. the exact 128-bit sum `a·b + c + d` does not overflow `u128`
   (the `checked_*` chain is `Some`), and
2. `mul_add_carry(a, b, c, d) == a·b + c + d` — the `wrapping_*` result equals
   the exact mathematical sum, i.e. no wraparound occurs, and
3. `a·b + c + d == lo + hi·2^64` — the carry-out `hi` is the exact high half.

## 3. Tool identity (digests verified with `sha256sum`)

Reused from `forensics/frc/TOOLS.json`; re-computed on this venue and matching:

| binary | sha256 | match |
|---|---|---|
| `/tmp/kani-dl/kani-0.68.0/bin/kani-driver` | `a0f84272664e45a6b9f1ad7671c2e20aa4523676fb57f5310c18b0a359278a6d` | yes |
| `/tmp/kani-dl/kani-0.68.0/bin/cbmc` | `01ae2ae74a9dc5673631e42256f780393081650f4a22d6f4220566c0deb1643a` | yes |
| `/tmp/kani-dl/kani-0.68.0/bin/kani-compiler` | `6edc7d6198e86ac2b84742662999f64a4ede56bb412b9532c03888c05ed13272` | yes |

Versions: `Kani Rust Verifier 0.68.0 (standalone)`, `6.11.0 (cbmc-6.11.0)`.

Command (standalone mode; cargo mode is known-broken on this venue):

```
export KANI_HOME=/tmp/kani-dl/kani-0.68.0
export LD_LIBRARY_PATH="$KANI_HOME/lib:$KANI_HOME/lib/rustlib/x86_64-unknown-linux-gnu/lib:$HOME/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu/lib"
export PATH="$KANI_HOME/bin:$PATH"
kani-driver evidence/frc11/mul_add_carry_harness.rs
```

No `#[kani::unwind]` was required (the primitive has no loops). No unwinding
assertion is present, so the success is not vacuous.

## 4. Positive verdict

Harness: `evidence/frc11/mul_add_carry_harness.rs` (the primitive body is
byte-identical to the committed source).

```
SUMMARY:
 ** 0 of 32 failed (1 unreachable)

VERIFICATION:- SUCCESSFUL
Verification Time: 12.108679s

Manual Harness Summary:
Complete - 1 successfully verified harnesses, 0 failures, 1 total.
```

The three theorem assertions all reported `SUCCESS`:
`assertion.2` ("a*b + c + d overflows u128"), `assertion.3` ("wrapping result
differs from exact sum"), `assertion.4` ("carry split mismatch").

The two "unsupported construct" warnings (`caller_location`, foreign
`rust_begin_unwind`) live on the std **panic path**, which is unreachable when
every assertion holds; both report `SUCCESS` (unreachable) and do not affect the
verdict.

## 5. Mutation control (mandatory)

Mutant: `evidence/frc11/mul_add_carry_harness_mutant.rs` — a single deliberate
operand swap: `.wrapping_mul(b as u128)` → `.wrapping_mul(u64::MAX as u128)`.
(The swap also makes `b` unused; that is a compile warning only.)

```
SUMMARY:
 ** 1 of 32 failed (1 unreachable)
Failed Checks: FRC-11: wrapping result differs from exact sum
 File: ".../mul_add_carry_harness_mutant.rs", line 48, in mul_add_carry_is_exact_and_carry_split

VERIFICATION:- FAILED
```

Failing assertion: `mul_add_carry_is_exact_and_carry_split.assertion.3` at
`mul_add_carry_harness_mutant.rs:48:5` ("FRC-11: wrapping result differs from
exact sum"). The check detects the defect, so the positive result is not a
vacuous tautology.

## 6. Honest limit (why this is PARTIAL, not DONE)

The theorem names the **source text as compiled by Kani's bundled rustc
nightly-2026-08-21 (rustc 1.100.0-nightly)**, not the pinned 1.98.1 build and not
the shipped DSO. FRC-11's acceptance text requires "the theorem statement
mentions the specification and the artefact, not the source", and that connection
(interpretation / translation validation / object-code correspondence) is
**FRC-4**, which is not discharged here. The acceptance text further demands the
proof tool, version and digest (recorded above), an explicit domain with every
excluded input (none excluded, §2), and a deliberately mutated kernel making the
check fail (§5). FRC-11 therefore remains blocked on FRC-4 and is **not DONE**;
the machine record `evidence/frc/RECEIPT.md` and the registers are not moved to
a discharged state by this receipt.
