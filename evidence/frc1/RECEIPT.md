# FRC-1 — mathematical correctness of the Montgomery inverse, by decomposition (status: PARTIAL)

```yaml
task:            FRC-1 (docs/FRC-TODO.md, docs/FORMAL-REFINEMENT-CERTIFICATION.md §3)
kernel:          mont_n0(m0: Limb) -> Limb  ("-m^-1 mod 2^64" for odd m)
source:          src/bn/arith.rs lines 1592-1600 (doc comment 1587-1591)
source_identity: commit 45ac2af08400ba7996d4aa8d64d669ea42a1f7ae  (Limb = u64, src/bn/limbs.rs:36)
instrument:      Kani 0.68.0 (standalone) + CBMC 6.11.0 (bundled rustc nightly-2026-08-21)
verdict:         PARTIAL — base SUCCESSFUL, step SUCCESSFUL (5 instances), mutation FAILED,
                 composition argument explicit; artefact link NOT_RUN
date:            2026-11-28
```

## 1. Specification identity

FRC-1 is "mathematical correctness of the kernel against an independent
specification, for all admitted inputs, with explicit bounds"
(`docs/FORMAL-REFINEMENT-CERTIFICATION.md` §3). The kernel here is the Montgomery
constant precomputation, whose independent specification is stated in the source
doc comment (`src/bn/arith.rs` L1587) and in the FRC-0 hierarchy
(`docs/SPECIFICATION-HIERARCHY.md`): for an odd modulus `m`,

```
mont_n0(m0) == -m0^-1 (mod 2^64),  where m0 is the low 64-bit limb of m.
```

Equivalently `m0 * mont_n0(m0) == 2^64 - 1` (i.e. `== u64::MAX`), the contract the
CIOS ladder consumes (`n0` in `mont_mul_cios_*`). This is a congruence over the
2-adic ring, not a statement about `m0` as a prime-field element, and it is
independent of the implementation's Newton iteration.

## 2. The extracted source and the two lemmas

Exact source text (mechanically extracted, byte-identical; verified with
`sed -n 1592,1600p src/bn/arith.rs`):

```rust
fn mont_n0(m0: Limb) -> Limb {
    // For odd `m0`, `m0 * m0 == 1 (mod 8)`, so `inv = m0` is correct in three
    // bits and each iteration doubles the correct width (3 * 2^6 = 192 bits).
    let mut inv = m0;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}
```

The iteration is Newton's method for the modular inverse in the 2-adic integers:
`inv' = inv * (2 - m0*inv)`. Two lemmas decompose the six-iteration loop into
machine-checkable units.

**Base.** For odd `m0`, `m0 * m0 == 1 (mod 2^3)` — i.e. the initialization
`inv = m0` is correct in three bits (the low three bits of `m0 * m0` are `1`).

**Step (residual form).** Track the *residual* `r = m0 * inv` instead of `inv`.
Multiplying the step through by `m0`:

```
m0*inv' = m0 * (inv * (2 - m0*inv)) = (m0*inv) * (2 - (m0*inv)) = r * (2 - r)
```

so the residual evolves by `f(r) = r * (2 - r)`. The body of `f` is the extracted
source statement with the substitution `inv -> r`, `m0.wrapping_mul(inv) -> r`:
every operator (`wrapping_mul`, `wrapping_sub`, the `2u64` correction) is
byte-identical. The lemma is: **for any `r` with `r == 1 (mod 2^b)`, `f(r) == 1
(mod 2^(2b))`**. It is machine-checked at the five precisions the composition
needs: `b = 3, 6, 12, 24, 32` (conclusions `2^6, 2^12, 2^24, 2^48, 2^64`).

The connection `m0*inv' == f(m0*inv)` is **associativity of `wrapping_mul`**
(integer multiplication mod 2^64): `m0 * inv * (2 - m0*inv)` regrouped. It is an
elementary rearrangement, stated here explicitly rather than machine-checked,
because the *nested* form `m0.wrapping_mul(mont_n0_step(m0, inv))` is exactly the
shape CBMC 6.11.0 cannot discharge (see §6; this is the intractability recorded
in `evidence/performance-frontier/campaigns/PFP-53/RECEIPT.md`). The residual
form removes the nesting and is the tractable formulation of the *same* step.

## 3. Domain (admitted and excluded)

Admitted: every odd `m0 in [0, 2^64)`, i.e. `m0 & 1 == 1`. The premises are
satisfiable (odd `m0` is invertible mod 2^k for every k, so `r = m0*inv` can be
`1 (mod 2^b)`), hence the proofs are **not vacuous**. Excluded: even `m0`
(no inverse mod 2^k exists; the 2-adic Newton iteration is not defined), and
`m0 = 0`. These match the callers, which pass `md[0]` of an odd modulus.

## 4. Tool identity (digests verified with `sha256sum`)

| binary | sha256 | match |
|---|---|---|
| `/tmp/kani-dl/kani-0.68.0/bin/kani-driver` | `a0f84272664e45a6b9f1ad7671c2e20aa4523676fb57f5310c18b0a359278a6d` | yes |
| `/tmp/kani-dl/kani-0.68.0/bin/cbmc` | `01ae2ae74a9dc5673631e42256f780393081650f4a22d6f4220566c0deb1643a` | yes |
| `/tmp/kani-dl/kani-0.68.0/bin/kani-compiler` | `6edc7d6198e86ac2b84742662999f64a4ede56bb412b9532c03888c05ed13272` | yes |

Versions: `Kani Rust Verifier 0.68.0 (standalone)`, `6.11.0 (cbmc-6.11.0)`.
Harness digests (this worktree, uncommitted): base `e23e7d21…`, step `8234a853…`,
mutant `5caaac9f…` (full `sha256sum` recorded in §8 reproduction).

Command (standalone mode; cargo mode is known-broken on this venue):

```
export KANI_HOME=/tmp/kani-dl/kani-0.68.0
export LD_LIBRARY_PATH="$KANI_HOME/lib:$KANI_HOME/lib/rustlib/x86_64-unknown-linux-gnu/lib:$HOME/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu/lib"
export PATH="$KANI_HOME/bin:$PATH"
kani-driver evidence/frc1/mont_n0_base_harness.rs
kani-driver evidence/frc1/mont_n0_step_harness.rs
kani-driver evidence/frc1/mont_n0_step_harness_mutant.rs
```

## 5. Verdicts (literal)

Base (`mont_n0_base_harness.rs`, one proof, no loops, no unwinding assertion):

```
Check 1: mont_n0_base_correct_mod_8.assertion.1
	 - Status: SUCCESS
	 - Description: "FRC-1 base: m0*m0 != 1 (mod 2^3) for odd m0"

SUMMARY:
 ** 0 of 1 failed

VERIFICATION:- SUCCESSFUL
```

Step (`mont_n0_step_harness.rs`, five proofs `b = 3, 6, 12, 24, 32`, each a single
multiply, no loops, no unwinding assertion). Every proof reports
`** 0 of 3 failed` / `VERIFICATION:- SUCCESSFUL` (the three checks are the lemma
assertion plus the two `mask` overflow guards, both unreachable-and-SUCCESS):

```
SUMMARY:
 ** 0 of 3 failed

VERIFICATION:- SUCCESSFUL
Verification Time: 0.18478373s
…
Manual Harness Summary:
Complete - 5 successfully verified harnesses, 0 failures, 5 total.
```

## 6. Mutation control (mandatory)

`mont_n0_step_harness_mutant.rs` is byte-identical to the step harness except one
token: the correction `2u64` is replaced by `3u64`, so the residual map computes
`r * (3 - r)` instead of `r * (2 - r)`. With `r = 1` (a valid premise for every
`b`), `f(1) = 1*(3-1) = 2 != 1`, so every instantiation must fail. It does:

```
SUMMARY:
 ** 1 of 3 failed
Failed Checks: FRC-1 step: f(r) != 1 (mod 2^64) at b=32
 File: "evidence/frc1/mont_n0_step_harness_mutant.rs", line 73, in mont_n0_step_doubles_b32

VERIFICATION:- FAILED
…
Manual Harness Summary:
Complete - 0 successfully verified harnesses, 5 failures, 5 total.
```

Failing assertion lines: `mont_n0_step_harness_mutant.rs:32` (b=3), `:40` (b=6),
`:51` (b=12), `:62` (b=24), `:73` (b=32). The positive result is not a tautology.

## 7. Composition argument (the "Final" lemma, explicit)

Let `inv_0 = m0`, `inv_{k+1} = mont_n0_step(m0, inv_k)`, and residual
`r_k = m0 * inv_k`. The base lemma gives `r_0 = m0*m0 == 1 (mod 2^3)`. Each
iteration sends `r_k -> r_{k+1} = f(r_k) = r_k * (2 - r_k)`, and the machine-checked
step lemma gives `r_k == 1 (mod 2^b)  ==>  r_{k+1} == 1 (mod 2^(2b))`. Applying the
five checked instances in sequence — `b=3` (→ 2^6), `b=6` (→ 2^12), `b=12`
(→ 2^24), `b=24` (→ 2^48), then `b=32` (→ 2^64, valid because `r_4 == 1 (mod 2^48)`
implies `r_4 == 1 (mod 2^32)`) — yields `r_5 = m0*inv_5 == 1 (mod 2^64)`, i.e.
`inv_5 == m0^-1 (mod 2^64)`. The sixth and final iteration re-applies the same
`b=32` step to give `r_6 == 1 (mod 2^64)`, so `inv_6 == m0^-1 (mod 2^64)`;
therefore `mont_n0(m0) = inv_6.wrapping_neg() == -m0^-1 (mod 2^64)`. Six
applications, each doubling the correct width from three bits, composed to reach
64 bits; every link in the chain is a machine-checked base or step instance.

## 8. Honest limit (why this is PARTIAL, not DONE)

* **Source-level, not artefact.** The lemmas are discharged by Kani's bundled
  rustc `nightly-2026-08-21` over the *extracted source text*, not the pinned
  1.98.1 build and not the shipped DSO. That link is FRC-4 (object-code
  correspondence), which is not discharged here.
* **Residual reformulation.** The step is machine-checked as the residual map
  `f(r) = r*(2-r)`; the identity `m0*inv' == f(m0*inv)` is an *elementary
  associativity* of `wrapping_mul`, stated explicitly, not machine-checked
  (its nested form is the shape CBMC cannot discharge — §1/PFP-53).
* **Five concrete step widths, not a symbolic `b`.** "for all `b <= 32`" is
  instantiated at exactly `b = 3, 6, 12, 24, 32`; the composition needs precisely
  these, so this is sufficient, but it is not a single quantified query over `b`.
* **Not the multiply.** This discharges the `mont_n0` inverse, not the CIOS
  `mont_mul_cios_*` loop-invariant lemmas for the multiply itself, which remain
  (see the FRC-1 row note). No full 64-bit `mont_n0` monolith was run, and no
  `SUCCESS` beside a failing unwinding assertion is counted.

## 9. Reproduction

```
# digests (recomputed on this venue)
sha256sum evidence/frc1/mont_n0_base_harness.rs \
         evidence/frc1/mont_n0_step_harness.rs \
         evidence/frc1/mont_n0_step_harness_mutant.rs
# verification (env in §4)
kani-driver evidence/frc1/mont_n0_base_harness.rs
kani-driver evidence/frc1/mont_n0_step_harness.rs
kani-driver evidence/frc1/mont_n0_step_harness_mutant.rs
```

## The residual↔nested connection (2026-11-28, attempted)

The composition argument above connects the residual map `r -> r*(2-r)` to the
source's nested form `inv -> inv*(2 - m*inv)` by associativity of
`wrapping_mul`. That step was prose. It is now measured:

| width | query | result |
|---|---|---|
| `u8`  | `m*(inv*(2-r)) == (m*inv)*(2-r)` | **VERIFICATION SUCCESSFUL**, 0.52 s |
| `u16` | same | **no verdict**, 300 s timeout |
| `u64` | same | **no verdict**, 600 s timeout |

The 8-bit instance proves the identity in `Z/2^8`. It does **not** prove it in
`Z/2^64`, and the timeout at 16 bits means a width ladder is not a path to the
64-bit statement at this venue. The connection therefore remains *argued* for the
production width: it is the ring law (associativity and commutativity of
multiplication, and `2 - x` computed in the same ring), and the argument is
sound, but it is not machine-checked at 64 bits.

What would settle it: a proof assistant with a ring tactic (Isabelle/HOL, Coq,
Lean), or an SMT encoding of bit-vector ring identities that does not bit-blast
the multiplication, neither of which is installed.

## The residual connection, decided symbolically (2026-11-28)

CBMC could not settle the identity at 16 or 64 bits, because bit-blasting
multiplies truth tables rather than expanding a polynomial. The identity is a
polynomial identity, so `forensics/tools/ring_identity.py` decides it by
normalising both sides over `Z[m,x]`:

```
left  normal form: -m^2*x^2 + 2*m*x
right normal form: -m^2*x^2 + 2*m*x
```

Equal as polynomials over the integers implies equality in **every commutative
ring**, including `Z/2^64`, where Rust's `wrapping_mul`, `wrapping_sub` and
`wrapping_add` are exactly the ring operations. For this class of statement that
is a complete decision procedure, not sampling: CBMC's 0.52 s `u8` success and
its timeouts at wider widths are now superseded by a proof at all widths.

**Caveat, stated because it bounds the claim.** The decision procedure covers
`+`, `-`, `*`, integer constants and the two variables. It refuses division,
modulus, shifts and comparisons (`RING_OUTSIDE_POLYNOMIAL_CLASS`) rather than
misreading them. If a property needs carries, truncation to a width, or the
specific modulus, it is not a pure polynomial identity and must be stated with
explicit hypotheses before the ring argument applies; this one does not.

## Lemma 1 closed without CBMC (2026-11-28)

The polynomial identity is stronger than a bridge between two spellings. Write
`u = 1 - m·x` and `x' = x·(2 - m·x)`. Then

```
1 - m·x' = 1 - m·x·(2 - m·x) = 1 - 2mx + m²x² = (1 - m·x)² = u²
```

so **if `2^k` divides `1 - m·x`, then `2^(2k)` divides `1 - m·x'`**. That is the
Newton doubling lemma, and every part of it is now checkable without bit-blasting:

1. **The identity** `m·(x·(2 - m·x)) = (m·x)·(2 - m·x)` is decided symbolically
   over `Z[m,x]` (`forensics/tools/ring_identity.py`), hence in every commutative
   ring, including `Z/2^64`.
2. **The divisibility step** is the one line above: `u²` is divisible by
   `2^(2k)` whenever `u` is divisible by `2^k`. No arithmetic search is needed.
3. **The base case** depends only on `m mod 8`: for every odd `m`, `m² ≡ 1
   (mod 8)`, which is a finite check over the four odd residues. Kani's `u8` run
   (0.52 s) covers it, and so does enumeration.

Six iterations take `k = 3 → 6 → 12 → 24 → 48 → 96`, which contains 64, so the
iterate `x₆` satisfies `m·x₆ ≡ 1 (mod 2^64)`.

**Sign convention.** `mont_n0` returns `wrapping_neg(x₆)`, not `x₆`: the source
computes the positive inverse and negates it. With `m·x₆ ≡ 1`, the returned value
satisfies `m·n0 ≡ -1 (mod 2^64)`, which is the CIOS requirement
(`m0 * n0 == u64::MAX` in wrapping arithmetic). The negation is exact, so it adds
no assumption.

What remains is the bridge from these statements to the emitted instructions,
which is FRC-4.
