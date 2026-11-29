// FRC-1 step lemma (positive), residual form.
//
// Mechanically extracted from `src/bn/arith.rs` `fn mont_n0`, lines 1592-1600,
// commit 45ac2af08400ba7996d4aa8d64d669ea42a1f7ae. Exact source statement
// (line 1597), the single Newton step:
//
//   inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
//
// Residual reformulation. Track `r = m0 * inv` (the quantity whose congruence
// to 1 is the invariant) instead of `inv` itself. Multiplying the step through
// by `m0`:
//
//   m0*inv' = m0 * (inv * (2 - m0*inv)) = (m0*inv) * (2 - (m0*inv)) = r * (2 - r)
//
// so the residual evolves by `r -> r * (2 - r)`. The body of the residual map
// below is the extracted source statement with the substitution `inv -> r` and
// `m0.wrapping_mul(inv) -> r`; every operator (`wrapping_mul`, `wrapping_sub`,
// the `2u64` correction) is byte-identical to the source.
//
// Lemma (precision doubling): for any `r` with `r == 1 (mod 2^b)`, the value
// `f(r) = r * (2 - r)` satisfies `f(r) == 1 (mod 2^(2b))`. Instantiated at the
// five precisions the six-iteration composition needs to reach 64 bits
// (b = 3, 6, 12, 24, 32). Each instantiation is a single multiply — the
// tractable shape, not the intractable six-iteration 64-bit monolith recorded
// in `evidence/performance-frontier/campaigns/PFP-53`.

type Limb = u64;

/// The residual map induced by the source step: `r -> r * (2 - r)`.
#[inline(always)]
fn mont_n0_step_on_residual(r: Limb) -> Limb {
    r.wrapping_mul(2u64.wrapping_sub(r))
}

/// Mask of the low `bits` bits; `bits >= 64` yields the whole word.
#[inline(always)]
fn mask(bits: u32) -> Limb {
    if bits >= 64 {
        Limb::MAX
    } else {
        (1u64 << bits) - 1
    }
}

// Step lemma at b = 3: r == 1 (mod 2^3)  =>  f(r) == 1 (mod 2^6).
#[kani::proof]
fn mont_n0_step_doubles_b3() {
    let r: Limb = kani::any();
    kani::assume(r & mask(3) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(fr & mask(6) == 1, "FRC-1 step: f(r) != 1 (mod 2^6) at b=3");
}

// Step lemma at b = 6: r == 1 (mod 2^6)  =>  f(r) == 1 (mod 2^12).
#[kani::proof]
fn mont_n0_step_doubles_b6() {
    let r: Limb = kani::any();
    kani::assume(r & mask(6) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(
        fr & mask(12) == 1,
        "FRC-1 step: f(r) != 1 (mod 2^12) at b=6",
    );
}

// Step lemma at b = 12: r == 1 (mod 2^12)  =>  f(r) == 1 (mod 2^24).
#[kani::proof]
fn mont_n0_step_doubles_b12() {
    let r: Limb = kani::any();
    kani::assume(r & mask(12) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(
        fr & mask(24) == 1,
        "FRC-1 step: f(r) != 1 (mod 2^24) at b=12",
    );
}

// Step lemma at b = 24: r == 1 (mod 2^24)  =>  f(r) == 1 (mod 2^48).
#[kani::proof]
fn mont_n0_step_doubles_b24() {
    let r: Limb = kani::any();
    kani::assume(r & mask(24) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(
        fr & mask(48) == 1,
        "FRC-1 step: f(r) != 1 (mod 2^48) at b=24",
    );
}

// Step lemma at b = 32: r == 1 (mod 2^32)  =>  f(r) == 1 (mod 2^64, full word).
#[kani::proof]
fn mont_n0_step_doubles_b32() {
    let r: Limb = kani::any();
    kani::assume(r & mask(32) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(
        fr & mask(64) == 1,
        "FRC-1 step: f(r) != 1 (mod 2^64) at b=32",
    );
}
