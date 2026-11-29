// FRC-11 harness (mutant) — a single deliberate defect for mutation control.
//
// Identical to mul_add_carry_harness.rs except ONE operand is replaced:
// `.wrapping_mul(b as u128)` -> `.wrapping_mul(u64::MAX as u128)`.
// The mutant therefore computes a*(2^64-1) + c + d instead of a*b + c + d.
// The exactness assertion (2) must FAIL (reachable whenever b != u64::MAX and
// a != 0, e.g. a=1, b=0, c=0, d=0).

/// `a * b + c + d` for 64-bit terms, as a 128-bit value.
///
/// The maximum is `(2^64-1)^2 + 2*(2^64-1) = 2^128 - 1`, so the arithmetic
/// cannot overflow. `wrapping_*` states that and keeps the profile's overflow
/// check — a conditional jump on the product's high bits — out of the
/// secret-bearing Montgomery loop. The check is never taken, but its *condition*
/// depends on secret limbs, which is exactly what ctgrind reports and what
/// §5 forbids after optimisation.
#[inline(always)]
fn mul_add_carry(a: u64, b: u64, c: u64, d: u64) -> u128 {
    (a as u128)
        .wrapping_mul(u64::MAX as u128)
        .wrapping_add(c as u128)
        .wrapping_add(d as u128)
}

#[kani::proof]
fn mul_add_carry_is_exact_and_carry_split() {
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let c: u64 = kani::any();
    let d: u64 = kani::any();

    let v = mul_add_carry(a, b, c, d);
    let lo = v as u64;
    let hi = (v >> 64) as u64;

    // The exact (overflow-checked) 128-bit product-sum; `None` iff it wraps.
    let exact = (a as u128)
        .checked_mul(b as u128)
        .and_then(|p| p.checked_add(c as u128))
        .and_then(|s| s.checked_add(d as u128));

    // (1) No overflow: a*b + c + d always fits in 128 bits.
    kani::assert(exact.is_some(), "FRC-11: a*b + c + d overflows u128");

    let e = if let Some(e) = exact { e } else { return };

    // (2) The wrapping result equals the exact mathematical sum.
    kani::assert(e == v, "FRC-11: wrapping result differs from exact sum");

    // (3) Carry split: e == lo + (hi << 64), the contract the kernel loop uses.
    kani::assert(
        e == (lo as u128).wrapping_add((hi as u128).wrapping_shl(64)),
        "FRC-11: carry split mismatch",
    );
}
