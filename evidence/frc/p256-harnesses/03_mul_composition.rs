// FRC-P256 invariant 3 — `P256Scalar::mul` composition: accumulator headroom.
//
// Source: `src/ec/p256.rs` at staging `d0a1c551`:
//   `wide_mul_into` L623-633, `Mont::mont_mul` L792-801, `Mont::mul` L818-822.
// `P256Scalar::mul` L1420-1422 is `Mont<OrderDomain>::mul`, which is
// `wide_mul_into` (the schoolbook product into a 9-limb accumulator) followed by
// `mont_reduce_into(.., 1)`.
//
// SPECIFICATION (the property that can be machine-checked here).
// The inner wide-multiply step is
//     v = (a[i] as u128) * (b[j] as u128) + (t[i+j] as u128) + (carry as u128)
// with a[i], b[j], t[i+j], carry all 64-bit. Its maximum is
//     (2^64-1)^2 + 2*(2^64-1) = 2^128 - 1,
// so the `u128` accumulator never overflows. This is exactly FRC-11's
// `mul_add_carry` bound instantiated as the `wide_mul_into` inner step, and it is
// the point at which an accumulator overflow in the composition would appear.
//
// What is NOT proved here: that `wide_mul_into` yields the exact 8-limb product
// for all a, b (that needs sixteen symbolic 64-bit multiplies and is attempted
// separately, reporting TIMEOUT), nor the Montgomery composition itself (which
// reduces to invariant 1's congruence).
//
// The multiplication composition `mul = wide_mul_into then REDC` is exact *given*
// (i) the product is exact and (ii) REDC is correct; both links are recorded in
// evidence/frc/P256-INVARIANTS.md, link (i) as an open full-range theorem.

type Limb = u64;

/// The `wide_mul_into` inner accumulation, with checked (non-wrapping) `u128`
/// arithmetic so an overflow would be observable as `None`.
#[inline(always)]
fn wide_step_checked(a: Limb, b: Limb, t: Limb, carry: Limb) -> Option<u128> {
    (a as u128)
        .checked_mul(b as u128)?
        .checked_add(t as u128)?
        .checked_add(carry as u128)
}

#[kani::proof]
fn wide_mul_accumulator_has_headroom() {
    let a: Limb = kani::any();
    let b: Limb = kani::any();
    let t: Limb = kani::any();
    let carry: Limb = kani::any();

    // `carry` is `(v >> 64) as u64`, hence below 2^64 as a `u64`; `t[i+j]` is a
    // `u64`; `a`, `b` are `u64`. The checked chain therefore never returns `None`.
    let v = wide_step_checked(a, b, t, carry);
    kani::assert(v.is_some(), "inv3: u128 accumulator overflowed");

    // Equivalently, the wrapping expression equals the exact integer sum.
    let wrapping = (a as u128)
        .wrapping_mul(b as u128)
        .wrapping_add(t as u128)
        .wrapping_add(carry as u128);
    kani::assert(
        v.unwrap() == wrapping,
        "inv3: checked and wrapping sums disagree",
    );
}
