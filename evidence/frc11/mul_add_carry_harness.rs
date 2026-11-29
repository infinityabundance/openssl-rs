// FRC-11 harness (positive).
//
// Mechanically extracted primitive: `mul_add_carry` from src/bn/arith.rs,
// lines 1814-1819 at commit 44d558007d27a04dbaeb1931e697cc72a9aa06f4.
//
// The function body below is byte-identical to the committed source; only the
// surrounding module context is dropped so the file is a standalone unit for
// `kani-driver <file>`.
//
// Theorem (machine-checked over the full declared domain `a,b,c,d in [0,2^64)`):
//   let v = mul_add_carry(a,b,c,d), lo = v as u64, hi = (v >> 64) as u64.
//   (1) the exact 128-bit sum  a*b + c + d  does not overflow u128, and
//   (2) v == a*b + c + d  (the wrapping result equals the exact sum), and
//   (3) a*b + c + d == lo + (hi << 64)  (hi is the exact high half).
// The carry-out `hi` is a full u64 in [0,2^64); it is NOT bounded by 1.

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
        .wrapping_mul(b as u128)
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
