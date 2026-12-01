// FRC-P256 REDC decomposition — L2 carry conservation, at the production limb
// width (Limb = u64). No full-width multiply is posed: only the carry/borrow
// primitives and the single-step headroom bound, which is the shape that closed
// the `wide_mul_into` accumulator headroom before (03_mul_composition.rs).
//
// Source: `src/ec/p256.rs` `add_carry`, `sub_borrow`, and the inner step of
// `mont_reduce_into` / `wide_mul_into`.
//
// The three proofs give the three ingredients of L2's claim that "the carry out
// of each limb is bounded and each lane update is exact":
//   L2a  headroom:  u*m_j + t_l + carry  fits in u128  (the carry out is a limb);
//   L2b  add_carry: exact two-limb addition with a single-bit carry out;
//   L2c  sub_borrow: exact two-limb subtraction with a single-bit borrow out.
// L2d (the loop accounting R*A = T + Q*M) is NOT a carry-domain statement; it is
// argued by induction in REDC-DECOMPOSITION.md and checked at reduced width by
// 04_redc_smallwidth_full.rs. It is deliberately not posed here.

type Limb = u64;

#[inline(always)]
fn add_carry(a: Limb, b: Limb, carry: Limb) -> (Limb, Limb) {
    let t = (a as u128)
        .wrapping_add(b as u128)
        .wrapping_add(carry as u128);
    (t as Limb, ((t >> 64) as Limb) & 1)
}

#[inline(always)]
fn sub_borrow(a: Limb, b: Limb, borrow: Limb) -> (Limb, Limb) {
    let t = (a as u128)
        .wrapping_sub(b as u128)
        .wrapping_sub(borrow as u128);
    (t as Limb, ((t >> 64) as Limb) & 1)
}

// L2a — the carry out of one lane is a `u64`, and the sum is exact in `u128`.
#[kani::proof]
fn carry_step_headroom_and_carry_is_a_limb() {
    let u: Limb = kani::any();
    let mj: Limb = kani::any();
    let tl: Limb = kani::any();
    let carry: Limb = kani::any();

    // Exact (non-wrapping) product-sum via checked arithmetic.
    let exact = (u as u128)
        .checked_mul(mj as u128)
        .and_then(|v| v.checked_add(tl as u128))
        .and_then(|v| v.checked_add(carry as u128));
    kani::assert(exact.is_some(), "L2a: u128 accumulator overflowed");

    let v = (u as u128)
        .wrapping_mul(mj as u128)
        .wrapping_add(tl as u128)
        .wrapping_add(carry as u128);
    kani::assert(
        exact.unwrap() == v,
        "L2a: checked and wrapping sums disagree",
    );
    // The carry out `(v >> 64) as u64` loses nothing because v < 2^128.
    kani::assert(v >> 64 <= u64::MAX as u128, "L2a: carry out exceeds a limb");
}

// L2b — add_carry is exact two-limb addition; the carry out is one bit.
#[kani::proof]
fn add_carry_is_exact_single_bit() {
    let a: Limb = kani::any();
    let b: Limb = kani::any();
    let carry: Limb = kani::any();
    kani::assume(carry <= 1);

    let (s, co) = add_carry(a, b, carry);
    kani::assert(co <= 1, "L2b: carry out is not one bit");
    kani::assert(
        (a as u128) + (b as u128) + (carry as u128) == (s as u128) + ((co as u128) << 64),
        "L2b: add_carry is not exact",
    );
}

// L2c — sub_borrow is exact two-limb subtraction; the borrow out is one bit.
#[kani::proof]
fn sub_borrow_is_exact_single_bit() {
    let a: Limb = kani::any();
    let b: Limb = kani::any();
    let borrow: Limb = kani::any();
    kani::assume(borrow <= 1);

    let (s, bo) = sub_borrow(a, b, borrow);
    kani::assert(bo <= 1, "L2c: borrow out is not one bit");
    // a - b - borrow == s - bo*2^64 in exact integers.
    kani::assert(
        (a as u128) == (b as u128) + (borrow as u128) + (s as u128) - ((bo as u128) << 64),
        "L2c: sub_borrow is not exact",
    );
}
