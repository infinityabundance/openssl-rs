// FRC-P256 invariant 1 — `mont_reduce_into` (REDC), structural + bound.
//
// Source: `src/ec/p256.rs` at staging `d0a1c551`: `mont_reduce_into` L724-770,
// `add_carry` L501-506, `sub_borrow` L488-493, `mask_barrier` L517-519;
// constants FIELD_MODULUS L128-133, FIELD_N0 L167, ORDER_MODULUS L136-141,
// ORDER_N0 L170.
//
// SPECIFICATION. Write R = 2^256 and val(x) for the little-endian limb value.
// For `m` the modulus, `n0 = -m0^-1 (mod 2^64)`, and any accumulator T = val(t)
// with T < R*m, after
//     mont_reduce_into(out, &mut t, &m, n0, 1)
// the following hold:
//   (S) shape: the REDC division is exact — every limb below R is zero,
//              t[0] == t[1] == t[2] == t[3] == 0;
//   (B) bound: val(out) < val(m)                     (one subtraction suffices);
//   (C) congruence: val(out) == T * R^-1 (mod m).
// (C) is not discharged by this file; see 01b_value_congruence.rs.
//
// `mask_barrier` is replaced by the identity; `core::hint::black_box` is an
// optimisation barrier whose value is its argument, and this file checks the
// value function. The barrier's codegen effect is FRC-3/FRC-4 scope.

type Limb = u64;
const LIMBS: usize = 4;

const FIELD_MODULUS: [Limb; LIMBS] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];
const ORDER_MODULUS: [Limb; LIMBS] = [
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];
const FIELD_N0: Limb = 1;
const ORDER_N0: Limb = 0xCCD1_C8AA_EE00_BC4F;

#[inline(always)]
fn sub_borrow(a: Limb, b: Limb, borrow: Limb) -> (Limb, Limb) {
    let t = (a as u128)
        .wrapping_sub(b as u128)
        .wrapping_sub(borrow as u128);
    (t as Limb, ((t >> 64) as Limb) & 1)
}

#[inline(always)]
fn add_carry(a: Limb, b: Limb, carry: Limb) -> (Limb, Limb) {
    let t = (a as u128)
        .wrapping_add(b as u128)
        .wrapping_add(carry as u128);
    (t as Limb, ((t >> 64) as Limb) & 1)
}

#[inline(always)]
fn mask_barrier(mask: Limb) -> Limb {
    mask
}

// Production function, byte-identical except `mask_barrier`'s body.
#[inline(always)]
fn mont_reduce_into(
    out: &mut [Limb; LIMBS],
    t: &mut [Limb; 9],
    m: &[Limb; LIMBS],
    n0: Limb,
    subtractions: usize,
) {
    for i in 0..LIMBS {
        let u = t[i].wrapping_mul(n0);
        let mut carry = 0u64;
        for j in 0..LIMBS {
            let v = (u as u128)
                .wrapping_mul(m[j] as u128)
                .wrapping_add(t[i + j] as u128)
                .wrapping_add(carry as u128);
            t[i + j] = v as u64;
            carry = (v >> 64) as u64;
        }
        for slot in t[(i + LIMBS)..].iter_mut() {
            let (s, c) = add_carry(*slot, carry, 0);
            *slot = s;
            carry = c;
        }
    }

    for _ in 0..subtractions {
        let mut borrow = 0u64;
        for i in 0..LIMBS {
            let (_, b) = sub_borrow(t[LIMBS + i], m[i], borrow);
            borrow = b;
        }
        let (_, b) = sub_borrow(t[2 * LIMBS], 0, borrow);
        let subtract = mask_barrier(b.wrapping_sub(1));
        let mut c = 0u64;
        for i in 0..LIMBS {
            let (d, ci) = sub_borrow(t[LIMBS + i], m[i] & subtract, c);
            t[LIMBS + i] = d;
            c = ci;
        }
        let (d, _) = sub_borrow(t[2 * LIMBS], 0, c);
        t[2 * LIMBS] = d;
    }

    out.copy_from_slice(&t[LIMBS..(2 * LIMBS)]);
}

fn lt4(a: &[Limb; LIMBS], b: &[Limb; LIMBS]) -> bool {
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (_, bo) = sub_borrow(a[i], b[i], borrow);
        borrow = bo;
    }
    borrow == 1
}

fn lt5(a: &[Limb; 5], b: &[Limb; 5]) -> bool {
    let mut borrow = 0u64;
    for i in 0..5 {
        let (_, bo) = sub_borrow(a[i], b[i], borrow);
        borrow = bo;
    }
    borrow == 1
}

// (S) field: the four low limbs are zero after the loop, for any 9-limb input.
#[kani::proof]
#[kani::unwind(14)]
fn field_redc_low_limbs_are_zero() {
    let mut t: [Limb; 9] = kani::any();
    let m = FIELD_MODULUS;
    let mut out = [0u64; LIMBS];
    mont_reduce_into(&mut out, &mut t, &m, FIELD_N0, 1);
    for i in 0..LIMBS {
        kani::assert(t[i] == 0, "inv1/S-field: low limb not zeroed");
    }
}

// (S) order: same, with the non-trivial N0 of the group order.
#[kani::proof]
#[kani::unwind(14)]
fn order_redc_low_limbs_are_zero() {
    let mut t: [Limb; 9] = kani::any();
    let m = ORDER_MODULUS;
    let mut out = [0u64; LIMBS];
    mont_reduce_into(&mut out, &mut t, &m, ORDER_N0, 1);
    for i in 0..LIMBS {
        kani::assert(t[i] == 0, "inv1/S-order: low limb not zeroed");
    }
}

// (B) field: for T < R*m, one masked subtraction leaves the result below m.
#[kani::proof]
#[kani::unwind(14)]
fn field_redc_result_below_modulus() {
    let mut t: [Limb; 9] = kani::any();
    let m = FIELD_MODULUS;
    // T < R*m  <=>  floor(T/R) < m, i.e. the five top limbs are below m.
    let top: [Limb; 5] = [t[4], t[5], t[6], t[7], t[8]];
    let mext: [Limb; 5] = [m[0], m[1], m[2], m[3], 0];
    kani::assume(lt5(&top, &mext));

    let mut out = [0u64; LIMBS];
    mont_reduce_into(&mut out, &mut t, &m, FIELD_N0, 1);
    kani::assert(lt4(&out, &m), "inv1/B-field: result >= m");
}

// (B) order: same bound in the order domain.
#[kani::proof]
#[kani::unwind(14)]
fn order_redc_result_below_modulus() {
    let mut t: [Limb; 9] = kani::any();
    let m = ORDER_MODULUS;
    let top: [Limb; 5] = [t[4], t[5], t[6], t[7], t[8]];
    let mext: [Limb; 5] = [m[0], m[1], m[2], m[3], 0];
    kani::assume(lt5(&top, &mext));

    let mut out = [0u64; LIMBS];
    mont_reduce_into(&mut out, &mut t, &m, ORDER_N0, 1);
    kani::assert(lt4(&out, &m), "inv1/B-order: result >= m");
}
