// FRC-P256 invariant 1 — arithmetic core of the REDC division (transcription).
//
// Source: `src/ec/p256.rs` at staging `d0a1c551`, `mont_reduce_into` L724-770.
//
// This file separates two claims that 01_mont_reduce_into.rs runs together, and
// replaces the two slice expressions of the production loop with index loops over
// the *same* limb ranges:
//   * `t[(i + LIMBS)..].iter_mut()` (L743-747) becomes `while k < 9` over k=i+4..9;
//   * `out.copy_from_slice(&t[LIMBS..2*LIMBS])` (L769) is omitted, because it only
//     copies limbs the zeroing claim does not touch.
// Every arithmetic statement is unchanged. This is a *transcription*, not the
// literal slice code; the literal code is attempted in 01 and its outcome is
// recorded separately.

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
fn add_carry(a: Limb, b: Limb, carry: Limb) -> (Limb, Limb) {
    let t = (a as u128)
        .wrapping_add(b as u128)
        .wrapping_add(carry as u128);
    (t as Limb, ((t >> 64) as Limb) & 1)
}

/// One REDC limb update: the low limb after `u = x*n0` has been folded in.
#[inline(always)]
fn redc_zero_step(x: Limb, n0: Limb, m0: Limb) -> Limb {
    let u = x.wrapping_mul(n0);
    let v = (u as u128).wrapping_mul(m0 as u128).wrapping_add(x as u128);
    v as u64
}

// For any limb value x, the folded limb is zero. This is the whole content of
// the exact-division property, and it holds for every `m0` whose `n0` negates
// its inverse mod 2^64.
#[kani::proof]
fn field_redc_step_zeroes_limb() {
    let x: Limb = kani::any();
    kani::assert(
        redc_zero_step(x, FIELD_N0, FIELD_MODULUS[0]) == 0,
        "inv1/S: field REDC step leaves a non-zero low limb",
    );
}

#[kani::proof]
fn order_redc_step_zeroes_limb() {
    let x: Limb = kani::any();
    kani::assert(
        redc_zero_step(x, ORDER_N0, ORDER_MODULUS[0]) == 0,
        "inv1/S: order REDC step leaves a non-zero low limb",
    );
}

/// The production loop with slice iteration replaced by index iteration.
#[inline(always)]
fn redc_loop_transcribed(t: &mut [Limb; 9], m: &[Limb; LIMBS], n0: Limb) {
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
        let mut k = i + LIMBS;
        while k < 9 {
            let (s, c) = add_carry(t[k], carry, 0);
            t[k] = s;
            carry = c;
            k += 1;
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn field_redc_loop_zeroes_low_limbs() {
    let mut t: [Limb; 9] = kani::any();
    redc_loop_transcribed(&mut t, &FIELD_MODULUS, FIELD_N0);
    for i in 0..LIMBS {
        kani::assert(t[i] == 0, "inv1/S: field low limb not zeroed");
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn order_redc_loop_zeroes_low_limbs() {
    let mut t: [Limb; 9] = kani::any();
    redc_loop_transcribed(&mut t, &ORDER_MODULUS, ORDER_N0);
    for i in 0..LIMBS {
        kani::assert(t[i] == 0, "inv1/S: order low limb not zeroed");
    }
}
