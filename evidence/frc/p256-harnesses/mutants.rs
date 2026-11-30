// FRC-P256 negative controls. Each proof below is a *deliberately defective*
// kernel; Kani must report VERIFICATION FAILED for each, otherwise the
// corresponding positive harness proves nothing about the defect class.
//
// Source commitments under test (staging `d0a1c551`):
//   * inv2/add — `src/ec/p256.rs` `add_canonical` L566-592: the correction is
//     masked by `subtract`, not applied unconditionally.
//   * inv1/C  — `mont_reduce_into` L750-767: the corrections are masked, not
//     skipped.
//   * inv6    — `ORDER_N0` L170 is the order's inverse, not the field's.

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

fn lt4(a: &[Limb; LIMBS], b: &[Limb; LIMBS]) -> bool {
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (_, bo) = sub_borrow(a[i], b[i], borrow);
        borrow = bo;
    }
    borrow == 1
}

fn add5(a: &[Limb; 4], b: &[Limb; 4]) -> [Limb; 5] {
    let mut r = [0u64; 5];
    let mut carry = 0u64;
    for i in 0..4 {
        let (v, c) = add_carry(a[i], b[i], carry);
        r[i] = v;
        carry = c;
    }
    r[4] = carry;
    r
}

// Mutant 1: the modular subtraction is applied unconditionally (the defect is
// dropping `& subtract`). For a + b < m this subtracts m when it must not.
#[inline(always)]
fn add_canonical_unconditional(
    out: &mut [Limb; LIMBS],
    a: &[Limb; LIMBS],
    b: &[Limb; LIMBS],
    m: &[Limb; LIMBS],
) {
    let mut carry = 0u64;
    for i in 0..LIMBS {
        let (v, c) = add_carry(a[i], b[i], carry);
        out[i] = v;
        carry = c;
    }
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (_, b) = sub_borrow(out[i], m[i], borrow);
        borrow = b;
    }
    let (_, top_borrow) = sub_borrow(carry, 0, borrow);
    let _subtract = top_borrow.wrapping_sub(1);
    let mut c = 0u64;
    for i in 0..LIMBS {
        // DEFECT: no mask.
        let (d, ci) = sub_borrow(out[i], m[i], c);
        out[i] = d;
        c = ci;
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn mutant_add_correction_is_unconditional() {
    let a: [Limb; LIMBS] = kani::any();
    let b: [Limb; LIMBS] = kani::any();
    let m: [Limb; LIMBS] = kani::any();
    kani::assume(lt4(&a, &m));
    kani::assume(lt4(&b, &m));

    let mut out = [0u64; LIMBS];
    add_canonical_unconditional(&mut out, &a, &b, &m);

    // The true modular sum is either a+b or a+b-m; the mutant always subtracts.
    // Assert only canonicality: the mutant must violate it when a+b < m.
    kani::assert(
        lt4(&out, &m),
        "mutant1: unconditional correction still canonical",
    );
    let _ = add5(&a, &b);
}

// Mutant 2: REDC never subtracts (mask forced to zero). With A in [m, 2m) the
// result is left non-canonical.
#[inline(always)]
fn correct_never(t: &mut [Limb; 9], m: &[Limb; LIMBS], subtractions: usize) {
    for _ in 0..subtractions {
        let subtract = 0u64; // DEFECT: never corrects.
        let mut c = 0u64;
        for i in 0..LIMBS {
            let (d, ci) = sub_borrow(t[LIMBS + i], m[i] & subtract, c);
            t[LIMBS + i] = d;
            c = ci;
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn mutant_redc_never_subtracts() {
    let m = FIELD_MODULUS;
    let a5: [Limb; 5] = kani::any();
    // A in [m, 2m): one subtraction is required.
    let in_range = !lt4(&[a5[0], a5[1], a5[2], a5[3]], &m);
    kani::assume(in_range);
    kani::assume(a5[4] == 0);

    let mut t = [0u64; 9];
    t[4] = a5[0];
    t[5] = a5[1];
    t[6] = a5[2];
    t[7] = a5[3];
    t[8] = a5[4];
    correct_never(&mut t, &m, 1);
    let out: [Limb; 4] = [t[4], t[5], t[6], t[7]];
    kani::assert(lt4(&out, &m), "mutant2: skipped correction still canonical");
}

// Mutant 3: the order domain is given the field's N0.
#[kani::proof]
fn mutant_order_uses_field_n0() {
    kani::assert(
        ORDER_MODULUS[0].wrapping_mul(FIELD_N0) == u64::MAX,
        "mutant3: wrong N0 still inverts the order's low limb",
    );
}
