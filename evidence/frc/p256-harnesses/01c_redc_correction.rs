// FRC-P256 invariant 1, correction link — the masked canonicalisation.
//
// Source: `src/ec/p256.rs` at staging `d0a1c551`, `mont_reduce_into` L750-767
// (the `for _ in 0..subtractions` loop), `sub_borrow` L488-493, `mask_barrier`
// L517-519.
//
// SPECIFICATION. Let A be the five-limb value left in `t[4..9]` after the REDC
// loop (the low four limbs already zero). For `subtractions = k`,
//   (C1) out < m;
//   (C2) A == out + j*m for some j in {0, .., k}, i.e. A == out (mod m).
// The code is add/sub only; these are decidable by CBMC (unlike the multiply).
//
// This isolates the *correction* from the *accounting*: the exactness of the
// division (`t[0..4] == 0`) and the fact that step i adds a multiple of m are
// decided otherwise (ring identity for the former; inspection for the latter),
// and together with (C2) they give `out == T*R^-1 (mod m)`.
//
// `subtractions = 1` covers A < 2m (a product of reduced residues); `= 2` covers
// A < 3m (the full 512-bit `reduce`). Both ranges are stated as assumptions; the
// bound that the loop's own arithmetic stays in them is not proved here.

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

/// Production correction loop, byte-identical except `mask_barrier`'s body,
/// operating on the guarded accumulator `t`. `t[0..4]` is zero.
#[inline(always)]
fn correct(t: &mut [Limb; 9], m: &[Limb; LIMBS], subtractions: usize) {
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
}

fn to5(x: &[Limb; LIMBS]) -> [Limb; 5] {
    let mut r = [0u64; 5];
    for i in 0..LIMBS {
        r[i] = x[i];
    }
    r
}

fn add5(a: &[Limb; 5], b: &[Limb; 5]) -> [Limb; 5] {
    let mut r = [0u64; 5];
    let mut carry = 0u64;
    for i in 0..5 {
        let (v, c) = add_carry(a[i], b[i], carry);
        r[i] = v;
        carry = c;
    }
    r
}

fn lt5(a: &[Limb; 5], b: &[Limb; 5]) -> bool {
    let mut borrow = 0u64;
    for i in 0..5 {
        let (_, bo) = sub_borrow(a[i], b[i], borrow);
        borrow = bo;
    }
    borrow == 1
}

fn eq5(a: &[Limb; 5], b: &[Limb; 5]) -> bool {
    let mut diff = 0u64;
    for i in 0..5 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn lt4(a: &[Limb; LIMBS], b: &[Limb; LIMBS]) -> bool {
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (_, bo) = sub_borrow(a[i], b[i], borrow);
        borrow = bo;
    }
    borrow == 1
}

/// `k * m` as five limbs, for small constant k.
fn mul_small(m: &[Limb; LIMBS], k: u64) -> [Limb; 5] {
    let mut r = [0u64; 5];
    let mut carry = 0u64;
    for i in 0..LIMBS {
        let v = (m[i] as u128)
            .wrapping_mul(k as u128)
            .wrapping_add(carry as u128);
        r[i] = v as u64;
        carry = (v >> 64) as u64;
    }
    r[LIMBS] = carry;
    r
}

// subtractions = 1: A < 2m  =>  out < m and A == out or A == out + m.
#[kani::proof]
#[kani::unwind(10)]
fn field_one_subtraction_canonicalises() {
    let m = FIELD_MODULUS;
    let a5: [Limb; 5] = kani::any();
    kani::assume(lt5(&a5, &mul_small(&m, 2)));

    let mut t = [0u64; 9];
    t[4] = a5[0];
    t[5] = a5[1];
    t[6] = a5[2];
    t[7] = a5[3];
    t[8] = a5[4];
    correct(&mut t, &m, 1);
    let out: [Limb; 4] = [t[4], t[5], t[6], t[7]];

    kani::assert(lt4(&out, &m), "inv1/C1-1: out >= m");
    let o5 = to5(&out);
    let ok = eq5(&a5, &o5) || eq5(&a5, &add5(&o5, &to5(&m)));
    kani::assert(ok, "inv1/C2-1: A != out (mod m)");
}

#[kani::proof]
#[kani::unwind(10)]
fn order_one_subtraction_canonicalises() {
    let m = ORDER_MODULUS;
    let a5: [Limb; 5] = kani::any();
    kani::assume(lt5(&a5, &mul_small(&m, 2)));

    let mut t = [0u64; 9];
    t[4] = a5[0];
    t[5] = a5[1];
    t[6] = a5[2];
    t[7] = a5[3];
    t[8] = a5[4];
    correct(&mut t, &m, 1);
    let out: [Limb; 4] = [t[4], t[5], t[6], t[7]];

    kani::assert(lt4(&out, &m), "inv1/C1-1o: out >= m");
    let o5 = to5(&out);
    let ok = eq5(&a5, &o5) || eq5(&a5, &add5(&o5, &to5(&m)));
    kani::assert(ok, "inv1/C2-1o: A != out (mod m)");
}

// subtractions = 2: A < 3m  =>  out < m and A == out + j*m, j in {0,1,2}.
#[kani::proof]
#[kani::unwind(12)]
fn field_two_subtractions_canonicalise() {
    let m = FIELD_MODULUS;
    let a5: [Limb; 5] = kani::any();
    kani::assume(lt5(&a5, &mul_small(&m, 3)));

    let mut t = [0u64; 9];
    t[4] = a5[0];
    t[5] = a5[1];
    t[6] = a5[2];
    t[7] = a5[3];
    t[8] = a5[4];
    correct(&mut t, &m, 2);
    let out: [Limb; 4] = [t[4], t[5], t[6], t[7]];

    kani::assert(lt4(&out, &m), "inv1/C1-2: out >= m");
    let o5 = to5(&out);
    let ok =
        eq5(&a5, &o5) || eq5(&a5, &add5(&o5, &to5(&m))) || eq5(&a5, &add5(&o5, &mul_small(&m, 2)));
    kani::assert(ok, "inv1/C2-2: A != out (mod m)");
}

#[kani::proof]
#[kani::unwind(12)]
fn order_two_subtractions_canonicalise() {
    let m = ORDER_MODULUS;
    let a5: [Limb; 5] = kani::any();
    kani::assume(lt5(&a5, &mul_small(&m, 3)));

    let mut t = [0u64; 9];
    t[4] = a5[0];
    t[5] = a5[1];
    t[6] = a5[2];
    t[7] = a5[3];
    t[8] = a5[4];
    correct(&mut t, &m, 2);
    let out: [Limb; 4] = [t[4], t[5], t[6], t[7]];

    kani::assert(lt4(&out, &m), "inv1/C1-2o: out >= m");
    let o5 = to5(&out);
    let ok =
        eq5(&a5, &o5) || eq5(&a5, &add5(&o5, &to5(&m))) || eq5(&a5, &add5(&o5, &mul_small(&m, 2)));
    kani::assert(ok, "inv1/C2-2o: A != out (mod m)");
}
