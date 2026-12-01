// FRC-P256 invariant 1 — REDC *decomposed and recomposed at a reduced width*.
//
// Source shape: `src/ec/p256.rs` `mont_reduce_into` (LIMBS = 4, Limb = u64).
// This file is the **same algorithm at B = 2^8, LIMBS = 2**, chosen so that every
// link of the decomposition closes in CBMC at once. It is not the production
// width; it is the witness that the decomposition's *logic* is complete, so the
// production-width infeasibility is a statement about bit-width, not about the
// correctness argument.
//
// Parameters (all fixed, so no symbolic modulus is needed):
//   B = 2^8, LIMBS = 2, R = B^2 = 2^16
//   M = 31 (odd, prime), M0 = 31, N0 = 33   (33*31 = 1023 = 4*256 - 1 ≡ -1 mod 256)
//   input t is 2*LIMBS+1 = 5 limbs; T = val(t) < R*M = 2031616 for the value claims.
//
// The four proofs below are exactly lemmas L2/L3/L4/L5 of
// `evidence/frc/REDC-DECOMPOSITION.md`:
//   * low limbs zeroed (L3 exact divisibility, for **all** T);
//   * accounting R*A = T + Q*M (L2d, under T < R*M);
//   * A < 2M (L4 bound, under T < R*M);
//   * out < M and out ≡ T*R^-1 (mod M) after one masked correction (L5 full value
//     congruence and canonical range).
// `mask_barrier` is replaced by the identity, as in the other harnesses.

type Limb = u8;
type Wide = u16;
const LIMBS: usize = 2;
const HIGH: usize = 2 * LIMBS + 1; // 5

const M: [Limb; LIMBS] = [31, 0];
const N0: Limb = 33;

const R: u64 = 1u64 << (8 * LIMBS); // 65536
const MVAL: u64 = 31;
// R mod M = 65536 mod 31 = 2, so R^-1 = 16 (2*16 = 32 ≡ 1 mod 31).
const RINV: u64 = 16;

#[inline(always)]
fn add_carry(a: Limb, b: Limb, carry: Limb) -> (Limb, Limb) {
    let t = (a as Wide)
        .wrapping_add(b as Wide)
        .wrapping_add(carry as Wide);
    (t as Limb, (((t >> 8) as Limb) & 1))
}

#[inline(always)]
fn sub_borrow(a: Limb, b: Limb, borrow: Limb) -> (Limb, Limb) {
    let t = (a as Wide)
        .wrapping_sub(b as Wide)
        .wrapping_sub(borrow as Wide);
    (t as Limb, (((t >> 8) as Limb) & 1))
}

/// The REDC loop, transcribed (index loops, same arithmetic as production),
/// returning the quotient limbs `u_i` so the accounting identity can be stated.
fn redc(t: &mut [Limb; HIGH], m: &[Limb; LIMBS], n0: Limb) -> [Limb; LIMBS] {
    let mut q = [0 as Limb; LIMBS];
    let mut i = 0;
    while i < LIMBS {
        let u = t[i].wrapping_mul(n0);
        q[i] = u;
        let mut carry: Limb = 0;
        let mut j = 0;
        while j < LIMBS {
            let v = (u as Wide)
                .wrapping_mul(m[j] as Wide)
                .wrapping_add(t[i + j] as Wide)
                .wrapping_add(carry as Wide);
            t[i + j] = v as Limb;
            carry = (v >> 8) as Limb;
            j += 1;
        }
        let mut k = i + LIMBS;
        while k < HIGH {
            let (s, c) = add_carry(t[k], carry, 0);
            t[k] = s;
            carry = c;
            k += 1;
        }
        i += 1;
    }
    q
}

/// One masked correction (production `subtractions = 1`), operating on t[LIMBS..].
fn correct(t: &mut [Limb; HIGH], m: &[Limb; LIMBS]) {
    let mut borrow: Limb = 0;
    let mut i = 0;
    while i < LIMBS {
        let (_, b) = sub_borrow(t[LIMBS + i], m[i], borrow);
        borrow = b;
        i += 1;
    }
    let (_, b) = sub_borrow(t[2 * LIMBS], 0, borrow);
    let subtract = b.wrapping_sub(1);
    let mut c: Limb = 0;
    i = 0;
    while i < LIMBS {
        let (d, ci) = sub_borrow(t[LIMBS + i], m[i] & subtract, c);
        t[LIMBS + i] = d;
        c = ci;
        i += 1;
    }
    let (d, _) = sub_borrow(t[2 * LIMBS], 0, c);
    t[2 * LIMBS] = d;
}

fn val_all(t: &[Limb; HIGH]) -> u64 {
    let mut v = 0u64;
    let mut i = 0;
    while i < HIGH {
        v += (t[i] as u64) << (8 * i);
        i += 1;
    }
    v
}

fn val_high(t: &[Limb; HIGH]) -> u64 {
    let mut v = 0u64;
    let mut i = LIMBS;
    while i < HIGH {
        v += (t[i] as u64) << (8 * (i - LIMBS));
        i += 1;
    }
    v
}

// L3 — exact divisibility: the low limbs are zeroed for **every** T.
#[kani::proof]
#[kani::unwind(8)]
fn model_redc_zeroes_low_limbs() {
    let mut t: [Limb; HIGH] = kani::any();
    redc(&mut t, &M, N0);
    let mut i = 0;
    while i < LIMBS {
        kani::assert(t[i] == 0, "L3: REDC left a non-zero low limb");
        i += 1;
    }
}

// L2d — accounting: R*A == T + Q*M, with Q = sum u_i B^i < R, under T < R*M.
#[kani::proof]
#[kani::unwind(8)]
fn model_redc_accounting_is_exact() {
    let mut t: [Limb; HIGH] = kani::any();
    let t0 = val_all(&t);
    kani::assume(t0 < R * MVAL);

    let q = redc(&mut t, &M, N0);
    let a = val_high(&t);
    let qv = (q[0] as u64) + (q[1] as u64) * (1u64 << 8);
    kani::assert(qv < R, "L2d: quotient Q not below R");
    kani::assert(R * a == t0 + qv * MVAL, "L2d: R*A != T + Q*M");
}

// L4 — result bound after the loop: A < 2M, under T < R*M.
#[kani::proof]
#[kani::unwind(8)]
fn model_redc_result_below_twice_modulus() {
    let mut t: [Limb; HIGH] = kani::any();
    let t0 = val_all(&t);
    kani::assume(t0 < R * MVAL);

    redc(&mut t, &M, N0);
    let a = val_high(&t);
    kani::assert(a < 2 * MVAL, "L4: A not below 2M");
}

// L5 — full value congruence and canonical range after one masked correction.
#[kani::proof]
#[kani::unwind(8)]
fn model_redc_value_congruence() {
    let mut t: [Limb; HIGH] = kani::any();
    let t0 = val_all(&t);
    kani::assume(t0 < R * MVAL);

    redc(&mut t, &M, N0);
    // The exact-division link the congruence rests on (re-asserted for clarity).
    kani::assert(t[0] == 0 && t[1] == 0, "L5: low limbs not zero after REDC");

    correct(&mut t, &M);
    let out = val_high(&t);

    kani::assert(out < MVAL, "L5: out not below M");
    // out ≡ T*R^-1 (mod M), stated as the equivalent out*R ≡ T (mod M).
    kani::assert((out * R) % MVAL == t0 % MVAL, "L5: out*R != T (mod M)");
    // And against the explicit inverse constant, as an independent cross-check.
    kani::assert(
        out == (t0 % MVAL) * RINV % MVAL,
        "L5: out != T*R^-1 (mod M)",
    );
}
