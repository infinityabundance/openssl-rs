// FRC-P256 REDC decomposition — negative controls for the small-width model.
//
// Every proof here MUST FAIL. Each is the model harness with exactly one defect
// introduced, so a passing (or verdict-less) run would mean the positive
// harnesses in `04_redc_smallwidth_full.rs` are vacuous.
//
//   mutant_model_wrong_n0          N0 = 35 (35*31 = 1085 ≡ 61 != -1 mod 256)
//                                  => low limbs are not zeroed.
//   mutant_model_skips_correction  correct REDC, no masked subtraction
//                                  => the result is not below M.
//   mutant_model_forces_subtract   correction always subtracts
//                                  => a small A underflows, out < M fails.

type Limb = u8;
type Wide = u16;
const LIMBS: usize = 2;
const HIGH: usize = 2 * LIMBS + 1;

const M: [Limb; LIMBS] = [31, 0];
const N0_GOOD: Limb = 33;
const N0_BAD: Limb = 35;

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

fn redc(t: &mut [Limb; HIGH], m: &[Limb; LIMBS], n0: Limb) {
    let mut i = 0;
    while i < LIMBS {
        let u = t[i].wrapping_mul(n0);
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
}

fn correct_always(t: &mut [Limb; HIGH], m: &[Limb; LIMBS]) {
    let mut c: Limb = 0;
    let mut i = 0;
    while i < LIMBS {
        let (d, ci) = sub_borrow(t[LIMBS + i], m[i], c);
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

const R: u64 = 1u64 << 16;
const MVAL: u64 = 31;

#[kani::proof]
#[kani::unwind(8)]
fn mutant_model_wrong_n0() {
    let mut t: [Limb; HIGH] = kani::any();
    redc(&mut t, &M, N0_BAD);
    let mut i = 0;
    while i < LIMBS {
        kani::assert(t[i] == 0, "mutant: wrong N0 left a non-zero low limb");
        i += 1;
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn mutant_model_skips_correction() {
    let mut t: [Limb; HIGH] = kani::any();
    let t0 = val_all(&t);
    kani::assume(t0 < R * MVAL);
    redc(&mut t, &M, N0_GOOD);
    // No correction: claim out < M directly.
    let out = {
        let mut v = 0u64;
        let mut i = LIMBS;
        while i < HIGH {
            v += (t[i] as u64) << (8 * (i - LIMBS));
            i += 1;
        }
        v
    };
    kani::assert(out < MVAL, "mutant: skipped correction but out < M");
}

#[kani::proof]
#[kani::unwind(8)]
fn mutant_model_forces_subtract() {
    let mut t: [Limb; HIGH] = kani::any();
    let t0 = val_all(&t);
    kani::assume(t0 < R * MVAL);
    redc(&mut t, &M, N0_GOOD);
    correct_always(&mut t, &M);
    let out = {
        let mut v = 0u64;
        let mut i = LIMBS;
        while i < HIGH {
            v += (t[i] as u64) << (8 * (i - LIMBS));
            i += 1;
        }
        v
    };
    kani::assert(out < MVAL, "mutant: forced subtraction left out < M");
}
