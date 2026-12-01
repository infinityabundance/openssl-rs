// FRC-P256 REDC decomposition — L6 Fermat ladder, *schedule* model only.
//
// Source: `src/ec/p256.rs` `P256Scalar::invert` L1473-1488 — a fixed 256-iteration
// left-to-right (MSB-first) binary exponentiation over the public constant
// `ORDER_MINUS_2`. This file isolates the *schedule* from the arithmetic:
//
//   * the multiply is given as an ordinary small-width `mulmod` (correct by
//     construction), NOT Montgomery, so the production claim still needs L5
//     (REDC correctness at width) plus the Montgomery-domain invariant;
//   * the modulus is the small prime 31, and the exponent is a `u8` here; the
//     production exponent is the fixed public constant `n-2` (I6/I4a, PROVED).
//
// Two independent schedules are compared to the left-to-right ladder:
//   (1) e < 16 vs the *definition* x^e = x·x···x (e factors);
//   (2) all e in 0..=255 vs right-to-left (LSB-first) binary exponentiation.
// Their agreement shows the ladder's value correctness is a one-step induction
// over exponent bits — the 256 production iterations do not multiply solver
// cost. What remains for L6 at production width is Fermat's little theorem
// (x^(n-1) = 1 for prime n) and L5; see REDC-DECOMPOSITION.md §L6.

type Limb = u8;
const MOD: Limb = 31; // prime; matches 31 is prime

fn mulmod(a: Limb, b: Limb) -> Limb {
    ((a as u16 * b as u16) % MOD as u16) as Limb
}

/// Production schedule shape: fixed-width MSB-first binary exponentiation.
fn ladder(x: Limb, e: Limb) -> Limb {
    let mut result: Limb = 1 % MOD;
    let mut bit: u32 = 8;
    while bit > 0 {
        bit -= 1;
        result = mulmod(result, result);
        if (e >> bit) & 1 == 1 {
            result = mulmod(result, x);
        }
    }
    result
}

/// Definition of x^e: e repeated multiplications.
fn pow_definition(x: Limb, e: Limb) -> Limb {
    let mut acc: Limb = 1 % MOD;
    let mut i: Limb = 0;
    while i < e {
        acc = mulmod(acc, x);
        i += 1;
    }
    acc
}

/// Independent schedule: right-to-left (LSB-first) binary exponentiation.
fn pow_lsb(x: Limb, e: Limb) -> Limb {
    let mut acc: Limb = 1 % MOD;
    let mut base: Limb = x % MOD;
    let mut exp: Limb = e;
    let mut i: u32 = 0;
    while i < 8 {
        if exp & 1 == 1 {
            acc = mulmod(acc, base);
        }
        base = mulmod(base, base);
        exp >>= 1;
        i += 1;
    }
    acc
}

#[kani::proof]
#[kani::unwind(20)]
fn model_ladder_matches_definition() {
    let x: Limb = kani::any();
    let e: Limb = kani::any();
    kani::assume(e < 16);
    kani::assert(
        ladder(x, e) == pow_definition(x, e),
        "L6: ladder != x^e (definition) for e < 16",
    );
}

#[kani::proof]
#[kani::unwind(20)]
fn model_ladder_matches_lsb_schedule() {
    let x: Limb = kani::any();
    let e: Limb = kani::any();
    kani::assert(
        ladder(x, e) == pow_lsb(x, e),
        "L6: MSB-first and LSB-first schedules disagree",
    );
}
