// FRC-1 step lemma (mutant) — a single deliberate defect for mutation control.
//
// Identical to mont_n0_step_harness.rs except ONE token in the residual map:
// `2u64.wrapping_sub(r)` -> `3u64.wrapping_sub(r)`. The correction term is
// therefore `3 - r` instead of `2 - r`, which breaks the doubling identity:
// with r = 1 (a valid premise for every b), f(1) = 1*(3-1) = 2, so
// f(r) = 2 != 1 (mod 2^(2b)). Every step instantiation must FAIL.

type Limb = u64;

/// The residual map with a deliberate defect: `2u64` replaced by `3u64`.
#[inline(always)]
fn mont_n0_step_on_residual(r: Limb) -> Limb {
    r.wrapping_mul(3u64.wrapping_sub(r))
}

/// Mask of the low `bits` bits; `bits >= 64` yields the whole word.
#[inline(always)]
fn mask(bits: u32) -> Limb {
    if bits >= 64 {
        Limb::MAX
    } else {
        (1u64 << bits) - 1
    }
}

#[kani::proof]
fn mont_n0_step_doubles_b3() {
    let r: Limb = kani::any();
    kani::assume(r & mask(3) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(fr & mask(6) == 1, "FRC-1 step: f(r) != 1 (mod 2^6) at b=3");
}

#[kani::proof]
fn mont_n0_step_doubles_b6() {
    let r: Limb = kani::any();
    kani::assume(r & mask(6) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(
        fr & mask(12) == 1,
        "FRC-1 step: f(r) != 1 (mod 2^12) at b=6",
    );
}

#[kani::proof]
fn mont_n0_step_doubles_b12() {
    let r: Limb = kani::any();
    kani::assume(r & mask(12) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(
        fr & mask(24) == 1,
        "FRC-1 step: f(r) != 1 (mod 2^24) at b=12",
    );
}

#[kani::proof]
fn mont_n0_step_doubles_b24() {
    let r: Limb = kani::any();
    kani::assume(r & mask(24) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(
        fr & mask(48) == 1,
        "FRC-1 step: f(r) != 1 (mod 2^48) at b=24",
    );
}

#[kani::proof]
fn mont_n0_step_doubles_b32() {
    let r: Limb = kani::any();
    kani::assume(r & mask(32) == 1);
    let fr = mont_n0_step_on_residual(r);
    kani::assert(
        fr & mask(64) == 1,
        "FRC-1 step: f(r) != 1 (mod 2^64) at b=32",
    );
}
