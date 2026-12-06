// FRC-1 item 1.17 -- the committed `cios4_equiv_full_width` harness, extracted
// mechanically for standalone `kani-driver`.
//
// Provenance: `src/bn/arith.rs` at HEAD `cfc7bed53` (byte-identical for these
// spans to the FRC-5 candidate source `d6b0c395`; `git diff --stat` is empty
// for `src/bn/arith.rs` and `src/runtime/constant_time.rs` between the two).
//
// Why an extraction: the pinned Kani 0.68.0 bundle on this venue ships
// `kani-driver` and `kani-compiler`, not the `cargo-kani` subcommand
// (`cargo kani --version` -> "no such command: kani"), so the in-crate
// `cargo kani --harness cios4_equiv_full_width` path is unavailable. The
// standalone driver takes one file.
//
// What is copied verbatim:
//   * `mul_add_carry`            src/bn/arith.rs:1825-1830
//   * `mont_mul_cios_fixed`      src/bn/arith.rs:2058-2129
//   * the `kani_proofs` module   src/bn/arith.rs:5753-5892 (helpers and harness)
//   * `constant_time_select`     src/runtime/constant_time.rs:128-130
//
// Two mechanical changes only:
//   1. `super::mont_mul_cios_fixed` -> `mont_mul_cios_fixed` (the call spelling).
//   2. `value_barrier` is the identity. This is the established substitution in
//      `evidence/frc/p256-harnesses/01_mont_reduce_into.rs:19-22`: the barrier
//      is `core::hint::black_box`, an optimisation barrier Kani cannot model;
//      the arithmetic result is unchanged.
//
// The standalone driver compiles without an implicit `core` extern, so the
// two `core::` paths the in-crate source uses are spelled `std::` here. The
// types and semantics are identical.
//
// This is a bounded model check of the *source* the harness names, not the
// shipped DSO digest. A pass would establish the `N=4` instantiation only.

use std::convert::TryFrom;

type Limb = u64;

// src/bn/arith.rs:1825-1830, copied verbatim.
#[inline(always)]
fn mul_add_carry(a: u64, b: u64, c: u64, d: u64) -> u128 {
    (a as u128)
        .wrapping_mul(b as u128)
        .wrapping_add(c as u128)
        .wrapping_add(d as u128)
}

// src/runtime/constant_time.rs:117-119, with the `black_box` barrier replaced
// by the identity (see the header note).
#[inline(always)]
fn value_barrier(a: usize) -> usize {
    a
}

// src/runtime/constant_time.rs:128-130, copied verbatim otherwise.
#[inline(always)]
fn constant_time_select(mask: usize, a: usize, b: usize) -> usize {
    (value_barrier(mask) & a) | (value_barrier(!mask) & b)
}

// src/bn/arith.rs:2058-2129, copied verbatim.
#[inline]
fn mont_mul_cios_fixed<const N: usize, const ACC: usize>(
    a: &[Limb],
    b: &[Limb],
    out: &mut [Limb],
    m: &[Limb],
    n0: Limb,
    t: &mut [Limb],
    diff: &mut [Limb],
) -> bool {
    if N == 0 || ACC < N + 2 || t.len() < ACC {
        return false;
    }
    let (Ok(a), Ok(b), Ok(m)) = (
        <&[Limb; N]>::try_from(a),
        <&[Limb; N]>::try_from(b),
        <&[Limb; N]>::try_from(m),
    ) else {
        return false;
    };
    let (Ok(out), Ok(diff), Ok(acc)) = (
        <&mut [Limb; N]>::try_from(out),
        <&mut [Limb; N]>::try_from(diff),
        <&mut [Limb; ACC]>::try_from(&mut t[..ACC]),
    ) else {
        return false;
    };

    acc.fill(0);

    for &bi in b {
        let mut carry = 0u64;
        for j in 0..N {
            let v = mul_add_carry(a[j], bi, acc[j], carry);
            acc[j] = v as u64;
            carry = (v >> 64) as u64;
        }
        let (hi, overflow) = acc[N].overflowing_add(carry);
        acc[N] = hi;
        acc[N + 1] = u64::from(overflow);

        let u = acc[0].wrapping_mul(n0);
        let v = mul_add_carry(u, m[0], acc[0], 0);
        let mut carry = (v >> 64) as u64;
        for j in 1..N {
            let v = mul_add_carry(u, m[j], acc[j], carry);
            acc[j - 1] = v as u64;
            carry = (v >> 64) as u64;
        }
        let (lo, overflow) = acc[N].overflowing_add(carry);
        acc[N - 1] = lo;
        acc[N] = acc[N + 1].wrapping_add(u64::from(overflow));
    }

    let high = acc[N];
    let mut borrow = 0u64;
    for j in 0..N {
        let (d1, b1) = acc[j].overflowing_sub(m[j]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[j] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    let keep = high | (borrow ^ 1);
    let mask = 0u64.wrapping_sub(keep);
    for j in 0..N {
        out[j] = constant_time_select(mask as usize, diff[j] as usize, acc[j] as usize) as Limb;
    }
    true
}

// src/bn/arith.rs:5753-5892, copied verbatim (call spelling adjusted).
mod kani_proofs {
    use super::mont_mul_cios_fixed;
    use std::cmp::Ordering;

    fn cmp4(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
        for i in (0..4).rev() {
            if a[i] != b[i] {
                return if a[i] > b[i] {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
        }
        Ordering::Equal
    }

    fn mul4(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
        let mut out = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let v = (a[i] as u128) * (b[j] as u128) + (out[i + j] as u128) + carry;
                out[i + j] = v as u64;
                carry = v >> 64;
            }
            out[i + 4] = carry as u64;
        }
        out
    }

    fn shl4(m: &[u64; 4], s: usize) -> [u64; 8] {
        let mut out = [0u64; 8];
        let word = s / 64;
        let bit = s % 64;
        for j in 0..4 {
            let dst = word + j;
            out[dst] |= m[j] << bit;
            if bit != 0 {
                out[dst + 1] |= m[j] >> (64 - bit);
            }
        }
        out
    }

    fn cmp8(a: &[u64; 8], b: &[u64; 8]) -> Ordering {
        for i in (0..8).rev() {
            if a[i] != b[i] {
                return if a[i] > b[i] {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
        }
        Ordering::Equal
    }

    fn sub8(a: &[u64; 8], b: &[u64; 8]) -> [u64; 8] {
        let mut out = [0u64; 8];
        let mut borrow = 0u64;
        for i in 0..8 {
            let (d1, b1) = a[i].overflowing_sub(b[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = u64::from(b1) | u64::from(b2);
        }
        out
    }

    fn reduce_512(t: &[u64; 8], m: &[u64; 4]) -> [u64; 4] {
        let mut acc = *t;
        for i in (0..256).rev() {
            let cand = shl4(m, i);
            if cmp8(&acc, &cand) != Ordering::Less {
                acc = sub8(&acc, &cand);
            }
        }
        [acc[0], acc[1], acc[2], acc[3]]
    }

    fn n0_of(m0: u64) -> u64 {
        let mut inv = m0;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        }
        inv.wrapping_neg()
    }

    #[kani::proof]
    #[kani::unwind(256)]
    fn cios4_equiv_full_width() {
        let a: [u64; 4] = kani::any();
        let b: [u64; 4] = kani::any();
        let m: [u64; 4] = kani::any();

        kani::assume(m[0] & 1 == 1);
        kani::assume(m[3] != 0);
        kani::assume(cmp4(&a, &m) == Ordering::Less);
        kani::assume(cmp4(&b, &m) == Ordering::Less);

        let n0 = n0_of(m[0]);

        let mut out = [0u64; 4];
        let mut t = [0u64; 6];
        let mut diff = [0u64; 4];
        let ok = mont_mul_cios_fixed::<4, 6>(&a, &b, &mut out, &m, n0, &mut t, &mut diff);
        assert!(
            ok,
            "the width contract must accept a well-formed 4-limb call"
        );

        let prod = mul4(&a, &b);
        let prod_mod = reduce_512(&prod, &m);
        let r_r = [0u64, 0, 0, 0, out[0], out[1], out[2], out[3]];
        let r_r_mod = reduce_512(&r_r, &m);

        assert!(cmp4(&out, &m) == Ordering::Less, "range: 0 <= r < m");
        assert_eq!(r_r_mod, prod_mod, "r * 2^256 = a * b (mod m)");
    }
}
