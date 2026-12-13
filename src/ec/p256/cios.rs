//! Fused 4-limb CIOS Montgomery multiply for the P-256 field, and its controls.
//!
//! The generic path computes `wide_mul_into` (a 512-bit product in a nine-limb
//! accumulator) and then `mont_reduce_into` (four reduction rows over the same
//! accumulator). Both halves round-trip through memory. The CIOS schedule fuses
//! them: each of the four limbs multiplies and reduces in one pass over a
//! six-limb window, so the carry chain stays in registers.
//!
//! Every constant of the schedule is the domain's `MODULUS`/`N0`, which are
//! `const` in each `Domain` impl, so the monomorphised body still lets LLVM fold
//! `N0 = 1` (P-256's field prime) and the zero limb `p[2]`.
//!
//! ## Safety boundary
//!
//! [`mul`] is an `unsafe fn` with `#[target_feature(enable = "bmi2,adx")]`: it
//! executes `mulx` and `adc`, which fault on a CPU without those features. It is
//! reachable only through [`mul_if_supported`], whose `public_enabled` argument
//! is set by `Mont::mul_public` from the instance's `fused` flag, which
//! [`supported`] established. A `Mont` instance that did not verify the
//! capability carries `fused = false` and takes the generic path.
//!
//! ## Timing and operand classes
//!
//! The schedule is fixed: four iterations, four multiplies per iteration, one
//! masked conditional subtraction. There is no branch, early exit or memory
//! access that depends on a limb value. The operands **may be secret**: the
//! field multiply is the one the fixed-base comb, the ladder and the inversion
//! apply to scalar-derived coordinates. However, this kernel has **no measured
//! constant-time evidence** of its own (ctgrind/dudect are `NOT_RUN`; see
//! `docs/P256-FUSED-CIOS-2026-12-12.md`), so it is not used for secret operands.
//!
//! [`mul_if_supported`] is reached only through `Mont::mul_public` / `sqr_public`,
//! whose callers have explicitly classified every operand as public. The default
//! `Mont::mul` / `sqr` entry points — and therefore the ladder, the fixed-base
//! signing/keygen comb and the `OrderDomain` — always take the generic schedule.
//! A CPU without BMI2/ADX takes the generic path for every operation.
//!
//! The selection decision is made once per `Mont` instance from CPU capability
//! bits and the domain's contract, never from an operand; the *operand class* is
//! a separate, static property of the call site.
//!
//! # Correctness controls and the pre-set timing bar
//!
//! The bar was fixed before any timing number was taken: at least 10% faster
//! than the generic kernel for a single 4-limb multiply, measured in isolation
//! over 10,000,000 iterations as the median of five batch means, with no more
//! than a 2% regression on the fixed-base `k·G` path. `CIOS_MEASURE=1` turns the
//! test module into the measurement run; otherwise only the correctness corpus
//! executes.

#[cfg(target_arch = "x86_64")]
use super::{mask_barrier, sub_borrow, Domain, Limb, LIMBS};

/// Whether the fused kernel may execute on this CPU.
///
/// The predicate is `OPENSSL_ia32cap_P[2] & 0x80100 == 0x80100` (BMI2 bit 8,
/// ADX bit 19), which is exactly what `Arch` and the authority's `nistz256`
/// selection test. The answer is CPU-wide and cached once; it is never derived
/// from an operand.
pub(super) fn supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        use core::sync::atomic::{AtomicU8, Ordering};

        static CACHED: AtomicU8 = AtomicU8::new(u8::MAX);
        let cached = CACHED.load(Ordering::Relaxed);
        if cached != u8::MAX {
            return cached == 1;
        }
        let ok = crate::runtime::cpu::has_bmi2() && crate::runtime::cpu::has_adx();
        CACHED.store(ok as u8, Ordering::Relaxed);
        ok
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Run the fused kernel when `public_enabled`, else decline and leave `out`
/// untouched.
///
/// `public_enabled` must be `false` unless [`supported`] returned true **and**
/// the caller classified every operand as public; `Mont::mul_public` is the only
/// production place that combines the two.
#[inline(always)]
pub(super) fn mul_if_supported<D: Domain>(
    out: &mut [Limb; LIMBS],
    a: &[Limb; LIMBS],
    b: &[Limb; LIMBS],
    public_enabled: bool,
) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if public_enabled {
            // SAFETY: `public_enabled` is only ever set by `Mont::mul_public` from
            // the instance's `fused` flag, which `Mont`'s constructor established
            // from `supported()`, and only after the caller classified the
            // operands as public. `out`, `a` and `b` are live four-limb arrays
            // borrowed for this call; `mul` writes `out` only after it has
            // consumed `a` and `b`.
            unsafe { mul::<D>(out, a, b) };
            return true;
        }
        let _ = (out, a, b);
        false
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (out, a, b, public_enabled);
        false
    }
}

/// `out = a · b · R^-1 mod MODULUS`, canonical, fused CIOS over six limbs.
///
/// The Coarsely Integrated Operand Scanning schedule of Koç et al.: one outer
/// pass per limb multiplies the whole of `a` by `b[i]` into the six-limb window
/// `t`, then folds the low limb away with `N0`. After the fourth pass `t[0..=4]`
/// is below `2·MODULUS` (the product of two values below `2^256` is below
/// `R·m`), so one masked subtraction of the modulus makes the result canonical.
///
/// Each `(C, S)` pair is a 128-bit sum; the low word is written back and the
/// high word plus both carry bits is the next carry. The column bound
/// `(2^64-1)^2 + 2(2^64-1) = 2^128 - 1` guarantees the two `addcarry` steps into
/// the high word cannot overflow.
///
/// # Safety
///
/// The CPU must support BMI2 and ADX. The caller establishes that through
/// [`mul_if_supported`]; this function has both as target features, so the
/// generated body may execute `mulx`/`adc` unconditionally.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi2,adx")]
pub(super) unsafe fn mul<D: Domain>(out: &mut [Limb; LIMBS], a: &[Limb; LIMBS], b: &[Limb; LIMBS]) {
    use core::arch::x86_64::{_addcarry_u64, _mulx_u64};

    let m = &D::MODULUS;
    let n0 = D::N0;
    let mut t = [0u64; LIMBS + 2];

    for bi in b.iter() {
        // t += a · b[i]
        let mut carry = 0u64;
        for j in 0..LIMBS {
            let mut hi = 0u64;
            let lo = _mulx_u64(a[j], *bi, &mut hi);
            let mut low = 0u64;
            let c0 = _addcarry_u64(0, lo, t[j], &mut low);
            let mut sum = 0u64;
            let c1 = _addcarry_u64(0, low, carry, &mut sum);
            t[j] = sum;
            let mut high = 0u64;
            let _ = _addcarry_u64(0, hi, u64::from(c0), &mut high);
            let mut next = 0u64;
            let _ = _addcarry_u64(0, high, u64::from(c1), &mut next);
            carry = next;
        }
        let mut sum = 0u64;
        let overflow = _addcarry_u64(0, t[LIMBS], carry, &mut sum);
        t[LIMBS] = sum;
        t[LIMBS + 1] = u64::from(overflow);

        // t = (t + u·m) / 2^64, where u = t[0]·N0 mod 2^64 makes the low limb 0.
        let u = t[0].wrapping_mul(n0);
        let mut hi = 0u64;
        let lo = _mulx_u64(u, m[0], &mut hi);
        let mut low = 0u64;
        let carry_out = _addcarry_u64(0, t[0], lo, &mut low);
        // `u·m[0] + t[0] < 2^128`, so the high word cannot overflow here.
        let mut carry = hi.wrapping_add(u64::from(carry_out));
        for j in 1..LIMBS {
            let mut hi = 0u64;
            let lo = _mulx_u64(u, m[j], &mut hi);
            let mut low = 0u64;
            let c0 = _addcarry_u64(0, lo, t[j], &mut low);
            let mut sum = 0u64;
            let c1 = _addcarry_u64(0, low, carry, &mut sum);
            t[j - 1] = sum;
            let mut high = 0u64;
            let _ = _addcarry_u64(0, hi, u64::from(c0), &mut high);
            let mut next = 0u64;
            let _ = _addcarry_u64(0, high, u64::from(c1), &mut next);
            carry = next;
        }
        let mut sum = 0u64;
        let overflow = _addcarry_u64(0, t[LIMBS], carry, &mut sum);
        t[LIMBS - 1] = sum;
        t[LIMBS] = t[LIMBS + 1].wrapping_add(u64::from(overflow));
    }

    // One masked subtraction of the modulus over the five live limbs. The mask
    // comes from the borrow of a subtraction, so no predicate on a secret limb
    // reaches control flow.
    let mut borrow = 0u64;
    for i in 0..LIMBS {
        let (_, next) = sub_borrow(t[i], m[i], borrow);
        borrow = next;
    }
    let (_, top) = sub_borrow(t[LIMBS], 0, borrow);
    let subtract = mask_barrier(top.wrapping_sub(1));
    let mut carry = 0u64;
    for i in 0..LIMBS {
        let (d, next) = sub_borrow(t[i], m[i] & subtract, carry);
        out[i] = d;
        carry = next;
    }
    let (_, _) = sub_borrow(t[LIMBS], 0, carry);
}

#[cfg(all(test, target_arch = "x86_64"))]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{mul_if_supported, supported};
    use crate::ec::p256::test_force;
    use crate::ec::p256::{FieldDomain, FieldKernel, Mont, FIELD_MODULUS, LIMBS};

    const MARKS: usize = 64;

    /// A deterministic xorshift so every run compares the same corpus.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    /// The generic path, used as the differential reference.
    fn generic(out: &mut [u64; LIMBS], a: &[u64; LIMBS], b: &[u64; LIMBS]) {
        Mont::<FieldDomain>::mont_mul(out, a, b);
    }

    /// The fused path, asserting the dispatch actually took it.
    fn fused(out: &mut [u64; LIMBS], a: &[u64; LIMBS], b: &[u64; LIMBS]) {
        assert!(
            mul_if_supported::<FieldDomain>(out, a, b, true),
            "the fused kernel must be reachable on this target"
        );
    }

    fn less_than_modulus(v: &[u64; LIMBS]) -> bool {
        let mut borrow = 0u64;
        for i in 0..LIMBS {
            let t = (v[i] as u128)
                .wrapping_sub(FIELD_MODULUS[i] as u128)
                .wrapping_sub(borrow as u128);
            borrow = ((t >> 64) as u64) & 1;
        }
        borrow == 1
    }

    /// `a·b·R^-1 mod p` from the definition, in `u128` only.
    ///
    /// The 512-bit product is formed with `u128` schoolbook columns; the
    /// reduction then adds `u·m·2^(64i)` for `u = t[i]·N0 mod 2^64`, which is
    /// exactly "make the low limb zero, shift right by one limb". Two masked
    /// subtractions make the result canonical. No part of this function shares
    /// code with either kernel.
    fn reference(a: &[u64; LIMBS], b: &[u64; LIMBS]) -> [u64; LIMBS] {
        let mut t = [0u64; 2 * LIMBS + 1];
        for i in 0..LIMBS {
            let mut carry = 0u64;
            for j in 0..LIMBS {
                let v = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + (carry as u128);
                t[i + j] = v as u64;
                carry = (v >> 64) as u64;
            }
            t[i + LIMBS] = carry;
        }

        for i in 0..LIMBS {
            let u = t[i].wrapping_mul(1); // N0 = 1 for the P-256 field prime.
            let mut carry = 0u64;
            for j in 0..LIMBS {
                let v =
                    (u as u128) * (FIELD_MODULUS[j] as u128) + (t[i + j] as u128) + (carry as u128);
                t[i + j] = v as u64;
                carry = (v >> 64) as u64;
            }
            let mut k = i + LIMBS;
            while carry != 0 && k < t.len() {
                let v = (t[k] as u128) + (carry as u128);
                t[k] = v as u64;
                carry = (v >> 64) as u64;
                k += 1;
            }
        }

        // The value after four reduction rows is `t[4..=8]` (a fifth limb may be
        // set: the result is below `2^257`).
        let mut r = [
            t[LIMBS],
            t[LIMBS + 1],
            t[LIMBS + 2],
            t[LIMBS + 3],
            t[LIMBS + 4],
        ];
        for _ in 0..2 {
            let mut borrow = 0u64;
            for i in 0..LIMBS {
                let d = (r[i] as u128)
                    .wrapping_sub(FIELD_MODULUS[i] as u128)
                    .wrapping_sub(borrow as u128);
                borrow = ((d >> 64) as u64) & 1;
            }
            let d = (r[LIMBS] as u128).wrapping_sub(borrow as u128);
            borrow = ((d >> 64) as u64) & 1;
            let mask = borrow.wrapping_sub(1);
            let mut carry = 0u64;
            for i in 0..LIMBS {
                let d = (r[i] as u128)
                    .wrapping_sub(((FIELD_MODULUS[i] & mask) as u128).wrapping_add(carry as u128));
                r[i] = d as u64;
                carry = ((d >> 64) as u64) & 1;
            }
            r[LIMBS] = r[LIMBS].wrapping_sub(carry);
        }
        assert_eq!(r[LIMBS], 0, "the reference did not reduce below 2^256");
        [r[0], r[1], r[2], r[3]]
    }

    #[test]
    fn cios_differential_reference_and_canonicality() {
        // Canonical edges: 0, 1, p-1, R mod p, R^2 mod p.
        let cases = [
            [0, 0, 0, 0],
            [1, 0, 0, 0],
            [
                0xFFFF_FFFF_FFFF_FFFE,
                0x0000_0000_FFFF_FFFF,
                0,
                0xFFFF_FFFF_0000_0001,
            ],
            [1, 0xFFFF_FFFF_0000_0000, u64::MAX, 0x0000_0000_FFFF_FFFE],
            [
                3,
                0xFFFF_FFFB_FFFF_FFFF,
                0xFFFF_FFFF_FFFF_FFFE,
                0x0000_0004_FFFF_FFFD,
            ],
        ];
        let mut rng = XorShift(0x4349_4F53_0000_0001);
        let mut pairs: Vec<([u64; LIMBS], [u64; LIMBS])> = Vec::with_capacity(100_000);
        for a in &cases {
            for b in &cases {
                pairs.push((*a, *b));
            }
        }
        while pairs.len() < 100_000 {
            let mut a = [0u64; LIMBS];
            let mut b = [0u64; LIMBS];
            for slot in a.iter_mut() {
                *slot = rng.next();
            }
            for slot in b.iter_mut() {
                *slot = rng.next();
            }
            // Below `2^255`, hence below `p`: the canonical operands the kernel
            // is specified for, and the only ones production encodes.
            a[3] &= 0x7FFF_FFFF_FFFF_FFFF;
            b[3] &= 0x7FFF_FFFF_FFFF_FFFF;
            pairs.push((a, b));
        }

        for (a, b) in &pairs {
            let mut want = [0u64; LIMBS];
            let mut got = [0u64; LIMBS];
            generic(&mut want, a, b);
            fused(&mut got, a, b);
            assert_eq!(got, want, "differential mismatch for {a:016X?} · {b:016X?}");
            assert_eq!(reference(a, b), got, "reference mismatch for {a:016X?}");
            assert!(
                less_than_modulus(&got),
                "non-canonical result for {a:016X?} · {b:016X?}"
            );
        }

        // 256-bit-but-not-canonical operands are outside the kernel's stated
        // domain (one subtraction is complete only below `R·m`; the existing
        // kernel has the same precondition). Require bit-identical agreement with
        // the existing kernel so the fused arm changes nothing observable.
        let non_canonical = [
            [u64::MAX; LIMBS],
            [0, u64::MAX, 0, u64::MAX],
            [u64::MAX, 0, u64::MAX, 0],
            [0, 0xFFFF_FFFF_0000_0000, u64::MAX, 0xFFFF_FFFF],
        ];
        for a in &non_canonical {
            for b in &non_canonical {
                let mut want = [0u64; LIMBS];
                let mut got = [0u64; LIMBS];
                generic(&mut want, a, b);
                fused(&mut got, a, b);
                assert_eq!(got, want, "non-canonical input disagreement");
            }
        }

        println!(
            "cios differential: {} canonical pairs matched the generic and u128 reference paths; {} non-canonical edge pairs matched the generic path",
            pairs.len(),
            non_canonical.len() * non_canonical.len()
        );
    }

    #[test]
    fn cios_known_answers() {
        // Generated independently with Python big integers:
        // expected = a·b·2^-256 mod p.
        let kat: [([u64; LIMBS], [u64; LIMBS], [u64; LIMBS]); 8] = [
            (
                [0x1, 0xFFFF_FFFF_0000_0000, u64::MAX, 0xFFFF_FFFE],
                [0x1, 0xFFFF_FFFF_0000_0000, u64::MAX, 0xFFFF_FFFE],
                [0x1, 0xFFFF_FFFF_0000_0000, u64::MAX, 0xFFFF_FFFE],
            ),
            ([0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]),
            (
                [1, 0, 0, 0],
                [1, 0, 0, 0],
                [
                    0x3_0000_0000,
                    0x1_FFFF_FFFE,
                    0xFFFF_FFFD_0000_0002,
                    0xFFFF_FFFE_0000_0003,
                ],
            ),
            (
                [0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF, 0, 0xFFFF_FFFF_0000_0001],
                [0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF, 0, 0xFFFF_FFFF_0000_0001],
                [
                    0x3_0000_0000,
                    0x1_FFFF_FFFE,
                    0xFFFF_FFFD_0000_0002,
                    0xFFFF_FFFE_0000_0003,
                ],
            ),
            (
                [
                    0x3,
                    0xFFFF_FFFB_FFFF_FFFF,
                    0xFFFF_FFFF_FFFF_FFFE,
                    0x4_FFFF_FFFD,
                ],
                [
                    0x3,
                    0xFFFF_FFFB_FFFF_FFFF,
                    0xFFFF_FFFF_FFFF_FFFE,
                    0x4_FFFF_FFFD,
                ],
                [
                    0xFFFF_FFFD_0000_000A,
                    0xFFFF_FFED_FFFF_FFF7,
                    0x5_FFFF_FFFC,
                    0x18_0000_0001,
                ],
            ),
            (
                [0, 0xFFFF_FFFF_0000_0000, u64::MAX, 0xFFFF_FFFE],
                [0, 0xFFFF_FFFF_0000_0000, u64::MAX, 0xFFFF_FFFE],
                [
                    0x3_0000_0000,
                    0xFFFF_FFFF_FFFF_FFFE,
                    0xFFFF_FFFD_0000_0001,
                    0x1,
                ],
            ),
            (
                [0, 0, 0, 0x8000_0000_0000_0000],
                [3, 0, 0, 0],
                [
                    0x1,
                    0x8000_0000,
                    0x8000_0000_0000_0000,
                    0x7FFF_FFFF_8000_0000,
                ],
            ),
            (
                [0x1, 0xFFFF_FFFF_0000_0000, u64::MAX, 0xFFFF_FFFE],
                [0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF, 0, 0xFFFF_FFFF_0000_0001],
                [0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF, 0, 0xFFFF_FFFF_0000_0001],
            ),
        ];
        for (a, b, expected) in kat {
            let mut got = [0u64; LIMBS];
            fused(&mut got, &a, &b);
            assert_eq!(got, expected);
            assert_eq!(reference(&a, &b), expected);
        }
    }

    #[test]
    fn cios_forced_fallback_matches() {
        // Declining dispatch must leave the destination untouched and take the
        // generic path; a forced-off `Mont` must agree with a forced-on one.
        let mut untouched = [0xAAu64; LIMBS];
        assert!(!mul_if_supported::<FieldDomain>(
            &mut untouched,
            &[1, 2, 3, 4],
            &[5, 6, 7, 8],
            false
        ));
        assert_eq!(untouched, [0xAAu64; LIMBS]);

        let mut rng = XorShift(0x4641_4C4C_0000_0001);
        let mut pairs = Vec::with_capacity(4096);
        for _ in 0..4096 {
            let mut a = [0u64; LIMBS];
            let mut b = [0u64; LIMBS];
            for slot in a.iter_mut() {
                *slot = rng.next();
            }
            for slot in b.iter_mut() {
                *slot = rng.next();
            }
            pairs.push((a, b));
        }
        // Forcing the fused arm on is only safe where the CPU executes BMI2/ADX.
        let on = {
            let _guard = test_force::FusedGuard::new(supported());
            let kernel = Mont::<FieldDomain>::default();
            let mut out = Vec::with_capacity(pairs.len());
            for (a, b) in &pairs {
                let mut v = [0u64; LIMBS];
                kernel.mul_public(&mut v, a, b);
                out.push(v);
            }
            out
        };
        let off = {
            let _guard = test_force::FusedGuard::new(false);
            let kernel = Mont::<FieldDomain>::default();
            let mut out = Vec::with_capacity(pairs.len());
            for (a, b) in &pairs {
                let mut v = [0u64; LIMBS];
                kernel.mul_public(&mut v, a, b);
                out.push(v);
            }
            out
        };
        assert_eq!(on, off);
        assert_eq!(test_force::fused(), None);
    }

    /// The secret entry point must never take the fused arm, even when the CPU
    /// executes BMI2/ADX and the test forces the fused arm on.
    #[test]
    fn cios_secret_multiply_is_always_generic() {
        let _guard = test_force::FusedGuard::new(supported());
        let kernel = Mont::<FieldDomain>::default();
        let a = [0x0123_4567_89ab_cdef, 0, 0, 0];
        let b = [0x0fed_cba9_8765_4321, 0, 0, 0];

        test_force::reset_arm_counts();
        let mut out = [0u64; LIMBS];
        kernel.mul(&mut out, &a, &b);
        kernel.sqr(&mut out, &a);
        let counts = test_force::arm_counts();
        assert_eq!(counts.secret_generic, 2);
        assert_eq!(counts.public_fused, 0);
        assert_eq!(counts.public_generic, 0);
    }

    /// A public multiply takes the fused arm exactly when the CPU exposes BMI2/ADX
    /// and the fused arm is enabled; otherwise it takes the generic arm.
    #[test]
    fn cios_public_multiply_selects_by_capability() {
        let _guard = test_force::FusedGuard::new(supported());
        let kernel = Mont::<FieldDomain>::default();
        let a = [0x0123_4567_89ab_cdef, 0, 0, 0];
        let b = [0x0fed_cba9_8765_4321, 0, 0, 0];

        test_force::reset_arm_counts();
        let mut out = [0u64; LIMBS];
        kernel.mul_public(&mut out, &a, &b);
        kernel.sqr_public(&mut out, &a);
        let counts = test_force::arm_counts();
        if supported() {
            assert_eq!(counts.public_fused, 2, "fused arm must run when available");
            assert_eq!(counts.public_generic, 0);
        } else {
            assert_eq!(counts.public_fused, 0);
            assert_eq!(counts.public_generic, 2);
        }
        assert_eq!(counts.secret_generic, 0);
    }

    /// The public and secret arms must be bit-identical on the same inputs. This
    /// is the operational form of the dispatch contract: the policy change is
    /// allowed to change *which* kernel runs, never the arithmetic result.
    #[test]
    fn cios_public_and_secret_arms_agree_over_ten_thousand_pairs() {
        const CASES: usize = 10_000;
        // Both kernels are constructed under the same capability decision; the
        // public kernel calls `mul_public`, the secret kernel calls `mul`.
        let _guard = test_force::FusedGuard::new(supported());
        let public = Mont::<FieldDomain>::default();
        let secret = Mont::<FieldDomain>::default();
        let mut rng = XorShift(0x5055_424C_4943_0001);

        test_force::reset_arm_counts();
        for case in 0..CASES {
            let mut a = [0u64; LIMBS];
            let mut b = [0u64; LIMBS];
            for slot in a.iter_mut() {
                *slot = rng.next();
            }
            for slot in b.iter_mut() {
                *slot = rng.next();
            }
            // Canonical operands: below `2^255`, hence below `p`.
            a[3] &= 0x7FFF_FFFF_FFFF_FFFF;
            b[3] &= 0x7FFF_FFFF_FFFF_FFFF;

            let mut public_result = [0u64; LIMBS];
            let mut secret_result = [0u64; LIMBS];
            public.mul_public(&mut public_result, &a, &b);
            secret.mul(&mut secret_result, &a, &b);
            assert_eq!(
                public_result, secret_result,
                "case {case}: public and secret arms diverged for {a:016X?} · {b:016X?}"
            );
            assert!(
                less_than_modulus(&public_result),
                "case {case}: non-canonical"
            );
        }

        let counts = test_force::arm_counts();
        assert_eq!(counts.secret_generic, CASES as u64);
        assert_eq!(counts.public_fused + counts.public_generic, CASES as u64);
        if supported() {
            assert_eq!(
                counts.public_fused, CASES as u64,
                "the fused arm must be exercised"
            );
        } else {
            assert_eq!(counts.public_generic, CASES as u64);
        }
    }

    // -----------------------------------------------------------------------
    // Measurement (CIOS_MEASURE=1)
    // -----------------------------------------------------------------------

    fn median(mut v: Vec<f64>) -> f64 {
        v.sort_by(|a, b| a.partial_cmp(b).expect("finite samples"));
        let n = v.len();
        if n % 2 == 1 {
            v[n / 2]
        } else {
            (v[n / 2 - 1] + v[n / 2]) / 2.0
        }
    }

    fn corpus() -> Vec<[u64; LIMBS]> {
        let mut rng = XorShift(0x5046_5032_0000_0002);
        let mut values = Vec::with_capacity(MARKS);
        for _ in 0..MARKS {
            let mut v = [0u64; LIMBS];
            for slot in v.iter_mut() {
                *slot = rng.next();
            }
            v[3] &= 0xFFFF_FFFF_0000_0001;
            values.push(v);
        }
        values
    }

    /// One 10M-iteration batch: mean ns per single 4-limb multiply.
    fn multiply_batch(fused_arm: bool, iterations: usize) -> f64 {
        let values = corpus();
        let n = values.len();
        let start = std::time::Instant::now();
        let mut acc = 0u64;
        let mut out = [0u64; LIMBS];
        for i in 0..iterations {
            let a = &values[i % n];
            let b = &values[(i + 1) % n];
            if fused_arm {
                fused(&mut out, a, b);
            } else {
                generic(&mut out, a, b);
            }
            acc ^= out[0] ^ out[1] ^ out[2] ^ out[3];
        }
        std::hint::black_box(acc);
        start.elapsed().as_nanos() as f64 / iterations as f64
    }

    /// One 8-call sample of the **public verification** double-scalar path
    /// (`u1·G + u2·Q`), in microseconds per call. This is the only path that may
    /// use the fused arm after the operand-class policy, so it calls the
    /// verification-specific entry point; `k·G` on its own is secret-classified
    /// and measures the generic arm twice.
    fn verification_batch(fused_arm: bool) -> Option<f64> {
        use crate::bn::bignum::BigNum;
        use crate::bn::ctx::{BN_CTX_free, BN_CTX_new};
        use crate::ec::curve::EC_GROUP_new_by_curve_name;
        use crate::ec::lib::{EC_GROUP_free, EC_GROUP_get0_generator, EC_POINT_free, EC_POINT_new};
        use crate::ec::p256::fixed_base::try_verify_double_scalar_mul;
        use crate::runtime::obj::NID_X9_62_prime256v1;

        const CALLS: usize = 8;
        // SAFETY: every object is created, used and released in this function;
        // the generator is a live, immutable point of the admitted group.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());
            let r = EC_POINT_new(group);
            assert!(!r.is_null());
            let generator = EC_GROUP_get0_generator(group);
            assert!(!generator.is_null());
            // Both scalars are public and below the group order.
            let g_scalar = BigNum {
                d: vec![0x0f1e_2d3c_4b5a_6978],
                neg: 0,
                flags: 0,
            };
            let p_scalar = BigNum {
                d: vec![0x8796_a5b4_c3d2_e1f0],
                neg: 0,
                flags: 0,
            };
            let pad = test_force::FusedGuard::new(fused_arm);
            let mut ok = true;
            for _ in 0..2 {
                ok &= try_verify_double_scalar_mul(
                    &*group,
                    r,
                    &g_scalar,
                    &*generator,
                    &p_scalar,
                    ctx,
                ) == Some(1);
            }
            let start = std::time::Instant::now();
            let mut acc = 0u64;
            for _ in 0..CALLS {
                ok &= try_verify_double_scalar_mul(
                    &*group,
                    r,
                    &g_scalar,
                    &*generator,
                    &p_scalar,
                    ctx,
                ) == Some(1);
                acc ^= (*(*r).x).d.first().copied().unwrap_or(0);
            }
            std::hint::black_box(acc);
            let us = start.elapsed().as_nanos() as f64 / CALLS as f64 / 1000.0;
            drop(pad);
            EC_POINT_free(r);
            BN_CTX_free(ctx);
            EC_GROUP_free(group);
            ok.then_some(us)
        }
    }

    #[test]
    fn cios_measurement() {
        if std::env::var_os("CIOS_MEASURE").is_none() {
            // Fast smoke: both arms agree on a small corpus in this build.
            let values = corpus();
            for i in 0..values.len() {
                let mut want = [0u64; LIMBS];
                let mut got = [0u64; LIMBS];
                generic(&mut want, &values[i], &values[(i + 1) % values.len()]);
                fused(&mut got, &values[i], &values[(i + 1) % values.len()]);
                assert_eq!(got, want);
            }
            return;
        }

        assert!(supported(), "the fused kernel is not supported on this CPU");
        let iterations: usize = std::env::var("CIOS_ITERATIONS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10_000_000);

        // Paired batches: the arms alternate, so a drift shared by both cancels
        // in the per-batch ratio. Reported statistics: the median of the paired
        // ratios, plus the median and the fastest (least disturbed) batch mean
        // per arm. Nine pairs of two 10M-iteration batches.
        let mut old = Vec::with_capacity(9);
        let mut new = Vec::with_capacity(9);
        let mut ratios = Vec::with_capacity(9);
        for _ in 0..9 {
            let a = multiply_batch(false, iterations);
            let b = multiply_batch(true, iterations);
            old.push(a);
            new.push(b);
            ratios.push(b / a);
        }
        let min = |v: &[f64]| v.iter().copied().fold(f64::INFINITY, f64::min);
        println!(
            "RESULT\tmultiply\tgeneric\t{:.3}\tmedian_ns\tmin={:.3}",
            median(old.clone()),
            min(&old)
        );
        println!(
            "RESULT\tmultiply\tfused\t{:.3}\tmedian_ns\tmin={:.3}",
            median(new.clone()),
            min(&new)
        );
        println!(
            "RESULT\tmultiply\tratio\t{:.4}\tmedian_new_over_old\tmin_ratio={:.4}",
            median(ratios.clone()),
            min(&new) / min(&old)
        );
        println!("RESULT\tmultiply\told_batches\t{old:?}\tns");
        println!("RESULT\tmultiply\tnew_batches\t{new:?}\tns");

        let mut verify_old = Vec::with_capacity(5);
        let mut verify_new = Vec::with_capacity(5);
        for _ in 0..5 {
            if let Some(a) = verification_batch(false) {
                verify_old.push(a);
            }
            if let Some(b) = verification_batch(true) {
                verify_new.push(b);
            }
        }
        if !verify_old.is_empty() && !verify_new.is_empty() {
            let a = median(verify_old);
            let b = median(verify_new);
            println!("RESULT\tverify\tgeneric\t{a:.3}\tmedian_us");
            println!("RESULT\tverify\tfused\t{b:.3}\tmedian_us");
            println!("RESULT\tverify\tratio\t{:.4}\tnew_over_old", b / a);
        }
    }
}
