//! Representation-invariance court: a value stored with leading zero limbs must
//! answer identically to the same value normalised across the public `BN_*`
//! surface.
//!
//! ## The property
//!
//! The typed signing path publishes `r` and `s` at a fixed four-limb width
//! (`smpl::store_coordinate_fixed`), and the constant-time inverse produces a
//! fixed-width result, so a consumer can legitimately hold a `BIGNUM` whose
//! magnitude has leading zero limbs. `BigNum::d` is documented as carrying no
//! trailing zero limbs, so every public operation has to be value-based. This
//! court is the permanent statement of that obligation for the families the
//! fixed-width enumeration (`evidence/frc3/FIXED-WIDTH-ENUMERATION.txt`) left
//! `NOT_RUN`.
//!
//! ## How cases are discovered
//!
//! Each case is a parameterised operation plus the list of its `BIGNUM` operand
//! values. The runner executes the case once with every operand normalised and
//! then once per operand position with *only that position* padded to a wider
//! fixed width. That is a property over operand positions, not a hand-picked
//! enumeration: the division defect lived in the divisor, so every position
//! (dividend, divisor, base, exponent, modulus, `a`, `b`, `p`) is padded on its
//! own.
//!
//! ## What is compared
//!
//! For each run the transcript records the return value, every output value
//! (canonically, by value, so representation-only differences are not
//! observable), the error-queue contents drained after the call, and — for every
//! operand — whether its value changed and what it changed to. A disagreement in
//! any of those is a failure that names the case and the padded operand
//! position.
//!
//! ## Allowed refusals and domains
//!
//! No case relies on an operation refusing a padded operand: a padded value is
//! the same value, so an operation documented to accept it must accept it. The
//! only domain restrictions here are the operations' ordinary ones, and the
//! operands are chosen inside them: `BN_mod_*_quick` requires `a, b < m` and a
//! modulus above two; `BN_mod_sqrt` and `BN_GF2m_mod_sqrt` use a prime/field
//! modulus; `BN_GF2m_mod_inv`/`mod_div` need a field with more than one bit;
//! `BN_GF2m_mod_solve_quad` uses an odd-degree irreducible polynomial so its
//! value is deterministic; the primality entries are only asked about values
//! whose verdict does not depend on the random Miller–Rabin base (primes for
//! every entry, small-factor composites only for the trial-division entries).
//! `BN_nist_mod_*` accept and ignore their `field` argument, as the authority
//! does, so the field position is not parameterised.
//!
//! ## Determinism
//!
//! The randomization inside `BN_GF2m_mod_inv`/`mod_div` blinds a value that is
//! unique in a field, and the Miller–Rabin draws are made on primes, whose
//! verdict is base-independent. No assertion depends on a random draw.

#![cfg(test)]

use core::ffi::{c_int, c_ulong};

use crate::bn::arith::{
    mod_exp_core, BN_add, BN_add_word, BN_cmp, BN_div, BN_div_word, BN_exp, BN_gcd, BN_lshift,
    BN_mask_bits, BN_mod_add, BN_mod_add_quick, BN_mod_exp, BN_mod_exp_simple, BN_mod_inverse,
    BN_mod_inverse_consttime, BN_mod_lshift, BN_mod_lshift1, BN_mod_lshift1_quick,
    BN_mod_lshift_quick, BN_mod_mul, BN_mod_sqr, BN_mod_sqrt, BN_mod_sub, BN_mod_sub_quick,
    BN_mod_word, BN_mul, BN_mul_word, BN_nnmod, BN_rshift, BN_sqr, BN_sub, BN_sub_word, BN_ucmp,
};
use crate::bn::bignum::{
    as_ref, new_owned, try_new_owned_fixed_top, BN_copy, BN_free, BN_new, BN_set_flags, BigNum,
    BN_FLG_CONSTTIME,
};
use crate::bn::ctx::{BN_CTX_free, BN_CTX_new, BnCtx};
use crate::bn::gf2m::{
    BN_GF2m_add, BN_GF2m_mod, BN_GF2m_mod_arr, BN_GF2m_mod_div, BN_GF2m_mod_exp, BN_GF2m_mod_inv,
    BN_GF2m_mod_mul, BN_GF2m_mod_solve_quad, BN_GF2m_mod_sqr, BN_GF2m_mod_sqrt, BN_GF2m_poly2arr,
};
use crate::bn::kron::BN_kronecker;
use crate::bn::limbs::{self, Limb};
use crate::bn::mont::{
    BN_MONT_CTX_copy, BN_MONT_CTX_free, BN_MONT_CTX_new, BN_MONT_CTX_set, BN_from_montgomery,
    BN_mod_mul_montgomery, BN_to_montgomery,
};
use crate::bn::nist::{
    BN_nist_mod_192, BN_nist_mod_224, BN_nist_mod_256, BN_nist_mod_384, BN_nist_mod_521,
    BN_nist_mod_func,
};
use crate::bn::primes::{
    ossl_bn_miller_rabin_is_prime, BN_check_prime, BN_get0_nist_prime_256, BN_is_prime,
    BN_is_prime_ex, BN_is_prime_fasttest, BN_is_prime_fasttest_ex,
};
use crate::bn::recp::{
    BN_RECP_CTX_free, BN_RECP_CTX_new, BN_RECP_CTX_set, BN_div_recp, BN_mod_exp_recp,
    BN_mod_mul_reciprocal, BN_reciprocal,
};
use crate::runtime::err::{ERR_clear_error, ERR_get_error};

type Transcript = Vec<(String, String)>;
type RunFn<'a> = &'a mut dyn FnMut(&mut [*mut BigNum]) -> Transcript;

type WordOp = unsafe extern "C" fn(*mut BigNum, c_ulong) -> c_int;
type ModBinOp = unsafe extern "C" fn(
    *mut BigNum,
    *const BigNum,
    *const BigNum,
    *const BigNum,
    *mut BnCtx,
) -> c_int;
type NistFn = unsafe extern "C" fn(*mut BigNum, *const BigNum, *const BigNum, *mut BnCtx) -> c_int;

/// A canonical, value-only rendering of a live object. Leading zero limbs are
/// trimmed, so an operation that only changes representation does not register
/// as a mutation and two representations of one value compare equal.
fn hx(p: *const BigNum) -> String {
    // SAFETY: every caller passes a null or live object it owns for the duration
    // of the comparison.
    let mag = unsafe { as_ref(p) }
        .map(|b| b.d.clone())
        .unwrap_or_default();
    render(mag)
}

fn render(mut mag: Vec<Limb>) -> String {
    limbs::normalise(&mut mag);
    if mag.is_empty() {
        "0".to_string()
    } else {
        mag.iter()
            .rev()
            .map(|l| format!("{l:016x}"))
            .collect::<String>()
    }
}

/// Snapshot an operand's value for the mutation check.
fn snapshot(p: *const BigNum) -> Vec<Limb> {
    // SAFETY: the runner owns `p` for the whole case and never frees it early.
    let mut mag = unsafe { as_ref(p) }
        .map(|b| b.d.clone())
        .unwrap_or_default();
    limbs::normalise(&mut mag);
    mag
}

/// Construct an operand, normalised or padded to a strictly wider fixed width.
#[allow(clippy::expect_used)]
fn make(v: &[Limb], padded: bool) -> *mut BigNum {
    if padded {
        let width = v.len().max(4) + 1;
        try_new_owned_fixed_top(v.to_vec(), 0, width)
            .expect("a fixed-width allocation succeeds for a value narrower than the width")
    } else {
        new_owned(v.to_vec(), 0)
    }
}

/// Run one case with the given operand position padded (at most one).
fn execute(values: &[Vec<Limb>], pad_at: Option<usize>, run: RunFn<'_>) -> Transcript {
    let mut ops: Vec<*mut BigNum> = values
        .iter()
        .enumerate()
        .map(|(i, v)| make(v, pad_at == Some(i)))
        .collect();
    let before: Vec<Vec<Limb>> = ops.iter().map(|p| snapshot(*p)).collect();

    ERR_clear_error();
    let mut out = run(&mut ops);

    let mut errors: Vec<c_ulong> = Vec::new();
    loop {
        let e = ERR_get_error();
        if e == 0 {
            break;
        }
        errors.push(e);
    }
    out.push(("error-queue".to_string(), format!("{errors:?}")));
    for (i, p) in ops.iter().enumerate() {
        let after = snapshot(*p);
        out.push((
            format!("operand{i}.mutated"),
            (after != before[i]).to_string(),
        ));
        out.push((format!("operand{i}.after"), render(after)));
        // SAFETY: `p` was created by `make` in this function and has not been
        // released; freeing it here is its one release.
        unsafe { BN_free(*p) };
    }
    out
}

fn check(name: &str, values: &[Vec<Limb>], run: RunFn<'_>, failures: &mut Vec<String>) {
    let base = execute(values, None, run);
    for pos in 0..values.len() {
        let got = execute(values, Some(pos), run);
        assert_eq!(
            base.len(),
            got.len(),
            "{name}: the two runs observed the same number of operations"
        );
        for ((op, want), (_, have)) in base.iter().zip(got.iter()) {
            if want != have {
                failures.push(format!(
                    "{name}: operand position {pos} padded: {op}: normalised={want} padded={have}"
                ));
            }
        }
    }
}

const ZERO: [Limb; 0] = [];
const ONE: [Limb; 1] = [1];
const TWO: [Limb; 1] = [2];
const SEVEN: [Limb; 1] = [7];
const NINE: [Limb; 1] = [9];
/// Three-limb value with a non-zero top limb.
const THREE_LIMB: [Limb; 3] = [
    0x0123_4567_89ab_cdef,
    0x1111_2222_3333_4444,
    0x0000_0000_0000_0002,
];
/// Two-limb odd value, used as a divisor/modulus.
const ODD2: [Limb; 2] = [0xdead_beef_cafe_babf, 0x0123_4567_89ab_cdef];
/// Four-limb dividend.
const DIVIDEND: [Limb; 4] = [
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
    0x1111_2222_3333_4444,
    0x5555_6666_7777_8888,
];

fn null_out() -> *mut BigNum {
    core::ptr::null_mut()
}

fn null_ctx() -> *mut BnCtx {
    core::ptr::null_mut()
}

// ---------------------------------------------------------------------------
// Core arithmetic, word forms, shifts, two-operand predicates.
// ---------------------------------------------------------------------------

fn run_add(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: every operand is live and uniquely owned by the runner; the output
    // is a fresh object freed here.
    unsafe {
        let r = BN_new();
        let rc = BN_add(r, ops[0], ops[1]);
        let out = vec![
            ("add".to_string(), format!("{rc}:{}", hx(r))),
            ("cmp".to_string(), BN_cmp(ops[0], ops[1]).to_string()),
            ("ucmp".to_string(), BN_ucmp(ops[0], ops[1]).to_string()),
        ];
        BN_free(r);
        out
    }
}

fn run_mul(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; outputs are freed here.
    unsafe {
        let m = BN_new();
        let s = BN_new();
        let rc_mul = BN_mul(m, ops[0], ops[1], null_ctx());
        let rc_sqr = BN_sqr(s, ops[0], null_ctx());
        let out = vec![
            ("mul".to_string(), format!("{rc_mul}:{}", hx(m))),
            ("sqr".to_string(), format!("{rc_sqr}:{}", hx(s))),
        ];
        BN_free(m);
        BN_free(s);
        out
    }
}

fn run_sub(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; the output is freed here.
    unsafe {
        let r = BN_new();
        let rc = BN_sub(r, ops[0], ops[1]);
        let out = vec![("sub".to_string(), format!("{rc}:{}", hx(r)))];
        BN_free(r);
        out
    }
}

fn run_word(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the operand is live and uniquely owned; each word entry mutates a
    // fresh copy in place, and that copy is freed here.
    unsafe {
        let mut out = Vec::new();
        for w in [7 as c_ulong, 0] {
            let in_place: [(&str, WordOp); 3] = [
                ("add_word", BN_add_word),
                ("sub_word", BN_sub_word),
                ("mul_word", BN_mul_word),
            ];
            for (name, f) in in_place {
                let c = BN_new();
                assert!(!c.is_null());
                assert!(!BN_copy(c, ops[0]).is_null());
                let rc = f(c, w);
                out.push((format!("{name}({w})"), format!("{rc}:{}", hx(c))));
                BN_free(c);
            }
            let c = BN_new();
            assert!(!c.is_null());
            assert!(!BN_copy(c, ops[0]).is_null());
            let rem = BN_div_word(c, w);
            out.push((format!("div_word({w})"), format!("{rem}:{}", hx(c))));
            BN_free(c);
            out.push((format!("mod_word({w})"), BN_mod_word(ops[0], w).to_string()));
        }
        out
    }
}

fn run_shift(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the operand is live; each output is freed here.
    unsafe {
        let mut out = Vec::new();
        for n in [1, 3, 65] {
            let l = BN_new();
            let r = BN_new();
            let rl = BN_lshift(l, ops[0], n);
            let rr = BN_rshift(r, ops[0], n);
            out.push((format!("lshift({n})"), format!("{rl}:{}", hx(l))));
            out.push((format!("rshift({n})"), format!("{rr}:{}", hx(r))));
            BN_free(l);
            BN_free(r);
        }
        out
    }
}

fn run_mask(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the operand is live; each call runs on a fresh copy, freed here.
    unsafe {
        let mut out = Vec::new();
        for n in [0, 3, 64] {
            let c = BN_new();
            assert!(!c.is_null());
            assert!(!BN_copy(c, ops[0]).is_null());
            let rc = BN_mask_bits(c, n);
            out.push((format!("mask_bits({n})"), format!("{rc}:{}", hx(c))));
            BN_free(c);
        }
        out
    }
}

fn run_gcd(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; the output is freed here.
    unsafe {
        let r = BN_new();
        let rc = BN_gcd(r, ops[0], ops[1], null_ctx());
        let out = vec![
            ("gcd".to_string(), format!("{rc}:{}", hx(r))),
            (
                "kronecker".to_string(),
                BN_kronecker(ops[0], ops[1], null_ctx()).to_string(),
            ),
        ];
        BN_free(r);
        out
    }
}

// ---------------------------------------------------------------------------
// Division and reduction.
// ---------------------------------------------------------------------------

fn run_div(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; both outputs are freed here.
    unsafe {
        let q = BN_new();
        let r = BN_new();
        let rc = BN_div(q, r, ops[0], ops[1], null_ctx());
        let out = vec![("div".to_string(), format!("{rc}:q={}:r={}", hx(q), hx(r)))];
        BN_free(q);
        BN_free(r);
        out
    }
}

fn run_nnmod(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; the output is freed here.
    unsafe {
        let r = BN_new();
        let rc = BN_nnmod(r, ops[0], ops[1], null_ctx());
        let out = vec![("nnmod".to_string(), format!("{rc}:{}", hx(r)))];
        BN_free(r);
        out
    }
}

fn run_mod_bin(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; each output is freed here.
    unsafe {
        let mut out = Vec::new();
        let binary: [(&str, ModBinOp); 3] = [
            ("mod_add", BN_mod_add),
            ("mod_sub", BN_mod_sub),
            ("mod_mul", BN_mod_mul),
        ];
        for (name, f) in binary {
            let r = BN_new();
            let rc = f(r, ops[0], ops[1], ops[2], null_ctx());
            out.push((name.to_string(), format!("{rc}:{}", hx(r))));
            BN_free(r);
        }
        let r = BN_new();
        let rc = BN_mod_sqr(r, ops[0], ops[2], null_ctx());
        out.push(("mod_sqr".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        out
    }
}

fn run_mod_exp(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; the output is freed here.
    unsafe {
        let r = BN_new();
        let rc = BN_mod_exp(r, ops[0], ops[1], ops[2], null_ctx());
        let out = vec![("mod_exp".to_string(), format!("{rc}:{}", hx(r)))];
        BN_free(r);
        out
    }
}

fn run_mod_exp_simple(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; the output is freed here.
    unsafe {
        let r = BN_new();
        let rc = BN_mod_exp_simple(r, ops[0], ops[1], ops[2], null_ctx());
        let out = vec![("mod_exp_simple".to_string(), format!("{rc}:{}", hx(r)))];
        BN_free(r);
        out
    }
}

fn run_exp(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; the output is freed here.
    unsafe {
        let r = BN_new();
        let rc = BN_exp(r, ops[0], ops[1], null_ctx());
        let out = vec![("exp".to_string(), format!("{rc}:{}", hx(r)))];
        BN_free(r);
        out
    }
}

fn run_mod_lshift(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; each output is freed here.
    unsafe {
        let mut out = Vec::new();
        let r = BN_new();
        let rc = BN_mod_lshift1(r, ops[0], ops[1], null_ctx());
        out.push(("mod_lshift1".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let r = BN_new();
        let rc = BN_mod_lshift(r, ops[0], 5, ops[1], null_ctx());
        out.push(("mod_lshift(5)".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let r = BN_new();
        let rc = BN_mod_lshift1_quick(r, ops[0], ops[1]);
        out.push(("mod_lshift1_quick".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let r = BN_new();
        let rc = BN_mod_lshift_quick(r, ops[0], 3, ops[1]);
        out.push(("mod_lshift_quick(3)".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        out
    }
}

fn run_mod_quick(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live and inside the `_quick` domain (`a, b < m`,
    // `m > 2`); each output is freed here.
    unsafe {
        let mut out = Vec::new();
        let r = BN_new();
        let rc = BN_mod_add_quick(r, ops[0], ops[1], ops[2]);
        out.push(("mod_add_quick".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let r = BN_new();
        let rc = BN_mod_sub_quick(r, ops[0], ops[1], ops[2]);
        out.push(("mod_sub_quick".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        out
    }
}

fn run_mod_inverse(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; each returned object is freed here.
    unsafe {
        let mut out = Vec::new();
        let inv = BN_mod_inverse(null_out(), ops[0], ops[1], null_ctx());
        out.push(("mod_inverse".to_string(), hx(inv)));
        BN_free(inv);

        // The constant-time dispatch reads the flag, not the value.
        BN_set_flags(ops[0], BN_FLG_CONSTTIME);
        let inv = BN_mod_inverse(null_out(), ops[0], ops[1], null_ctx());
        out.push(("mod_inverse_consttime_flag".to_string(), hx(inv)));
        BN_free(inv);

        // The crate-internal strict constant-time entry.
        let inv = BN_mod_inverse_consttime(null_out(), ops[0], ops[1]);
        out.push(("mod_inverse_consttime".to_string(), hx(inv)));
        BN_free(inv);
        out
    }
}

fn run_mod_sqrt(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; the returned object is freed here.
    unsafe {
        let root = BN_mod_sqrt(null_out(), ops[0], ops[1], null_ctx());
        let out = vec![("mod_sqrt".to_string(), hx(root))];
        BN_free(root);
        out
    }
}

// ---------------------------------------------------------------------------
// Reciprocal family.
// ---------------------------------------------------------------------------

fn run_reciprocal(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the modulus is live; the output is freed here.
    unsafe {
        let r = BN_new();
        let rc = BN_reciprocal(r, ops[0], 128, null_ctx());
        let out = vec![("reciprocal".to_string(), format!("{rc}:{}", hx(r)))];
        BN_free(r);
        out
    }
}

fn run_div_recp(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: both operands are live; the context and outputs are freed here.
    unsafe {
        let recp = BN_RECP_CTX_new();
        let set = BN_RECP_CTX_set(recp, ops[0], null_ctx());
        let q = BN_new();
        let r = BN_new();
        let rc = BN_div_recp(q, r, ops[1], recp, null_ctx());
        let out = vec![(
            "div_recp".to_string(),
            format!("set={set}:{rc}:q={}:r={}", hx(q), hx(r)),
        )];
        BN_RECP_CTX_free(recp);
        BN_free(q);
        BN_free(r);
        out
    }
}

fn run_mod_mul_reciprocal(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the three operands are live; the context and output are freed here.
    unsafe {
        let recp = BN_RECP_CTX_new();
        let set = BN_RECP_CTX_set(recp, ops[0], null_ctx());
        let r = BN_new();
        let rc = BN_mod_mul_reciprocal(r, ops[1], ops[2], recp, null_ctx());
        let out = vec![(
            "mod_mul_reciprocal".to_string(),
            format!("set={set}:{rc}:{}", hx(r)),
        )];
        BN_RECP_CTX_free(recp);
        BN_free(r);
        out
    }
}

fn run_mod_exp_recp(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the three operands are live; the zero-exponent operand and each
    // output are freed here.
    unsafe {
        let zero = new_owned(Vec::new(), 0);
        let mut out = Vec::new();
        for (name, e) in [("mod_exp_recp", ops[1]), ("mod_exp_recp_exp0", zero)] {
            let r = BN_new();
            let rc = BN_mod_exp_recp(r, ops[0], e, ops[2], null_ctx());
            out.push((name.to_string(), format!("{rc}:{}", hx(r))));
            BN_free(r);
        }
        BN_free(zero);
        out
    }
}

// ---------------------------------------------------------------------------
// Montgomery interfaces.
// ---------------------------------------------------------------------------

fn run_mont(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the modulus and operands are live; every context and output is
    // freed here.
    unsafe {
        let mut out = Vec::new();
        let mont = BN_MONT_CTX_new();
        let set = BN_MONT_CTX_set(mont, ops[0], null_ctx());
        let copy = BN_MONT_CTX_new();
        let copied = BN_MONT_CTX_copy(copy, mont);
        let to = BN_new();
        let rc_to = BN_to_montgomery(to, ops[1], mont, null_ctx());
        out.push((
            "to_montgomery".to_string(),
            format!("set={set}:{rc_to}:{}", hx(to)),
        ));
        let to_copy = BN_new();
        let rc_copy = BN_to_montgomery(to_copy, ops[1], copy, null_ctx());
        out.push((
            "to_montgomery_copy".to_string(),
            format!("copied={}:{rc_copy}:{}", !copied.is_null(), hx(to_copy)),
        ));
        let from = BN_new();
        let rc_from = BN_from_montgomery(from, ops[1], mont, null_ctx());
        out.push((
            "from_montgomery".to_string(),
            format!("{rc_from}:{}", hx(from)),
        ));
        let mul = BN_new();
        let rc_mul = BN_mod_mul_montgomery(mul, ops[1], ops[2], mont, null_ctx());
        out.push((
            "mod_mul_montgomery".to_string(),
            format!("{rc_mul}:{}", hx(mul)),
        ));
        BN_free(to);
        BN_free(to_copy);
        BN_free(from);
        BN_free(mul);
        BN_MONT_CTX_free(copy);
        BN_MONT_CTX_free(mont);
        out
    }
}

// ---------------------------------------------------------------------------
// NIST reduction specialisations.
// ---------------------------------------------------------------------------

fn run_nist(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the dividend is live; every output is freed here.
    unsafe {
        let reduced = new_owned(vec![0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321, 1], 0);
        let reducers: [(&str, NistFn); 5] = [
            ("nist_192", BN_nist_mod_192),
            ("nist_224", BN_nist_mod_224),
            ("nist_256", BN_nist_mod_256),
            ("nist_384", BN_nist_mod_384),
            ("nist_521", BN_nist_mod_521),
        ];
        let mut out = Vec::new();
        for (name, f) in reducers {
            let r = BN_new();
            let rc = f(r, ops[0], core::ptr::null(), null_ctx());
            out.push((name.to_string(), format!("{rc}:{}", hx(r))));
            BN_free(r);
        }
        let selected = BN_nist_mod_func(ops[0]);
        let sel = match selected {
            None => "none".to_string(),
            Some(f) => {
                let r = BN_new();
                let rc = f(r, reduced, core::ptr::null(), null_ctx());
                let s = format!("{rc}:{}", hx(r));
                BN_free(r);
                s
            }
        };
        out.push(("nist_mod_func".to_string(), sel));
        BN_free(reduced);
        out
    }
}

// ---------------------------------------------------------------------------
// Primality.
// ---------------------------------------------------------------------------

fn run_primality_prime(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the candidate and the context are live; both are freed here. The
    // values are primes, so every entry's verdict is base-independent.
    unsafe {
        let ctx = BN_CTX_new();
        let mut status: c_int = -1;
        let mr =
            ossl_bn_miller_rabin_is_prime(ops[0], 1, ctx, core::ptr::null_mut(), 0, &mut status);
        let out = vec![
            (
                "check_prime".to_string(),
                BN_check_prime(ops[0], ctx, core::ptr::null_mut()).to_string(),
            ),
            (
                "is_prime_ex".to_string(),
                BN_is_prime_ex(ops[0], 8, ctx, core::ptr::null_mut()).to_string(),
            ),
            (
                "is_prime_fasttest_ex".to_string(),
                BN_is_prime_fasttest_ex(ops[0], 8, ctx, 1, core::ptr::null_mut()).to_string(),
            ),
            (
                "is_prime".to_string(),
                BN_is_prime(ops[0], 8, None, ctx, core::ptr::null_mut()).to_string(),
            ),
            (
                "is_prime_fasttest".to_string(),
                BN_is_prime_fasttest(ops[0], 8, None, ctx, core::ptr::null_mut(), 1).to_string(),
            ),
            ("miller_rabin".to_string(), format!("{mr}:{status}")),
        ];
        BN_CTX_free(ctx);
        out
    }
}

fn run_primality_composite(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the candidate and the context are live; both are freed here. Only
    // the trial-division entries run, so a small factor makes the verdict
    // deterministic; the Miller–Rabin-only entries are exercised on primes.
    unsafe {
        let ctx = BN_CTX_new();
        let out = vec![
            (
                "check_prime".to_string(),
                BN_check_prime(ops[0], ctx, core::ptr::null_mut()).to_string(),
            ),
            (
                "is_prime_fasttest_ex".to_string(),
                BN_is_prime_fasttest_ex(ops[0], 8, ctx, 1, core::ptr::null_mut()).to_string(),
            ),
            (
                "is_prime_fasttest".to_string(),
                BN_is_prime_fasttest(ops[0], 8, None, ctx, core::ptr::null_mut(), 1).to_string(),
            ),
        ];
        BN_CTX_free(ctx);
        out
    }
}

// ---------------------------------------------------------------------------
// GF(2^m).
// ---------------------------------------------------------------------------

const GF2M_FIELD: [Limb; 1] = [0x11b]; // x^8 + x^4 + x^3 + x + 1, irreducible
const GF2M_FIELD_ODD_DEGREE: [Limb; 1] = [0xb]; // x^3 + x + 1, irreducible, odd degree
const GF2M_A: [Limb; 1] = [0x5a];
const GF2M_B: [Limb; 1] = [0x3c];
const GF2M_EXP: [Limb; 1] = [3];

fn run_gf2m_arith(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; every output and the context are freed here.
    unsafe {
        let ctx = BN_CTX_new();
        let mut out = Vec::new();
        let r = BN_new();
        let rc = BN_GF2m_add(r, ops[0], ops[1]);
        out.push(("gf2m_add".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let r = BN_new();
        let rc = BN_GF2m_mod(r, ops[0], ops[2]);
        out.push(("gf2m_mod".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let r = BN_new();
        let rc = BN_GF2m_mod_mul(r, ops[0], ops[1], ops[2], ctx);
        out.push(("gf2m_mod_mul".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let r = BN_new();
        let rc = BN_GF2m_mod_sqr(r, ops[0], ops[2], ctx);
        out.push(("gf2m_mod_sqr".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let r = BN_new();
        let rc = BN_GF2m_mod_exp(r, ops[0], ops[3], ops[2], ctx);
        out.push(("gf2m_mod_exp".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        BN_CTX_free(ctx);
        out
    }
}

fn run_gf2m_inv(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; the outputs and context are freed here. The
    // blinding draw is deterministic in value: a field inverse is unique.
    unsafe {
        let ctx = BN_CTX_new();
        let inv = BN_new();
        let rc_inv = BN_GF2m_mod_inv(inv, ops[0], ops[1], ctx);
        let div = BN_new();
        let rc_div = BN_GF2m_mod_div(div, ops[2], ops[0], ops[1], ctx);
        let out = vec![
            ("gf2m_mod_inv".to_string(), format!("{rc_inv}:{}", hx(inv))),
            ("gf2m_mod_div".to_string(), format!("{rc_div}:{}", hx(div))),
        ];
        BN_free(inv);
        BN_free(div);
        BN_CTX_free(ctx);
        out
    }
}

fn run_gf2m_sqrt(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: operands are live; outputs and the context are freed here.
    unsafe {
        let ctx = BN_CTX_new();
        let root = BN_new();
        let rc_sqrt = BN_GF2m_mod_sqrt(root, ops[0], ops[1], ctx);
        let z = BN_new();
        let rc_quad = BN_GF2m_mod_solve_quad(z, ops[0], ops[2], ctx);
        let out = vec![
            (
                "gf2m_mod_sqrt".to_string(),
                format!("{rc_sqrt}:{}", hx(root)),
            ),
            (
                "gf2m_mod_solve_quad".to_string(),
                format!("{rc_quad}:{}", hx(z)),
            ),
        ];
        BN_free(root);
        BN_free(z);
        BN_CTX_free(ctx);
        out
    }
}

fn run_gf2m_arr(ops: &mut [*mut BigNum]) -> Transcript {
    // SAFETY: the operand is live; the exponent array is a local buffer and the
    // output is freed here.
    unsafe {
        let field: [c_int; 4] = [8, 4, 3, 0];
        let mut out = Vec::new();
        let r = BN_new();
        let rc = BN_GF2m_mod_arr(r, ops[0], field.as_ptr());
        out.push(("gf2m_mod_arr".to_string(), format!("{rc}:{}", hx(r))));
        BN_free(r);
        let mut arr = [0 as c_int; 16];
        let n = BN_GF2m_poly2arr(ops[0], arr.as_mut_ptr(), arr.len() as c_int);
        out.push(("gf2m_poly2arr".to_string(), format!("{n}:{arr:?}")));
        out
    }
}

// ---------------------------------------------------------------------------
// The court.
// ---------------------------------------------------------------------------

fn run_core(failures: &mut Vec<String>) {
    let a4 = DIVIDEND.to_vec();
    let odd2 = ODD2.to_vec();
    let three = THREE_LIMB.to_vec();
    let zero = ZERO.to_vec();
    let one = ONE.to_vec();
    let nine = NINE.to_vec();

    check(
        "add/add",
        &[a4.clone(), odd2.clone()],
        &mut run_add,
        failures,
    );
    check(
        "add/large",
        &[a4.clone(), three.clone()],
        &mut run_add,
        failures,
    );
    check(
        "sub/sub",
        &[a4.clone(), odd2.clone()],
        &mut run_sub,
        failures,
    );
    check(
        "mul/mul",
        &[a4.clone(), odd2.clone()],
        &mut run_mul,
        failures,
    );
    check(
        "word/word",
        std::slice::from_ref(&a4),
        &mut run_word,
        failures,
    );
    check(
        "word/one",
        std::slice::from_ref(&one),
        &mut run_word,
        failures,
    );
    check(
        "word/zero",
        std::slice::from_ref(&zero),
        &mut run_word,
        failures,
    );
    check(
        "shift/three",
        std::slice::from_ref(&three),
        &mut run_shift,
        failures,
    );
    check(
        "shift/one",
        std::slice::from_ref(&one),
        &mut run_shift,
        failures,
    );
    check(
        "mask/three",
        std::slice::from_ref(&three),
        &mut run_mask,
        failures,
    );
    check(
        "mask/zero",
        std::slice::from_ref(&zero),
        &mut run_mask,
        failures,
    );
    check(
        "gcd/gcd",
        &[a4.clone(), odd2.clone()],
        &mut run_gcd,
        failures,
    );
    // The b == 0 and a == 0 arms of `BN_kronecker`.
    check(
        "gcd/kron_zero_b",
        &[one.clone(), zero.clone()],
        &mut run_gcd,
        failures,
    );
    check(
        "gcd/kron_zero_a",
        &[zero.clone(), nine],
        &mut run_gcd,
        failures,
    );
    check("gcd/kron_odd", &[three, odd2], &mut run_gcd, failures);
}

fn run_division(failures: &mut Vec<String>) {
    let a4 = DIVIDEND.to_vec();
    let odd2 = ODD2.to_vec();
    let seven = SEVEN.to_vec();
    let zero = ZERO.to_vec();
    let two = TWO.to_vec();

    check(
        "div/multi_divisor",
        &[a4.clone(), odd2.clone()],
        &mut run_div,
        failures,
    );
    check(
        "div/small_divisor",
        &[a4.clone(), seven.clone()],
        &mut run_div,
        failures,
    );
    check(
        "div/zero_divisor",
        &[a4.clone(), zero.clone()],
        &mut run_div,
        failures,
    );
    check(
        "div/zero_dividend",
        &[zero.clone(), odd2.clone()],
        &mut run_div,
        failures,
    );
    check(
        "div/divisor_gt_dividend",
        &[seven.clone(), odd2.clone()],
        &mut run_div,
        failures,
    );
    check(
        "nnmod/multi",
        &[a4.clone(), odd2.clone()],
        &mut run_nnmod,
        failures,
    );
    check(
        "nnmod/zero_modulus",
        &[a4.clone(), zero.clone()],
        &mut run_nnmod,
        failures,
    );
    check(
        "nnmod/one_modulus",
        &[a4.clone(), ONE.to_vec()],
        &mut run_nnmod,
        failures,
    );
    check(
        "mod_bin/multi",
        &[a4.clone(), seven.clone(), odd2.clone()],
        &mut run_mod_bin,
        failures,
    );
    check(
        "mod_exp/multi",
        &[a4.clone(), SEVEN.to_vec(), odd2.clone()],
        &mut run_mod_exp,
        failures,
    );
    check(
        "mod_exp/exp0",
        &[a4.clone(), zero.clone(), odd2.clone()],
        &mut run_mod_exp,
        failures,
    );
    check(
        "mod_exp/one_modulus",
        &[a4.clone(), seven.clone(), ONE.to_vec()],
        &mut run_mod_exp,
        failures,
    );
    check(
        "mod_exp_simple/multi",
        &[a4.clone(), SEVEN.to_vec(), odd2.clone()],
        &mut run_mod_exp_simple,
        failures,
    );
    check(
        "exp/exp",
        &[seven.clone(), SEVEN.to_vec()],
        &mut run_exp,
        failures,
    );
    check(
        "mod_lshift/multi",
        &[seven.clone(), odd2.clone()],
        &mut run_mod_lshift,
        failures,
    );
    // `a, b < m` and `m > 2`.
    check(
        "mod_quick/multi",
        &[two.clone(), ONE.to_vec(), odd2.clone()],
        &mut run_mod_quick,
        failures,
    );
    check(
        "mod_inverse/invertible",
        &[seven.clone(), odd2.clone()],
        &mut run_mod_inverse,
        failures,
    );
    check(
        "mod_inverse/non_coprime",
        &[odd2.clone(), odd2.clone()],
        &mut run_mod_inverse,
        failures,
    );
    check(
        "mod_inverse/zero_modulus",
        &[seven.clone(), zero.clone()],
        &mut run_mod_inverse,
        failures,
    );
    check(
        "mod_inverse/even_modulus",
        &[seven.clone(), [8 as Limb].to_vec()],
        &mut run_mod_inverse,
        failures,
    );
    check(
        "mod_sqrt/mod7",
        &[TWO.to_vec(), seven.clone()],
        &mut run_mod_sqrt,
        failures,
    );
    check(
        "mod_sqrt/mod5",
        &[[4 as Limb].to_vec(), [5 as Limb].to_vec()],
        &mut run_mod_sqrt,
        failures,
    );
    check(
        "mod_sqrt/even_two",
        &[[1 as Limb].to_vec(), [2 as Limb].to_vec()],
        &mut run_mod_sqrt,
        failures,
    );
    check(
        "mod_sqrt/non_residue",
        &[[3 as Limb].to_vec(), seven],
        &mut run_mod_sqrt,
        failures,
    );
}

fn run_reciprocal_cases(failures: &mut Vec<String>) {
    let a4 = DIVIDEND.to_vec();
    let odd2 = ODD2.to_vec();
    let seven = SEVEN.to_vec();
    let zero = ZERO.to_vec();

    check(
        "reciprocal/odd2",
        std::slice::from_ref(&odd2),
        &mut run_reciprocal,
        failures,
    );
    check(
        "reciprocal/seven",
        std::slice::from_ref(&seven),
        &mut run_reciprocal,
        failures,
    );
    check(
        "reciprocal/zero",
        std::slice::from_ref(&zero),
        &mut run_reciprocal,
        failures,
    );
    check(
        "div_recp/multi",
        &[odd2.clone(), a4.clone()],
        &mut run_div_recp,
        failures,
    );
    check(
        "div_recp/zero_divisor",
        &[zero.clone(), a4.clone()],
        &mut run_div_recp,
        failures,
    );
    check(
        "mod_mul_reciprocal/multi",
        &[odd2.clone(), a4.clone(), seven.clone()],
        &mut run_mod_mul_reciprocal,
        failures,
    );
    // The zero-exponent rule is checked before the modulus in this entry.
    check(
        "mod_exp_recp/multi",
        &[a4.clone(), seven.clone(), odd2.clone()],
        &mut run_mod_exp_recp,
        failures,
    );
    check(
        "mod_exp_recp/one_modulus",
        &[a4, seven, ONE.to_vec()],
        &mut run_mod_exp_recp,
        failures,
    );
}

fn run_mont_cases(failures: &mut Vec<String>) {
    let odd2 = ODD2.to_vec();
    // Two operands below the modulus; the representation question is independent
    // of which reduction kernel a prepared domain would admit.
    let a = [0x1111_2222_3333_4444 as Limb, 0x0000_0000_0000_0001].to_vec();
    let b = [0x0123_4567_89ab_cdef as Limb, 0x0000_0000_0000_0002].to_vec();
    let zero = ZERO.to_vec();

    check(
        "mont/multi",
        &[odd2.clone(), a.clone(), b.clone()],
        &mut run_mont,
        failures,
    );
    check(
        "mont/zero_modulus",
        &[zero.clone(), a.clone(), b],
        &mut run_mont,
        failures,
    );
}

fn run_nist_cases(failures: &mut Vec<String>) {
    let a = DIVIDEND.to_vec();
    let big = [
        0x0123_4567_89ab_cdef as Limb,
        0x1111_2222_3333_4444,
        0x5555_6666_7777_8888,
        0x9999_aaaa_bbbb_cccc,
        0xdddd_eeee_ffff_0000,
    ]
    .to_vec();
    check("nist/dividend", &[a], &mut run_nist, failures);
    check("nist/big_dividend", &[big], &mut run_nist, failures);
    // `BN_nist_mod_func` selects by value, so a padded copy of a NIST prime must
    // select the same reducer.
    // SAFETY: the getter takes no pointers and returns a live static object;
    // `as_ref` requires exactly that.
    let p256_val = unsafe {
        let p256 = BN_get0_nist_prime_256();
        as_ref(p256).map(|b| b.d.clone()).unwrap_or_default()
    };
    check("nist/mod_func_p256", &[p256_val], &mut run_nist, failures);
}

fn run_primality_cases(failures: &mut Vec<String>) {
    for (name, v) in [
        ("prime_3", vec![3 as Limb]),
        ("prime_5", vec![5 as Limb]),
        ("prime_7", vec![7 as Limb]),
        ("prime_11", vec![11 as Limb]),
        ("prime_13", vec![13 as Limb]),
        ("prime_65537", vec![65537 as Limb]),
        // 2^127 - 1, a Mersenne prime spanning two limbs.
        ("prime_mersenne_127", vec![u64::MAX, 0x7fff_ffff_ffff_ffff]),
    ] {
        check(
            &format!("primality/{name}"),
            &[v],
            &mut run_primality_prime,
            failures,
        );
    }
    for (name, v) in [
        ("composite_9", vec![9 as Limb]),
        ("composite_15", vec![15 as Limb]),
        ("composite_25", vec![25 as Limb]),
        ("composite_49", vec![49 as Limb]),
        ("composite_91", vec![91 as Limb]),
        // 3 * (2^64 + 1): the trial division by three is deterministic.
        ("composite_two_limb", vec![3 as Limb, 3]),
    ] {
        check(
            &format!("primality/{name}"),
            &[v],
            &mut run_primality_composite,
            failures,
        );
    }
}

fn run_gf2m_cases(failures: &mut Vec<String>) {
    let field = GF2M_FIELD.to_vec();
    let odd_field = GF2M_FIELD_ODD_DEGREE.to_vec();
    let a = GF2M_A.to_vec();
    let b = GF2M_B.to_vec();
    let e = GF2M_EXP.to_vec();
    let zero = ZERO.to_vec();

    check(
        "gf2m/arith",
        &[a.clone(), b.clone(), field.clone(), e.clone()],
        &mut run_gf2m_arith,
        failures,
    );
    check(
        "gf2m/arith_zero",
        &[zero.clone(), b.clone(), field.clone(), e.clone()],
        &mut run_gf2m_arith,
        failures,
    );
    check(
        "gf2m/inv",
        &[a.clone(), field.clone(), b.clone()],
        &mut run_gf2m_inv,
        failures,
    );
    check(
        "gf2m/sqrt",
        &[a.clone(), field.clone(), odd_field.clone()],
        &mut run_gf2m_sqrt,
        failures,
    );
    check("gf2m/arr", &[a], &mut run_gf2m_arr, failures);
}

/// The permanent representation-invariance court.
///
/// Mutation sensitivity:
///
/// * The division entries fail if `divide_fallible` uses `b.len()` instead of
///   `limbs::significant_len(b)` for the divisor (a padded divisor then reaches
///   the overflowing `shift == 64` and the `a.len() - n` underflow); this was
///   demonstrated during the value-based repair.
/// * The `BN_kronecker` `a == 0` entry fails if `BN_kronecker` keys its
///   "same value" tests on `len()` instead of the value: a padded zero reaches
///   the `rem` call with an empty divisor and is reported as an error.
/// * The `BN_mod_exp_recp` zero-exponent entry fails if the `|m| == 1` test uses
///   `md.len() == 1 && md[0] == 1` rather than `limbs::is_word(md, 1)`.
/// * The Montgomery entries fail if `mont_set` derives `R` from the stored limb
///   count instead of the value's significant length.
#[test]
fn fixed_width_operands_agree_across_the_extended_public_surface() {
    let mut failures: Vec<String> = Vec::new();
    run_core(&mut failures);
    run_division(&mut failures);
    run_reciprocal_cases(&mut failures);
    run_mont_cases(&mut failures);
    run_nist_cases(&mut failures);
    run_primality_cases(&mut failures);
    run_gf2m_cases(&mut failures);
    assert!(
        failures.is_empty(),
        "representation-invariance disagreements ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// `BN_mod_exp`'s core is driven by the value, so a padded exponent and a padded
/// base and modulus must agree with their normalised forms.
#[test]
fn mod_exp_core_is_value_based_for_every_operand_position() {
    let base = DIVIDEND.to_vec();
    let exponent = SEVEN.to_vec();
    let modulus = ODD2.to_vec();
    let want = mod_exp_core(&base, &exponent, &modulus);
    let padded = |v: &[Limb]| {
        let mut p = v.to_vec();
        p.resize(v.len().max(4) + 1, 0);
        p
    };
    assert_eq!(mod_exp_core(&padded(&base), &exponent, &modulus), want);
    assert_eq!(mod_exp_core(&base, &padded(&exponent), &modulus), want);
    assert_eq!(mod_exp_core(&base, &exponent, &padded(&modulus)), want);
    assert!(
        mod_exp_core(&padded(&base), &padded(&exponent), &padded(&modulus)) == want,
        "all three positions padded must still agree"
    );
}
