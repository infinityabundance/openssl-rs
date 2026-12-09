//! Phase 8 — `crypto/dsa/dsa_ossl.c`: the OpenSSL `DSA_METHOD`, signing, verification and the
//! two lifecycle callbacks.
//!
//! Nine definitions in authority order: the `openssl_dsa_meth` table (`:53-67`), the default-method
//! family [`DSA_set_default_method`]/[`DSA_get_default_method`]/[`DSA_OpenSSL`] (`:69-86`), the
//! internal [`ossl_dsa_do_sign_int`] (`:88-200`), the three static sign entry points
//! `dsa_do_sign`/`dsa_sign_setup_no_digest`/`dsa_sign_setup` (`:202-353`), the static
//! `dsa_do_verify` (`:355-457`), the two lifecycle callbacks `dsa_init`/`dsa_finish` (`:459-471`)
//! and `dsa_mod_inverse_fermat` (`:473-500`).
//!
//! ## Why the table and the object land together
//!
//! `dsa_new_intern` (`crypto/dsa/dsa_lib.c:153`) reads `DSA_get_default_method()`, whose
//! `default_DSA_method` is `&openssl_dsa_meth` — the static in this file. So the object cannot be
//! built before the table exists and the table cannot be built before its five member functions'
//! addresses do. That is the cycle D329 measured for DH and D331 closed; this slice closes it for
//! DSA, which is why [`crate::dsa::object`] and this module landed together.
//!
//! ## The nonce draws, and the third one this crate cannot make
//!
//! `dsa_sign_setup` draws `k` on one of three arms:
//!
//! * **no digest** (`DSA_sign_setup`, the method table's own `dsa_sign_setup` member): a private
//!   draw in `[0, q)` with the constant-time flag set — `ossl_bn_priv_rand_range_fixed_top`,
//!   which D314 deferred and this slice lands in [`crate::bn::rand`];
//! * **a digest and `nonce_type != 1`** (`DSA_do_sign`, `DSA_sign`): SHA-512 over the padded
//!   private key, the digest and a fresh random draw — `ossl_bn_gen_dsa_nonce_fixed_top`, landed
//!   beside it;
//! * **a digest and `nonce_type == 1`**: `ossl_gen_deterministic_nonce_rfc6979`
//!   (`crypto/deterministic_nonce.c:181`), the RFC 6979 deterministic nonce.
//!
//! The third is **recorded as a reduction rather than transcribed**, and the argument is that its
//! reachable answer is the same either way: that function's first act is
//! `EVP_KDF_fetch(libctx, "HMAC-DRBG-KDF", propq)` (`crypto/deterministic_nonce.c:140`) and its
//! `kdf_setup` returns NULL when the fetch does, which makes the arm fail through the same `goto
//! err`. `forensics/atlas/provider-algorithms.json` records the default provider's
//! `HMAC-DRBG-KDF` row as `implementation_state: "unimplemented"`, and `crypto/deterministic_nonce.c`
//! itself is a unit with **no crate module and no plan row**, so the function cannot be called at
//! all. Its only authority caller that passes `nonce_type == 1` is `crypto/dsa/dsa_pmeth.c`, which
//! is slice E. The arm is therefore written as the refusal it is, with this paragraph as the
//! record — and what unblocks it is the `OSSL_OP_KDF` rows, not this stratum's work.
//!
//! ## The `-1`/`0`/`1` asymmetry, and the one shared `err:` label
//!
//! `dsa_do_verify` answers **-1** for a missing parameter, a `q` that is not 160/224/256 bits, a
//! modulus past `OPENSSL_DSA_MAX_MODULUS_BITS` and any internal failure, **0** for a signature
//! whose `r` or `s` is zero, negative or not below `q`, and **1** for a signature that verifies.
//! `dsa_sign_setup` answers 0 on every arm. `ossl_dsa_do_sign_int` raises its **reason code** from
//! one shared `err:` label with the default `ERR_R_BN_LIB`, so a caller sees one queue record for
//! a missing private key and one for a missing parameter, and the generated site
//! `err_sites::DSA_OSS_195` is the authority's only **dynamic-reason** site in this stratum —
//! which is why the transcription routes it through `raise_site_dynamic`.
//!
//! ## The modular add is a constant pattern
//!
//! The blinded sum uses `bn::arith::mod_add_reduced_ct_fixed`, the crate's transcription of the
//! authority's masked fixed-top add, rather than the generic `BN_mod_add_quick`, whose
//! `limbs::cmp` branches on the (secret-derived) sum. The five mod-`q` products of the signing
//! equation are fixed-width Montgomery multiplications in a domain prepared once per signing
//! operation (`bn::mont::to_montgomery_fixed_width`/`mod_mul_montgomery_fixed_width`), which is
//! the same division-free route ECDSA's signing equation takes. The conversion reduces an
//! the operand that may exceed `q` (the digest `m`, an unvalidated private key) inside `R^2 mod q`,
//! so `BN_nnmod` -> `limbs::rem_fallible` is no longer on those products' path. The remaining
//! `dsa_sign_setup` reduction `r = (g^k mod p) mod q` is now division-free too: the public order
//! `q` prepares a fixed-width Barrett domain (`bn::barrett`) once per setup and `reduce_wide`
//! walks the `p`-width residue in `q`-sized windows, using only multiplication, shifts and a
//! fixed number of masked conditional subtractions. `div_rem_ct_fallible` was measured at a 2.7x
//! signing cost and remains deliberately unwired from `BN_nnmod`; Barrett is the cheaper route.
//! A refused Barrett allocation falls back to the authority's `BN_div` (an allocation failure is
//! not a value-dependent decision). The domain preparation reads only the public order `q`, and
//! any order that cannot carry a Montgomery domain (even/zero — not a DSA group) or a negative
//! private key keeps the authority's `BN_mod_mul` sequence, so compatibility is preserved for
//! every accepted input.
//!
//! ## The blinding, and why its observables are properties rather than values
//!
//! The second half of the signature is computed as `s = blind⁻¹ · k⁻¹ · (blind·m + blind·r·x) mod
//! q` rather than the naive `k⁻¹(m + rx)`, so that the multiply by the private key is not directly
//! observable in `s`. Nothing about that is visible in a transcript except that the answer
//! verifies — which is the point, and `RT-DSA` observes the blinded and unblinded spellings as one
//! verdict rather than as two values.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_uchar, c_uint, c_ulong, c_void};
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::bn::arith::{
    add_fixed_width, bn_mod_inverse_fixed_width, mod_add_reduced_ct_fixed, BN_div, BN_mod_inverse,
    BN_mod_mul, BN_sub,
};
use crate::bn::barrett::BarrettCtx;
use crate::bn::bignum::{
    as_mut, as_ref, bn_get_top, bn_wexpand, copy_magnitude_fixed_width, magnitude,
    ossl_bn_is_word_fixed_top, store_consttime, store_consttime_fixed,
    store_consttime_fixed_secret, zero_extend_storage, BN_bin2bn, BN_clear_free, BN_consttime_swap,
    BN_free, BN_is_bit_set, BN_is_negative, BN_is_odd, BN_is_zero, BN_new, BN_num_bits,
    BN_set_flags, BN_set_word, BigNum, BN_FLG_CONSTTIME,
};
use crate::bn::ctx::{BN_CTX_end, BN_CTX_free, BN_CTX_get, BN_CTX_new_ex, BN_CTX_start, BnCtx};
use crate::bn::mont::{
    bn_mod_exp_mont_fixed_top, bn_mod_exp_mont_public_exponent, mod_mul_montgomery_fixed_width,
    to_montgomery_fixed_width, BN_MONT_CTX_free, BN_MONT_CTX_new, BN_MONT_CTX_set,
    BN_MONT_CTX_set_locked, BN_mod_exp2_mont, MontCtx,
};
use crate::bn::rand::{
    ossl_bn_gen_dsa_nonce_fixed_top, ossl_bn_priv_rand_range_fixed_top, BN_priv_rand_ex,
    BN_RAND_BOTTOM_ANY, BN_RAND_TOP_ANY,
};
use crate::runtime::bio::ERR_RFLAG_COMMON;
use crate::runtime::err::err_reasons;
use crate::runtime::err::err_sites;
use crate::runtime::err::{
    raise_site, raise_site_dynamic, ERR_clear_last_mark, ERR_pop, ERR_pop_to_mark, ERR_set_mark,
};

use super::{
    Dsa, DsaDoSignFn, DsaDoVerifyFn, DsaLifecycleFn, DsaMethod, DsaSig, DsaSignSetupFn,
    DSA_FLAG_CACHE_MONT_P, DSA_FLAG_FIPS_METHOD, MAX_DSA_SIGN_RETRIES, MIN_DSA_SIGN_QBITS,
    OPENSSL_DSA_MAX_MODULUS_BITS,
};

/// `ERR_R_BN_LIB` — `include/openssl/err.h:317`: `(ERR_LIB_BN /* 3 */ | ERR_RFLAG_COMMON)`.
///
/// The default reason `ossl_dsa_do_sign_int`'s `err:` label raises, and the only `ERR_R_*` code
/// this unit names. The crate's home for the `ERR_R_*` family is `src/runtime/bio/mod.rs`, which
/// defines the flag and the codes it needed and not this one; it is named here with its coordinate
/// rather than added there, because a constant with one reader belongs beside it.
const ERR_R_BN_LIB: c_int = 3 /* ERR_LIB_BN */ | ERR_RFLAG_COMMON;

/// `static DSA_METHOD openssl_dsa_meth` — `dsa_ossl.c:53-67`.
///
/// Twelve members, five of them real: `dsa_do_sign`, `dsa_sign_setup`, `dsa_do_verify`, `dsa_init`
/// and `dsa_finish`. The other five are **NULL in the authority's own initialiser** — `dsa_mod_exp`
/// and `bn_mod_exp` (the header marks `bn_mod_exp` "Can be null"), `app_data`, `dsa_paramgen` and
/// `dsa_keygen`. The last two are load-bearing rather than incidental: their NULL is what makes
/// `DSA_generate_parameters_ex` and `DSA_generate_key` fall through to `dsa_gen.c`'s and
/// `dsa_key.c`'s own bodies instead of dispatching. `flags` is the word `DSA_FLAG_FIPS_METHOD`
/// (`0x0400`), which `dsa_new_intern` then masks with `~DSA_FLAG_NON_FIPS_ALLOW` — the same bit —
/// so a fresh object's flag word carries only `dsa_init`'s `DSA_FLAG_CACHE_MONT_P`.
///
/// The address is contract in three places: [`DSA_get_default_method`] answers it, [`DSA_OpenSSL`]
/// answers it, and `DEFAULT_DSA_METHOD` is initialised with it.
struct StaticDsaMethod(core::cell::UnsafeCell<DsaMethod>);

// SAFETY: the inner value is fully initialised at compile time and is never written. Every consumer
// reads one field or takes the address; no `&mut` is ever created.
unsafe impl Sync for StaticDsaMethod {}

static DSA_OSSL: StaticDsaMethod = StaticDsaMethod(core::cell::UnsafeCell::new(DsaMethod {
    name: c"OpenSSL DSA method".as_ptr().cast_mut(),
    dsa_do_sign: Some(dsa_do_sign as DsaDoSignFn),
    dsa_sign_setup: Some(dsa_sign_setup_no_digest as DsaSignSetupFn),
    dsa_do_verify: Some(dsa_do_verify as DsaDoVerifyFn),
    dsa_mod_exp: None,
    bn_mod_exp: None,
    init: Some(dsa_init as DsaLifecycleFn),
    finish: Some(dsa_finish as DsaLifecycleFn),
    flags: DSA_FLAG_FIPS_METHOD,
    app_data: ptr::null_mut(),
    dsa_paramgen: None,
    dsa_keygen: None,
}));

/// The stable address of the authority's `openssl_dsa_meth` object, for the two accessors and for
/// `DEFAULT_DSA_METHOD`'s initialiser.
const fn dsa_ossl() -> *const DsaMethod {
    DSA_OSSL.0.get()
}

/// `static const DSA_METHOD *default_DSA_method = &openssl_dsa_meth` — `dsa_ossl.c:69`.
///
/// Modelled as an [`AtomicPtr`] rather than a `static mut`, exactly as `src/dh/key.rs` models
/// `default_DH_method` and `src/rsa/ossl.rs` models `default_RSA_meth`: the authority's write is
/// unsynchronised, and the crate's option for a process-wide pointer a caller may replace is the
/// atomic. Every access is `Relaxed`, because the authority has no fence.
static DEFAULT_DSA_METHOD: AtomicPtr<DsaMethod> = AtomicPtr::new(dsa_ossl() as *mut DsaMethod);

/// `void DSA_set_default_method(const DSA_METHOD *meth)` — `dsa_ossl.c:71-74`.
///
/// A pointer store and nothing else: no reference is taken, no old table is released, and NULL is
/// an accepted value that [`DSA_get_default_method`] then answers.
///
/// # Safety
///
/// `meth` is NULL or a live table that outlives its installation.
#[no_mangle]
pub unsafe extern "C" fn DSA_set_default_method(meth: *const DsaMethod) {
    DEFAULT_DSA_METHOD.store(meth.cast_mut(), Ordering::Relaxed);
}

/// `const DSA_METHOD *DSA_get_default_method(void)` — `dsa_ossl.c:76-79`.
///
/// # Safety
///
/// None: the answer is this module's own table address, or the one a caller installed.
#[no_mangle]
pub extern "C" fn DSA_get_default_method() -> *const DsaMethod {
    DEFAULT_DSA_METHOD.load(Ordering::Relaxed)
}

/// `const DSA_METHOD *DSA_OpenSSL(void)` — `dsa_ossl.c:81-84`.
///
/// The table's *address* is the answer, so two calls — and a call to [`DSA_get_default_method`]
/// before any [`DSA_set_default_method`] — compare equal.
///
/// # Safety
///
/// None: the answer is a constant.
#[no_mangle]
pub extern "C" fn DSA_OpenSSL() -> *const DsaMethod {
    dsa_ossl()
}

/// The signing order's Montgomery domain, prepared once per signing operation and
/// released exactly once, on every exit including a panic.
///
/// `q` is public domain geometry, so preparing the domain reads no secret: the
/// only value-dependent work is inside `BN_MONT_CTX_set`, which is the fixed-pattern
/// `R^2 mod q` preparation keyed on `q` (or a clean `None` for an even/zero order,
/// which is not a valid DSA group and keeps the authority's `BN_mod_mul` path).
struct OrderMont(*mut MontCtx);

impl OrderMont {
    /// Prepare a domain for the order, or answer `None` when `q` cannot carry one
    /// (even, zero, or an allocation/preparation failure). The caller then keeps
    /// the authority's division-based reduction rather than failing the signature.
    ///
    /// # Safety
    ///
    /// `q` is null or a live `BIGNUM` that outlives the returned owner.
    unsafe fn prepare(q: *const BigNum) -> Option<Self> {
        /*
         * Neutral preparation, as far as the error queue is concerned.
         * `BN_MONT_CTX_set` raises `BN_GCD_532` on a refused modulus and on an
         * allocation failure; a caller that falls back to `BN_mod_mul` and still
         * signs must not leave a record the authority would not have produced.
         * `ERR_set_mark` answers 0 when the queue is empty (there is nothing to
         * mark), in which case the one record this call adds is removed directly;
         * otherwise the mark bounds the removal to records added here.
         */
        let marked = ERR_set_mark();
        // SAFETY: `BN_MONT_CTX_new` takes no pointers.
        let mont = unsafe { BN_MONT_CTX_new() };
        if mont.is_null() {
            if marked != 0 {
                ERR_clear_last_mark();
            }
            return None;
        }
        // SAFETY: `mont` was just created and is this call's own; `q` is null-or-live
        // per this function's contract; `BN_MONT_CTX_set` ignores its context.
        if unsafe { BN_MONT_CTX_set(mont, q, ptr::null_mut()) } != 1 {
            // SAFETY: `mont` came from `BN_MONT_CTX_new` and has not been released.
            unsafe { BN_MONT_CTX_free(mont) };
            if marked != 0 {
                ERR_pop_to_mark();
            } else {
                // The queue was empty, so every record now present was added by
                // this preparation; drain them all.
                while ERR_pop() != 0 {}
            }
            return None;
        }
        if marked != 0 {
            ERR_clear_last_mark();
        }
        Some(Self(mont))
    }

    fn as_ptr(&self) -> *const MontCtx {
        self.0
    }
}

impl Drop for OrderMont {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from `BN_MONT_CTX_new` and is released exactly
            // once here; the field is private and only `prepare` sets it.
            unsafe { BN_MONT_CTX_free(self.0) };
        }
    }
}

/// Stage a private magnitude into a **public-width** buffer through the masked
/// fixed-width copy.
///
/// The value's own trimmed limb count is secret-derived after a normalising
/// store, so a later `pad_to` would use it as a copy count (the T8 class). The
/// staging keeps the same value but gives the magnitude exactly `width` limbs,
/// every one initialised; the masked copy's write count is the public width and
/// the stored length is only a constant-time mask input.
///
/// # Safety
///
/// `v` is null or a live, uniquely-owned `BIGNUM`.
unsafe fn stage_fixed_width(v: *mut BigNum, width: usize) -> bool {
    let fixed = {
        // SAFETY: `v` is null-or-live and uniquely owned per this function's contract;
        // the extension may reallocate its storage and keeps its value and normalised
        // length.
        let Some(view) = (unsafe { zero_extend_storage(as_mut(v), width) }) else {
            return false;
        };
        let Some(mut fixed) = crate::bn::alloc::try_zeroed(width, 0u64) else {
            return false;
        };
        if !copy_magnitude_fixed_width(&mut fixed, &view) {
            return false;
        }
        fixed
    };
    // SAFETY: the view's shared borrow ended when `fixed` was produced, and `v` is a
    // live, uniquely-owned object per this function's contract.
    unsafe { (*v).d = fixed };
    true
}

/// `dst := (convert * ordinary) mod q` through the prepared order domain.
///
/// The conversion forms `convert * R mod q` as part of producing the Montgomery
/// residue, so `convert` need not already be below `q`: REDC's input bound is
/// `a * b < q * R`, and `convert < R` with `b = R^2 mod q` stays inside it while
/// still reducing the value. That is what lets the digest `m` (which may exceed
/// `q`) and an adversarially wide private key take the division-free path. The
/// other operand, `ordinary`, is multiplied in as an ordinary residue and must
/// already lie in `[0, q)`.
///
/// `fixed` selects the store: `true` leaves an intermediate at the order's public
/// limb width (no value-dependent trim between secret products), while `false`
/// normalises the published signature component.
///
/// # Safety
///
/// `mont` is null or a live, unmutated [`MontCtx`] for `q`; `dst`, `convert` and
/// `ordinary` are null or live `BIGNUM`s, and `ordinary` is in `[0, q)`. `dst` may
/// alias either operand: both operand borrows end before `dst` is borrowed for the
/// store, which is what makes the in-place-capable contract sound.
unsafe fn mont_scale_order(
    mont: *const MontCtx,
    dst: *mut BigNum,
    convert: *const BigNum,
    ordinary: *const BigNum,
    fixed: bool,
    width: usize,
) -> bool {
    let product = {
        // SAFETY: `convert` is null-or-live per this function's contract.
        let converted = magnitude(unsafe { as_ref(convert) });
        // SAFETY: `mont` and `converted` are readable per this function's contract.
        let Some(monted) = (unsafe { to_montgomery_fixed_width(mont, converted) }) else {
            return false;
        };
        // SAFETY: as above; the multiplied operand is below the order by contract.
        let Some(product) =
            (unsafe { mod_mul_montgomery_fixed_width(mont, &monted, magnitude(as_ref(ordinary))) })
        else {
            return false;
        };
        product
    };
    // SAFETY: `dst` is null-or-live per this function's contract, and every shared
    // borrow of the operands has ended.
    let dst = unsafe { as_mut(dst) };
    if fixed {
        store_consttime_fixed(dst, product, false, width)
    } else {
        store_consttime(dst, product, false, width)
    }
}

/// `DSA_SIG *ossl_dsa_do_sign_int(const unsigned char *dgst, int dlen, DSA *dsa,`
/// `unsigned int nonce_type, const char *digestname, OSSL_LIB_CTX *libctx, const char *propq)` —
/// `dsa_ossl.c:88-200`. Internal (`include/crypto/dsa.h:39`), so `pub(crate)`.
///
/// The blinded signature: `r = (g^k mod p) mod q` from [`dsa_sign_setup`] and `s = blind⁻¹ · k⁻¹ ·
/// (blind·m + blind·r·x) mod q`. `dlen` is truncated to `BN_num_bytes(q)` — FIPS 186-3 §4.2's
/// leftmost-bits rule — and the whole computation is retried when `r` or `s` is zero, bounded by
/// [`MAX_DSA_SIGN_RETRIES`].
///
/// # Safety
///
/// `dgst` is readable for `dlen` bytes; `dsa` is a live object whose parameters and private key the
/// caller set. `digestname`, `libctx` and `propq` are NULL on every path this crate reaches
/// (`dsa_do_sign` passes them), so none is read.
pub(crate) unsafe fn ossl_dsa_do_sign_int(
    dgst: *const c_uchar,
    dlen: c_int,
    dsa: *mut Dsa,
    nonce_type: c_uint,
    _digestname: *const c_char,
    _libctx: *mut c_void,
    _propq: *const c_char,
) -> *mut DsaSig {
    let mut kinv: *mut BigNum = ptr::null_mut();
    let mut reason: c_int = ERR_R_BN_LIB;
    let mut ret: *mut DsaSig = ptr::null_mut();
    let mut rv: c_int = 0;
    let mut retries: c_int = 0;
    let mut dlen = dlen;

    // SAFETY: `dsa` is live per the contract.
    unsafe {
        if (*dsa).params.p.is_null() || (*dsa).params.q.is_null() || (*dsa).params.g.is_null() {
            reason = err_reasons::DSA_R_MISSING_PARAMETERS;
            return finish_sign_int(ret, rv, reason, ptr::null_mut(), kinv);
        }
        if (*dsa).priv_key.is_null() {
            reason = err_reasons::DSA_R_MISSING_PRIVATE_KEY;
            return finish_sign_int(ret, rv, reason, ptr::null_mut(), kinv);
        }
    }

    // SAFETY: `DSA_SIG_new` takes no pointers.
    ret = unsafe { crate::dsa::sign::DSA_SIG_new() };
    if ret.is_null() {
        // SAFETY: `ret` is NULL and every other argument is NULL or a local.
        return unsafe { finish_sign_int(ret, rv, reason, ptr::null_mut(), kinv) };
    }
    // SAFETY: `ret` is this call's own object and each slot is NULL or live.
    unsafe {
        (*ret).r = BN_new();
        (*ret).s = BN_new();
        if (*ret).r.is_null() || (*ret).s.is_null() {
            return finish_sign_int(ret, rv, reason, ptr::null_mut(), kinv);
        }
    }

    /* The authority passes `dsa->libctx`; `DSA_new` leaves it NULL, so the default context is
     * selected exactly as `BN_CTX_new_ex(NULL)` selects it. */
    // SAFETY: `dsa` is live per the contract.
    let ctx: *mut BnCtx = unsafe { BN_CTX_new_ex((*dsa).libctx) };
    if ctx.is_null() {
        // SAFETY: `ctx` is NULL; `ret` and `kinv` are NULL or this call's own.
        return unsafe { finish_sign_int(ret, rv, reason, ctx, kinv) };
    }

    /* The authority's four `BN_CTX_get` results, named because the body reads them. */
    // SAFETY: `ctx` is live and every `BN_CTX_get` answers a slot the context owns until the next
    // `BN_CTX_start`.
    let (m, blind, blindm, tmp) = unsafe {
        (
            BN_CTX_get(ctx),
            BN_CTX_get(ctx),
            BN_CTX_get(ctx),
            BN_CTX_get(ctx),
        )
    };
    if tmp.is_null() {
        // SAFETY: every argument is NULL, this call's own, or a live context.
        return unsafe { finish_sign_int(ret, rv, reason, ctx, kinv) };
    }

    /*
     * The order's Montgomery domain, prepared once for this signing operation.
     *
     * `q` is public domain geometry. The domain is attempted only when `q` is a
     * positive odd order of at least `MIN_DSA_SIGN_QBITS` bits — the class the
     * sign path accepts — so an even or tiny order takes the authority's
     * `BN_mod_mul` sequence without the Montgomery preparation's refusal. A
     * negative private key also keeps that sequence, because `BN_nnmod` reduces
     * `-x` to `q - (x mod q)`, a value the magnitude-only conversion does not
     * reproduce. A refused allocation inside preparation falls back the same way
     * and leaves no error record (`OrderMont::prepare` is queue-neutral).
     * `order_words` is `q`'s public limb count, the width the intermediate
     * products are stored at.
     */
    // SAFETY: `dsa` and its private key are live (checked above).
    let order_mont = unsafe {
        let q = (*dsa).params.q;
        if BN_is_negative((*dsa).priv_key) != 0
            || BN_is_negative(q) != 0
            || BN_is_odd(q) == 0
            || BN_num_bits(q) < MIN_DSA_SIGN_QBITS
        {
            None
        } else {
            OrderMont::prepare(q)
        }
    };
    // SAFETY: `dsa` is live.
    let order_words = unsafe { (BN_num_bits((*dsa).params.q) as usize).div_ceil(64) };

    'redo: loop {
        // SAFETY: `dsa` is live, `ctx` is live, and the two out-parameters are locals; `ret` is
        // this call's own object, so `&raw mut (*ret).r` is a live slot.
        if unsafe {
            dsa_sign_setup(
                dsa,
                ctx,
                &raw mut kinv,
                &raw mut (*ret).r,
                dgst,
                dlen,
                nonce_type,
            )
        } == 0
        {
            break 'redo;
        }

        // SAFETY: `dsa` is live.
        if dlen > unsafe { (BN_num_bits((*dsa).params.q) + 7) / 8 } {
            /*
             * if the digest length is greater than the size of q use the
             * BN_num_bits(dsa->q) leftmost bits of the digest, see fips 186-3,
             * 4.2
             */
            // SAFETY: `dsa` is live.
            dlen = unsafe { (BN_num_bits((*dsa).params.q) + 7) / 8 };
        }
        // SAFETY: `dgst` is readable for `dlen` bytes and `m` is a live slot.
        if unsafe { BN_bin2bn(dgst, dlen, m) }.is_null() {
            break 'redo;
        }

        /*
         * The normal signature calculation is:
         *
         *   s := k^-1 * (m + r * priv_key) mod q
         *
         * We will blind this to protect against side channel attacks
         *
         *   s := blind^-1 * k^-1 * (blind * m + blind * r * priv_key) mod q
         *
         * Generate a blinding value. The size of q is tested in dsa_sign_setup() so there should
         * not be an infinite loop here.
         */
        loop {
            // SAFETY: `dsa` is live, `blind` is a live slot and `ctx` is live.
            if unsafe {
                BN_priv_rand_ex(
                    blind,
                    BN_num_bits((*dsa).params.q) - 1,
                    BN_RAND_TOP_ANY,
                    BN_RAND_BOTTOM_ANY,
                    0,
                    ctx,
                )
            } == 0
            {
                break 'redo;
            }
            // SAFETY: `blind` is a live slot.
            if unsafe { BN_is_zero(blind) } == 0 {
                break;
            }
        }
        // The blinding factor is private scratch. Stage it into a fixed-width buffer
        // through the masked copy, so the three products that read it take their copy
        // count from the order's public limb width rather than the value's trimmed
        // length (T8). The value is unchanged; only trailing zero limbs differ.
        // SAFETY: `blind` is a live, uniquely-owned slot.
        if !unsafe { stage_fixed_width(blind, order_words) } {
            break 'redo;
        }
        // SAFETY: `blind`, `blindm` and `tmp` are live slots.
        unsafe {
            BN_set_flags(blind, BN_FLG_CONSTTIME);
            BN_set_flags(blindm, BN_FLG_CONSTTIME);
            BN_set_flags(tmp, BN_FLG_CONSTTIME);
        }

        // SAFETY: every `BIGNUM` here is live; `dsa` and `ret` are this call's own.
        unsafe {
            /*
             * tmp := blind * priv_key * r mod q
             * blindm := blind * m mod q
             *
             * Through the order's Montgomery domain when it was prepared: one
             * operand is taken into the domain, which also reduces a digest `m`
             * that may exceed `q`, and the other is multiplied as an ordinary
             * residue. A refused operand shape — a private key or digest wider
             * than the order's public width, outside every valid DSA group — falls
             * back to the authority's `BN_mod_mul` sequence for the whole triple,
             * so the value is identical either way.
             */
            let mut through_mont = order_mont.is_some();
            if let Some(mont) = order_mont.as_ref() {
                through_mont =
                    mont_scale_order(
                        mont.as_ptr(),
                        tmp,
                        (*dsa).priv_key,
                        blind,
                        true,
                        order_words,
                    ) && mont_scale_order(mont.as_ptr(), tmp, tmp, (*ret).r, true, order_words)
                        && mont_scale_order(mont.as_ptr(), blindm, m, blind, true, order_words);
            }
            if !through_mont
                && (BN_mod_mul(tmp, blind, (*dsa).priv_key, (*dsa).params.q, ctx) == 0
                    || BN_mod_mul(tmp, tmp, (*ret).r, (*dsa).params.q, ctx) == 0
                    || BN_mod_mul(blindm, blind, m, (*dsa).params.q, ctx) == 0)
            {
                break 'redo;
            }

            /*
             * s : = (blind * priv_key * r) + (blind * m) mod q
             *
             * The authority's `BN_mod_add_quick` is `bn_mod_add_fixed_top`: a masked
             * conditional subtraction over `q`'s public width. The crate's generic quick add
             * compares the magnitudes with `limbs::cmp` and branches — on `tmp`, which is a
             * function of the private key — and then conditionally subtracts. Both addends
             * are reduced residues in `[0, q)` (a Montgomery product or a `BN_mod_mul`
             * output), which is the arithmetic precondition of the constant-pattern helper.
             * The fixed-width store leaves `s` ready for the next Montgomery product with no
             * value-dependent trim. `r` does not alias either addend, so the in-place-capable
             * contract is satisfied trivially.
             */
            if !mod_add_reduced_ct_fixed((*ret).s, tmp, blindm, (*dsa).params.q) {
                break 'redo;
            }

            /* s := s * k^-1 mod q */
            let mut s_through_mont = order_mont.is_some();
            if let Some(mont) = order_mont.as_ref() {
                s_through_mont =
                    mont_scale_order(mont.as_ptr(), (*ret).s, (*ret).s, kinv, true, order_words);
            }
            if !s_through_mont && BN_mod_mul((*ret).s, (*ret).s, kinv, (*dsa).params.q, ctx) == 0 {
                break 'redo;
            }

            /* s:= s * blind^-1 mod q */
            // `blind` carries `BN_FLG_CONSTTIME` and `q` is a public prime, so the
            // fixed-width inverse computes the same `blind^(q-2)` without the
            // normalising store that would make the next read's length a value
            // property.
            if !bn_mod_inverse_fixed_width(blind, blind, (*dsa).params.q) {
                break 'redo;
            }
            // The inverse is already stored at `q`'s public width; re-stage it at the
            // order's public width before the final product reads it (T8).
            // SAFETY: `blind` is a live, uniquely-owned slot; this body already runs
            // inside the `unsafe` block that holds the signing operands.
            if !stage_fixed_width(blind, order_words) {
                break 'redo;
            }
            /* The one normalising store on the chain: `s` becomes the published value. */
            let mut final_through_mont = order_mont.is_some();
            if let Some(mont) = order_mont.as_ref() {
                final_through_mont =
                    mont_scale_order(mont.as_ptr(), (*ret).s, (*ret).s, blind, false, order_words);
            }
            if !final_through_mont
                && BN_mod_mul((*ret).s, (*ret).s, blind, (*dsa).params.q, ctx) == 0
            {
                break 'redo;
            }

            /*
             * Redo if r or s is zero as required by FIPS 186-4: Section 4.6
             * This is very unlikely.
             * Limit the retries so there is no possibility of an infinite
             * loop for bad domain parameter values.
             */
            if BN_is_zero((*ret).r) != 0 || BN_is_zero((*ret).s) != 0 {
                retries += 1;
                if retries > MAX_DSA_SIGN_RETRIES {
                    reason = err_reasons::DSA_R_TOO_MANY_RETRIES;
                    break 'redo;
                }
                continue 'redo;
            }
        }
        rv = 1;
        break 'redo;
    }

    // SAFETY: `ret` is NULL or this call's own; `ctx` is this call's own; `kinv` is NULL or this
    // call's own.
    unsafe { finish_sign_int(ret, rv, reason, ctx, kinv) }
}

/// The authority's `err:` label of [`ossl_dsa_do_sign_int`] (`dsa_ossl.c:194-199`): the reason is
/// raised when the computation did not succeed, then the object is released, then the context, and
/// finally the nonce inverse is **cleared** — it is the inverse of key material.
///
/// # Safety
///
/// `ret` is NULL or this call's own object; `ctx` is NULL or this call's own context; `kinv` is
/// NULL or this call's own `BIGNUM`.
unsafe fn finish_sign_int(
    ret: *mut DsaSig,
    rv: c_int,
    reason: c_int,
    ctx: *mut BnCtx,
    kinv: *mut BigNum,
) -> *mut DsaSig {
    let mut ret = ret;
    if rv == 0 {
        // SAFETY: `DSA_OSS_195` is the generated dynamic-reason site at that line, and `reason` is
        // one of the four codes the authority's `ERR_raise(ERR_LIB_DSA, reason)` can carry there.
        unsafe { raise_site_dynamic(&err_sites::DSA_OSS_195, reason) };
        // SAFETY: `ret` is NULL or this call's own object, and `DSA_SIG_free` accepts NULL.
        unsafe { crate::dsa::sign::DSA_SIG_free(ret) };
        ret = ptr::null_mut();
    }
    // SAFETY: `ctx` is NULL or this call's own; `BN_CTX_free` accepts NULL.
    unsafe { BN_CTX_free(ctx) };
    // SAFETY: `kinv` is NULL or this call's own; `BN_clear_free` accepts NULL.
    unsafe { BN_clear_free(kinv) };
    ret
}

/// `static DSA_SIG *dsa_do_sign(const unsigned char *dgst, int dlen, DSA *dsa)` —
/// `dsa_ossl.c:202-207`.
///
/// The method table's own `dsa_do_sign` member: a call to [`ossl_dsa_do_sign_int`] with
/// `nonce_type = 0` and the three library-context arguments NULL.
///
/// # Safety
///
/// As `DSA_do_sign`'s contract: `dgst` is readable for `dlen` bytes and `dsa` is live.
unsafe extern "C" fn dsa_do_sign(dgst: *const c_uchar, dlen: c_int, dsa: *mut Dsa) -> *mut DsaSig {
    // SAFETY: forwarded under this function's contract.
    unsafe {
        ossl_dsa_do_sign_int(
            dgst,
            dlen,
            dsa,
            0,
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
        )
    }
}

/// `static int dsa_sign_setup_no_digest(DSA *dsa, BN_CTX *ctx_in, BIGNUM **kinvp, BIGNUM **rp)` —
/// `dsa_ossl.c:209-215`.
///
/// The method table's `dsa_sign_setup` member: the same call with no digest, which selects the
/// private-draw arm.
///
/// # Safety
///
/// As `DSA_sign_setup`'s contract.
unsafe extern "C" fn dsa_sign_setup_no_digest(
    dsa: *mut Dsa,
    ctx_in: *mut BnCtx,
    kinvp: *mut *mut BigNum,
    rp: *mut *mut BigNum,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe { dsa_sign_setup(dsa, ctx_in, kinvp, rp, ptr::null(), 0, 0) }
}

/// `static int dsa_sign_setup(DSA *dsa, BN_CTX *ctx_in, BIGNUM **kinvp, BIGNUM **rp,`
/// `const unsigned char *dgst, int dlen, unsigned int nonce_type)` — `dsa_ossl.c:217-353`.
///
/// Draws the nonce `k`, computes `r = (g^k mod p) mod q` into `*rp` and **returns** `k⁻¹ mod q`
/// through `kinvp`, releasing the caller's previous inverse first.
///
/// Four things in the body are contract rather than detail:
///
/// * **The `q_bits < MIN_DSA_SIGN_QBITS` refusal comes before any draw**, so a group too small to
///   sign over is refused rather than signed weakly.
/// * **`k` is drawn so its *width* does not reveal its value**: the authority computes `l = k + q`,
///   then `k = l + q`, and swaps on `BN_is_bit_set(l, q_bits)` — the "equivalent scalar of fixed
///   bit-length" dance its own comment explains. A transcription that computed `g^k` directly
///   would be faster and would leak.
/// * **`k⁻¹` is `k^(q-2) mod q` by Fermat** rather than `BN_mod_inverse`: both the exponent and the
///   modulus are public, so a mod-exp that does not leak the base is enough.
/// * **The nonce is rejected when it is zero**, which is why the loop re-draws.
///
/// `ctx_in` is optional, and the authority's `ctx != ctx_in` test at the `err:` label is what makes
/// a caller's context survive the call while a privately created one does not.
///
/// **One graceful extension, and a court cannot observe it.** The authority declares
/// `BIGNUM *r = *rp;` in its *declaration block*, so a NULL `rp` is dereferenced before any guard
/// runs; this transcription reads `*rp` after the three refusals, so a NULL `rp` on a body with no
/// parameters or no private key is answered `0` rather than crashing. That is the same shape
/// `src/bn/rand.rs` records for a NULL `range` — the crate's `as_ref` convention, *not* a claim
/// about the authority's null dereference — and `RT-DSA` passes a live `BIGNUM` at every one of its
/// four `DSA_sign_setup` arms for exactly that reason: a probe that kills the authority compares
/// nothing.
///
/// # Safety
///
/// `dsa` is a live object with `p`, `q`, `g` and a private key; `ctx_in` is NULL or live; `kinvp`
/// and `rp` are live out-parameters; `dgst` is NULL or readable for `dlen` bytes.
#[allow(clippy::too_many_arguments)]
unsafe fn dsa_sign_setup(
    dsa: *mut Dsa,
    ctx_in: *mut BnCtx,
    kinvp: *mut *mut BigNum,
    rp: *mut *mut BigNum,
    dgst: *const c_uchar,
    dlen: c_int,
    nonce_type: c_uint,
) -> c_int {
    let mut kinv: *mut BigNum = ptr::null_mut();
    let mut ret: c_int = 0;

    // SAFETY: `dsa` is live per the contract.
    unsafe {
        if (*dsa).params.p.is_null() || (*dsa).params.q.is_null() || (*dsa).params.g.is_null() {
            raise_site(&err_sites::DSA_OSS_230);
            return 0;
        }

        /* Reject obviously invalid parameters */
        if BN_is_zero((*dsa).params.p) != 0
            || BN_is_zero((*dsa).params.q) != 0
            || BN_is_zero((*dsa).params.g) != 0
            || BN_is_negative((*dsa).params.p) != 0
            || BN_is_negative((*dsa).params.q) != 0
            || BN_is_negative((*dsa).params.g) != 0
        {
            raise_site(&err_sites::DSA_OSS_241);
            return 0;
        }
        if (*dsa).priv_key.is_null() {
            raise_site(&err_sites::DSA_OSS_245);
            return 0;
        }
    }

    // SAFETY: `BN_new` allocates without touching a caller pointer.
    let k = unsafe { BN_new() };
    // SAFETY: as above.
    let l = unsafe { BN_new() };
    // SAFETY: `rp` is a live out-parameter.
    let r = unsafe { *rp };
    if k.is_null() || l.is_null() {
        // SAFETY: both are NULL or this call's own, and `BN_clear_free` accepts NULL.
        unsafe {
            BN_clear_free(k);
            BN_clear_free(l);
        }
        return ret;
    }

    /* if you don't pass in ctx_in you get a default libctx */
    let ctx: *mut BnCtx = if ctx_in.is_null() {
        // SAFETY: `BN_CTX_new_ex` reads no caller pointer.
        unsafe { BN_CTX_new_ex(ptr::null_mut()) }
    } else {
        ctx_in
    };

    /* Preallocate space */
    // SAFETY: `dsa` is live and `k` and `l` are live.
    let (q_bits, q_words) = unsafe { (BN_num_bits((*dsa).params.q), bn_get_top((*dsa).params.q)) };
    if q_bits < MIN_DSA_SIGN_QBITS
        // SAFETY: `k` is live and `q_words + 2` is its own width's bound.
        || unsafe { bn_wexpand(k, q_words + 2) }.is_null()
        // SAFETY: `l` is live and `q_words + 2` is `k`'s own width's bound.
        || unsafe { bn_wexpand(l, q_words + 2) }.is_null()
    {
        // SAFETY: `ctx`, `k` and `l` are this call's own or the caller's.
        unsafe { sign_setup_err(0, ctx, ctx_in, k, l, kinv) };
        return ret;
    }

    /* Get random k */
    loop {
        if !dgst.is_null() {
            if nonce_type == 1 {
                // D333's recorded reduction: the authority calls
                // `ossl_gen_deterministic_nonce_rfc6979` (`crypto/deterministic_nonce.c:181`)
                // here, whose first act is a fetch of the `HMAC-DRBG-KDF` row this crate's default
                // provider does not publish, so a faithful transcription answers 0 through the
                // same `goto err`. See this module's header.
                // SAFETY: `ctx`, `k` and `l` are this call's own or the caller's.
                unsafe { sign_setup_err(0, ctx, ctx_in, k, l, kinv) };
                return ret;
            } else {
                /*
                 * We calculate k from SHA512(private_key + H(message) + random).
                 * This protects the private key from a weak PRNG.
                 */
                // SAFETY: `dsa` is live; `dgst` is readable for `dlen`; `k` and `ctx` are live.
                let ok = unsafe {
                    ossl_bn_gen_dsa_nonce_fixed_top(
                        k,
                        (*dsa).params.q,
                        (*dsa).priv_key,
                        dgst,
                        dlen.max(0) as usize,
                        ctx,
                    )
                };
                if ok == 0 {
                    // SAFETY: `ctx`, `k` and `l` are this call's own or the caller's.
                    unsafe { sign_setup_err(0, ctx, ctx_in, k, l, kinv) };
                    return ret;
                }
            }
        // SAFETY: `k` and `ctx` are live and `dsa` is the live object the caller passed.
        } else if unsafe { ossl_bn_priv_rand_range_fixed_top(k, (*dsa).params.q, 0, ctx) } == 0 {
            // SAFETY: `ctx`, `k` and `l` are this call's own or the caller's.
            unsafe { sign_setup_err(0, ctx, ctx_in, k, l, kinv) };
            return ret;
        }
        // SAFETY: `k` is live.
        if unsafe { ossl_bn_is_word_fixed_top(k, 0) } == 0 {
            break;
        }
    }

    // SAFETY: both are live.
    unsafe {
        BN_set_flags(k, BN_FLG_CONSTTIME);
        BN_set_flags(l, BN_FLG_CONSTTIME);
    }

    // SAFETY: `dsa` is live.
    if unsafe { (*dsa).flags & DSA_FLAG_CACHE_MONT_P } != 0 {
        // SAFETY: `dsa` is live, `ctx` is live, and the slot is the object's own.
        let mont = unsafe {
            BN_MONT_CTX_set_locked(
                ptr::addr_of_mut!((*dsa).method_mont_p),
                (*dsa).lock,
                (*dsa).params.p,
                ctx,
            )
        };
        if mont.is_null() {
            // SAFETY: `ctx`, `k` and `l` are this call's own or the caller's.
            unsafe { sign_setup_err(0, ctx, ctx_in, k, l, kinv) };
            return ret;
        }
    }

    /* Compute r = (g^k mod p) mod q */

    /*
     * We do not want timing information to leak the length of k, so we
     * compute G^k using an equivalent scalar of fixed bit-length.
     *
     * We unconditionally perform both of these additions to prevent a
     * small timing information leakage.  We then choose the sum that is
     * one bit longer than the modulus.
     *
     * There are some concerns about the efficacy of doing this.  More
     * specifically refer to the discussion starting with:
     *     https://github.com/openssl/openssl/pull/7486#discussion_r228323705
     * The fix is to rework BN so these gymnastics aren't required.
     */
    // SAFETY: `l`, `k`, `dsa`, `r` and `ctx` are live.
    unsafe {
        if !add_fixed_width(l, k, (*dsa).params.q, (q_words + 2) as usize)
            || !add_fixed_width(k, l, (*dsa).params.q, (q_words + 2) as usize)
        {
            sign_setup_err(0, ctx, ctx_in, k, l, kinv);
            return ret;
        }

        BN_consttime_swap(BN_is_bit_set(l, q_bits) as c_ulong, k, l, q_words + 2);

        let meth = (*dsa).meth;
        let exp = if meth.is_null() {
            None
        } else {
            (*meth).bn_mod_exp
        };
        let ok = match exp {
            // SAFETY: `f` is the table's entry point, handed the arguments the authority hands it.
            Some(f) => f(
                dsa,
                r,
                (*dsa).params.g,
                k,
                (*dsa).params.p,
                ctx,
                (*dsa).method_mont_p,
            ),
            // SAFETY: every argument is live. The dividend is read again at the
            // modulus' public width by `reduce_wide_fixed`, so the result is
            // stored fixed rather than trimmed (T8).
            None => bn_mod_exp_mont_fixed_top(
                r,
                (*dsa).params.g,
                k,
                (*dsa).params.p,
                ctx,
                (*dsa).method_mont_p,
            ),
        };
        if ok == 0 {
            sign_setup_err(0, ctx, ctx_in, k, l, kinv);
            return ret;
        }

        /*
         * `r = (g^k mod p) mod q`.
         *
         * The authority reduces with `BN_div(NULL, r, r, q, ctx)`. The dividend
         * is the whole `p`-width residue, so the crate's constant-pattern
         * division (2.7x signing cost) is not a usable replacement. Instead the
         * public order `q` prepares a fixed-width Barrett domain once for this
         * setup, and `reduce_wide` walks the residue in `q`-sized windows over
         * the *public* `p` limb width. Both the window count and the
         * precomputed `mu` are functions of public parameters only. The residue
         * is identical to `BN_div`'s, so the signature is byte-identical.
         *
         * A refused Barrett allocation falls back to the authority's `BN_div`
         * (an allocation failure is not a value-dependent decision), preserving
         * the authority's answer on that path.
         */
        let p_words = core::cmp::max(
            1,
            crate::bn::limbs::significant_len(magnitude(as_ref((*dsa).params.p))),
        );
        let q_words = crate::bn::limbs::significant_len(magnitude(as_ref((*dsa).params.q)));
        let reduced = match BarrettCtx::new(magnitude(as_ref((*dsa).params.q))) {
            Some(domain) => domain.reduce_wide_fixed(magnitude(as_ref(r)), p_words),
            None => None,
        };
        let reduced_ok = match reduced {
            // `r` is read again at the order's public width by the signing equation's
            // Montgomery product, so it is stored fixed-width: the trim would make its
            // recorded length a value property (the T8 class).
            Some(value) => store_consttime_fixed_secret(as_mut(r), value, false, q_words),
            None => BN_div(ptr::null_mut(), r, r, (*dsa).params.q, ctx) != 0,
        };
        if !reduced_ok {
            sign_setup_err(0, ctx, ctx_in, k, l, kinv);
            return ret;
        }

        /* Compute part of 's = inv(k) (m + xr) mod q' */
        kinv = dsa_mod_inverse_fermat(k, (*dsa).params.q, ctx);
        if kinv.is_null() {
            sign_setup_err(0, ctx, ctx_in, k, l, kinv);
            return ret;
        }

        BN_clear_free(*kinvp);
        *kinvp = kinv;
        kinv = ptr::null_mut();
        ret = 1;
    }

    // The authority's `err:` label, reached by falling through on success.
    // SAFETY: `ctx` is NULL, the caller's or this call's own; `k` and `l` are this call's own and
    // `kinv` is NULL because it has been handed to the caller.
    unsafe { sign_setup_err(ret, ctx, ctx_in, k, l, kinv) };
    ret
}

/// `dsa_sign_setup`'s `err:` label (`dsa_ossl.c:346-353`): `ERR_R_BN_LIB` when the call failed,
/// then the context — **only when it was not the caller's** — then the two scratch values and the
/// inverse, cleared because all three are key material.
///
/// # Safety
///
/// `ctx` is NULL, the caller's, or this call's own; `ctx_in` is the caller's; `k`, `l` and `kinv`
/// are NULL or this call's own.
unsafe fn sign_setup_err(
    ret: c_int,
    ctx: *mut BnCtx,
    ctx_in: *mut BnCtx,
    k: *mut BigNum,
    l: *mut BigNum,
    kinv: *mut BigNum,
) {
    // The authority reaches this label on success too, where `ret` is 1 and **nothing is raised**;
    // the guard is the authority's own `if (!ret)`.
    if ret == 0 {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::DSA_OSS_347) };
    }
    // SAFETY: `ctx` is NULL, the caller's or this call's own.
    unsafe {
        if ctx != ctx_in {
            BN_CTX_free(ctx);
        }
        BN_clear_free(k);
        BN_clear_free(l);
        BN_clear_free(kinv);
    }
}

/// `static int dsa_do_verify(const unsigned char *dgst, int dgst_len, DSA_SIG *sig, DSA *dsa)` —
/// `dsa_ossl.c:355-457`.
///
/// Three refusals before any arithmetic — a missing parameter, a `q` that is not 160/224/256 bits
/// (`DSA_R_BAD_Q_VALUE`) and a modulus past [`OPENSSL_DSA_MAX_MODULUS_BITS`] — then `u1 = m·w mod
/// q`, `u2 = r·w mod q` with `w = s⁻¹ mod q`, and the single comparison `g^u1·y^u2 mod p mod q ==
/// r`. The two range tests on `r` and `s` answer **0** rather than -1: a signature out of range is
/// a wrong signature, not a broken caller.
///
/// # Safety
///
/// `dgst` is readable for `dgst_len` bytes; `sig` is a live signature object; `dsa` is a live
/// object.
unsafe extern "C" fn dsa_do_verify(
    dgst: *const c_uchar,
    dgst_len: c_int,
    sig: *mut DsaSig,
    dsa: *mut Dsa,
) -> c_int {
    let mut mont: *mut MontCtx = ptr::null_mut();
    let mut ret: c_int = -1;
    let mut dgst_len = dgst_len;

    // SAFETY: `dsa` is live per the contract.
    if unsafe {
        (*dsa).params.p.is_null() || (*dsa).params.q.is_null() || (*dsa).params.g.is_null()
    } {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::DSA_OSS_367) };
        return -1;
    }

    // SAFETY: `dsa` is live.
    let i = unsafe { BN_num_bits((*dsa).params.q) };
    /* fips 186-3 allows only different sizes for q */
    if i != 160 && i != 224 && i != 256 {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::DSA_OSS_374) };
        return -1;
    }

    // SAFETY: `dsa` is live.
    if unsafe { BN_num_bits((*dsa).params.p) } > OPENSSL_DSA_MAX_MODULUS_BITS {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::DSA_OSS_379) };
        return -1;
    }

    // SAFETY: `BN_new` allocates without touching a caller pointer.
    let u1 = unsafe { BN_new() };
    // SAFETY: as above.
    let u2 = unsafe { BN_new() };
    // SAFETY: as above.
    let t1 = unsafe { BN_new() };
    /* verify does not need a libctx */
    // SAFETY: `BN_CTX_new_ex` reads no caller pointer.
    let ctx: *mut BnCtx = unsafe { BN_CTX_new_ex(ptr::null_mut()) };
    if u1.is_null() || u2.is_null() || t1.is_null() || ctx.is_null() {
        // SAFETY: each pointer is NULL or this call's own.
        return unsafe { verify_epilogue(ret, ctx, u1, u2, t1) };
    }

    let mut r: *const BigNum = ptr::null();
    let mut s: *const BigNum = ptr::null();
    // SAFETY: `sig` is live and the two out-parameters are locals.
    unsafe { crate::dsa::sign::DSA_SIG_get0(sig, &raw mut r, &raw mut s) };

    // SAFETY: `r`, `s`, `dsa` and `ctx` are live.
    unsafe {
        if BN_is_zero(r) != 0
            || BN_is_negative(r) != 0
            || crate::bn::arith::BN_ucmp(r, (*dsa).params.q) >= 0
        {
            return verify_epilogue(0, ctx, u1, u2, t1);
        }
        if BN_is_zero(s) != 0
            || BN_is_negative(s) != 0
            || crate::bn::arith::BN_ucmp(s, (*dsa).params.q) >= 0
        {
            return verify_epilogue(0, ctx, u1, u2, t1);
        }

        /* Calculate W = inv(S) mod Q save W in u2 */
        if BN_mod_inverse(u2, s, (*dsa).params.q, ctx).is_null() {
            return verify_epilogue(ret, ctx, u1, u2, t1);
        }

        /* save M in u1 */
        if dgst_len > (i >> 3) {
            /*
             * if the digest length is greater than the size of q use the
             * BN_num_bits(dsa->q) leftmost bits of the digest, see fips 186-3, 4.2
             */
            dgst_len = i >> 3;
        }
        if BN_bin2bn(dgst, dgst_len, u1).is_null() {
            return verify_epilogue(ret, ctx, u1, u2, t1);
        }

        /* u1 = M * w mod q */
        if BN_mod_mul(u1, u1, u2, (*dsa).params.q, ctx) == 0 {
            return verify_epilogue(ret, ctx, u1, u2, t1);
        }

        /* u2 = r * w mod q */
        if BN_mod_mul(u2, r, u2, (*dsa).params.q, ctx) == 0 {
            return verify_epilogue(ret, ctx, u1, u2, t1);
        }

        if (*dsa).flags & DSA_FLAG_CACHE_MONT_P != 0 {
            mont = BN_MONT_CTX_set_locked(
                ptr::addr_of_mut!((*dsa).method_mont_p),
                (*dsa).lock,
                (*dsa).params.p,
                ctx,
            );
            if mont.is_null() {
                return verify_epilogue(ret, ctx, u1, u2, t1);
            }
        }

        let meth = (*dsa).meth;
        let exp = if meth.is_null() {
            None
        } else {
            (*meth).dsa_mod_exp
        };
        let ok = match exp {
            // SAFETY: `f` is the table's entry point, handed the arguments the authority hands it.
            Some(f) => f(
                dsa,
                t1,
                (*dsa).params.g,
                u1,
                (*dsa).pub_key,
                u2,
                (*dsa).params.p,
                ctx,
                mont,
            ),
            // SAFETY: every argument is live.
            None => BN_mod_exp2_mont(
                t1,
                (*dsa).params.g,
                u1,
                (*dsa).pub_key,
                u2,
                (*dsa).params.p,
                ctx,
                mont,
            ),
        };
        if ok == 0 {
            return verify_epilogue(ret, ctx, u1, u2, t1);
        }

        /* let u1 = u1 mod q */
        if BN_div(ptr::null_mut(), u1, t1, (*dsa).params.q, ctx) == 0 {
            return verify_epilogue(ret, ctx, u1, u2, t1);
        }

        /*
         * V is now in u1.  If the signature is correct, it will be equal to R.
         */
        ret = c_int::from(crate::bn::arith::BN_ucmp(u1, r) == 0);
    }

    // SAFETY: `ctx` and the three temporaries are this call's own.
    unsafe { verify_epilogue(ret, ctx, u1, u2, t1) }
}

/// `dsa_do_verify`'s `err:` label (`dsa_ossl.c:452-457`): a negative answer raises `ERR_R_BN_LIB`,
/// then the context and the three temporaries are released. `0` and `1` raise nothing.
///
/// # Safety
///
/// `ctx` is NULL or this call's own; `u1`, `u2` and `t1` are NULL or this call's own.
unsafe fn verify_epilogue(
    ret: c_int,
    ctx: *mut BnCtx,
    u1: *mut BigNum,
    u2: *mut BigNum,
    t1: *mut BigNum,
) -> c_int {
    if ret < 0 {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::DSA_OSS_453) };
    }
    // SAFETY: each is NULL or this call's own; `BN_CTX_free` and `BN_free` accept NULL.
    unsafe {
        BN_CTX_free(ctx);
        BN_free(u1);
        BN_free(u2);
        BN_free(t1);
    }
    ret
}

/// `static int dsa_init(DSA *dsa)` — `dsa_ossl.c:459-464`.
///
/// Sets the Montgomery-cache flag and bumps the provider's change counter, which is why every
/// object `DSA_new` builds caches a context for `p` on its first sign or verify rather than
/// recomputing one per call.
///
/// # Safety
///
/// `dsa` is a live object.
unsafe extern "C" fn dsa_init(dsa: *mut Dsa) -> c_int {
    // SAFETY: `dsa` is live per the contract.
    unsafe {
        (*dsa).flags |= DSA_FLAG_CACHE_MONT_P;
        (*dsa).dirty_cnt += 1;
    }
    1
}

/// `static int dsa_finish(DSA *dsa)` — `dsa_ossl.c:466-471`. Releases the cached Montgomery
/// context.
///
/// The slot is cleared after the release. `DSA_set_method` runs the outgoing table's `finish` and
/// `DSA_free` runs it again through `destroy_body`, so leaving the freed pointer installed would
/// make the second pass free it a second time (the M17-D1 class in `rsa/ossl.rs`). The authority
/// leaves the dangling pointer in place; this is a deliberate safety divergence recorded at
/// `docs/SECURITY_DIVERGENCE_POLICY.md`.
///
/// # Safety
///
/// `dsa` is a live object.
unsafe extern "C" fn dsa_finish(dsa: *mut Dsa) -> c_int {
    // SAFETY: `dsa` is live and `method_mont_p` is NULL or the object's own context.
    unsafe {
        BN_MONT_CTX_free((*dsa).method_mont_p);
        (*dsa).method_mont_p = ptr::null_mut();
    }
    1
}

/// `static BIGNUM *dsa_mod_inverse_fermat(const BIGNUM *k, const BIGNUM *q, BN_CTX *ctx)` —
/// `dsa_ossl.c:473-500`.
///
/// The authority's own comment: "Since q is prime, Fermat's Little Theorem applies, which reduces
/// this to mod-exp operation. Both the exponent and modulus are public information so a mod-exp
/// that doesn't leak the base is sufficient. A newly allocated BIGNUM is returned which the caller
/// must free."
///
/// `res` is answered only when **all four** of `BN_CTX_get`, `BN_set_word(r, 2)`, `BN_sub(e, q, r)`
/// and `BN_mod_exp_mont(r, k, e, q, ctx, NULL)` succeed, so a `BN_CTX_get` that answers NULL falls
/// into the release arm rather than dereferencing the NULL.
///
/// `k` carries `BN_FLG_CONSTTIME` (set by `dsa_sign_setup`), and `BN_mod_exp_mont`
/// dispatches on a marked **base** as well as a marked exponent or modulus
/// (`bn_exp.c:331-335`), so this path runs the fixed-pattern ladder and does not
/// leak the nonce's value. The exponent `q - 2` and the modulus `q` are public.
///
/// # Safety
///
/// `k` is live and unaliased for the duration of the call (the base staging may
/// reallocate its storage); `q` is live; `ctx` is live.
unsafe fn dsa_mod_inverse_fermat(k: *mut BigNum, q: *const BigNum, ctx: *mut BnCtx) -> *mut BigNum {
    // SAFETY: `BN_new` allocates without touching a caller pointer.
    let r = unsafe { BN_new() };
    if r.is_null() {
        return ptr::null_mut();
    }

    // SAFETY: `ctx` is live per the contract.
    unsafe {
        BN_CTX_start(ctx);
        let e = BN_CTX_get(ctx);
        if !e.is_null()
            && BN_set_word(r, 2) != 0
            && BN_sub(e, q, r) != 0
            // The exponent `q - 2` is public, so the fixed-schedule entry point may
            // size its ladder from the exponent's length; its result is stored at the
            // modulus' public limb count. `k⁻¹` is then read again at that width by
            // the signing products, so a trimmed length would be their `pad_to` copy
            // count — a value property (T8). The value is the authority's `k^(q-2)`.
            && bn_mod_exp_mont_public_exponent(r, k, e, q, ptr::null_mut()) != 0
        {
            BN_CTX_end(ctx);
            return r;
        }
        BN_free(r);
        BN_CTX_end(ctx);
    }
    ptr::null_mut()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bn::mont::BN_MONT_CTX_new;
    use crate::dsa::object::{DSA_free, DSA_new, DSA_set_method};

    /// `DSA_set_method` runs the outgoing `finish`, and a later `DSA_free` runs it again. The
    /// first pass must clear the cache so the second cannot release the same context twice.
    #[test]
    fn the_finish_hook_clears_the_mont_cache_it_releases() {
        // SAFETY: the object and the cached context are this test's own; all three calls are the
        // public lifecycle entry points under their documented contracts.
        unsafe {
            let d = DSA_new();
            assert!(!d.is_null());
            (*d).method_mont_p = BN_MONT_CTX_new();
            assert!(!(*d).method_mont_p.is_null());
            assert_eq!(DSA_set_method(d, DSA_OpenSSL()), 1);
            assert!(
                (*d).method_mont_p.is_null(),
                "the finished cache must not remain installed"
            );
            DSA_free(d);
        }
    }

    /// PFP-56: `dsa_mod_inverse_fermat` raises the secret nonce to the public
    /// exponent `q - 2`. The ladder width is the modulus `q`'s limb count (4 for a
    /// 256-bit q), which equals the public exponent's length, so the site keeps
    /// modulus width with no waste and no secret-length channel.
    #[test]
    fn fermat_inverse_uses_the_group_order_width() {
        use crate::bn::arith::ladder_probe;
        use crate::bn::arith::{BN_add_word, BN_mod_exp, BN_sub_word, BN_ucmp};
        use crate::bn::bignum::{BN_dup, BN_set_bit};
        use crate::bn::ctx::BN_CTX_new;

        // SAFETY: every object below is this test's own and live.
        unsafe {
            let q = BN_new();
            let k = BN_new();
            assert!(!q.is_null() && !k.is_null());
            assert_eq!(BN_set_bit(q, 255), 1);
            assert_eq!(BN_add_word(q, 19), 1); // 2^255 + 19: odd, four limbs
            assert_eq!(BN_set_word(k, 2), 1);
            BN_set_flags(k, BN_FLG_CONSTTIME);
            let ctx = BN_CTX_new();
            assert!(!ctx.is_null());

            ladder_probe::reset();
            let inv = dsa_mod_inverse_fermat(k, q, ctx);
            assert!(!inv.is_null());
            assert_eq!(ladder_probe::ladder_bits(), vec![256]);
            assert_eq!(ladder_probe::vartime_bits(), Vec::<usize>::new());

            // The answer is `k^(q-2) mod q`; compare it with the variable-time
            // core over the same operands. (`q` need not be prime here: the width
            // classification does not depend on Pratt/Fermat, and using a
            // non-prime keeps the test cheap and deterministic.)
            let e = BN_dup(q);
            let expect = BN_new();
            assert!(!e.is_null() && !expect.is_null());
            assert_eq!(BN_sub_word(e, 2), 1);
            assert_eq!(BN_mod_exp(expect, k, e, q, ctx), 1);
            assert_eq!(BN_ucmp(inv, expect), 0);

            BN_free(expect);
            BN_free(e);
            BN_free(inv);
            BN_free(k);
            BN_free(q);
            BN_CTX_free(ctx);
        }
    }

    /// PFP-56: DSA verification's paired exponentiation is on public exponents
    /// (`u1`, `u2`), so it stays on the variable-time core and each loop bound is
    /// its own exponent's bit length; no fixed-pattern ladder is entered.
    #[test]
    fn dsa_verify_pair_uses_the_public_exponents_bit_lengths() {
        use crate::bn::arith::ladder_probe;
        use crate::bn::arith::BN_add_word;
        use crate::bn::bignum::BN_set_bit;
        use crate::bn::mont::BN_mod_exp2_mont;

        // SAFETY: every object below is this test's own and live.
        unsafe {
            let m = BN_new();
            let a1 = BN_new();
            let a2 = BN_new();
            let p1 = BN_new();
            let p2 = BN_new();
            let out = BN_new();
            assert!(
                !m.is_null()
                    && !a1.is_null()
                    && !a2.is_null()
                    && !p1.is_null()
                    && !p2.is_null()
                    && !out.is_null()
            );
            assert_eq!(BN_set_bit(m, 255), 1);
            assert_eq!(BN_add_word(m, 19), 1);
            assert_eq!(BN_set_word(a1, 2), 1);
            assert_eq!(BN_set_word(a2, 3), 1);
            assert_eq!(BN_set_word(p1, 0x1234), 1); // 13 bits
            assert_eq!(BN_set_bit(p2, 255), 1);
            assert_eq!(BN_add_word(p2, 1), 1); // 256 bits

            ladder_probe::reset();
            assert_eq!(
                BN_mod_exp2_mont(out, a1, p1, a2, p2, m, ptr::null_mut(), ptr::null_mut()),
                1
            );
            assert_eq!(ladder_probe::ladder_bits(), Vec::<usize>::new());
            assert_eq!(ladder_probe::vartime_bits(), vec![13, 256]);

            BN_free(out);
            BN_free(p2);
            BN_free(p1);
            BN_free(a2);
            BN_free(a1);
            BN_free(m);
        }
    }

    // ---------------------------------------------------------------------
    // `CT-DSA-MODADD` ctgrind harness
    // ---------------------------------------------------------------------

    /// `VALGRIND_MAKE_MEM_UNDEFINED` as the amd64 client request.
    #[cfg(target_arch = "x86_64")]
    unsafe fn valgrind_make_mem_undefined(addr: *mut u8, len: usize) {
        let args: [usize; 6] = [0x4D43_0001, addr as usize, len, 0, 0, 0];
        let _result: usize;
        // SAFETY: the documented client-request pattern; `args` outlives the asm.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => _result,
                out("rdi") _,
                options(nostack),
            );
        }
    }

    /// `VALGRIND_MAKE_MEM_DEFINED` as the amd64 client request.
    #[cfg(target_arch = "x86_64")]
    unsafe fn valgrind_make_mem_defined(addr: *mut u8, len: usize) {
        let args: [usize; 6] = [0x4D43_0002, addr as usize, len, 0, 0, 0];
        let _result: usize;
        // SAFETY: as `valgrind_make_mem_undefined`.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => _result,
                out("rdi") _,
                options(nostack),
            );
        }
    }

    /// Marks a live `BIGNUM`'s magnitude secret.
    ///
    /// # Safety
    ///
    /// `b` is a live, non-NULL `BIGNUM`.
    #[cfg(target_arch = "x86_64")]
    unsafe fn taint_magnitude(b: *const BigNum) {
        // SAFETY: `b` is live per the contract.
        unsafe {
            let d = &(*b).d;
            valgrind_make_mem_undefined(d.as_ptr() as *mut u8, d.len() * 8);
        }
    }

    /// Declassifies a produced signature component (its `BigNum` header, hence its
    /// `Vec` length word, and its limb storage) before the published value is read.
    ///
    /// # Safety
    ///
    /// `b` is a live, non-NULL `BIGNUM` this case owns.
    #[cfg(target_arch = "x86_64")]
    unsafe fn declassify(b: *const BigNum) {
        // SAFETY: `b` is live per the contract; the header is defined before the
        // `Vec` pointer/length it holds is read.
        unsafe {
            valgrind_make_mem_defined(b as *mut u8, core::mem::size_of::<BigNum>());
            let d = &(*b).d;
            valgrind_make_mem_defined(d.as_ptr() as *mut u8, d.len() * 8);
        }
    }

    /// ctgrind case for `CT-DSA-MODADD`: DSA signing with the private key, the
    /// derived nonce and the blinding factor marked undefined.
    ///
    /// The key is the fixed 1024/160 group of `courts/phase17/fixtures/dsa-key.pem`,
    /// rebuilt from its hex parameters so no PEM/EVP machinery is on the path. `x`
    /// is tainted directly. The nonce `k` is derived from `x` through
    /// `ossl_bn_gen_dsa_nonce_fixed_top`, and the blinding factor is drawn from the
    /// test-only deterministic source armed to mark its output undefined — so both
    /// `k` and `blind` are secret, and every one of their products is too. The
    /// published `r`/`s` are declassified before verify and the assertions, so the
    /// harness does not itself branch on the taint.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// dsa::ossl::tests::ctgrind_dsa_sign_taints_key_nonce_and_blind --nocapture`.
    /// `CTGRIND_CONTROL=1` adds a deliberate branch on a marked key limb.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_dsa_sign_taints_key_nonce_and_blind() {
        use crate::bn::bignum::BN_hex2bn;
        use crate::dsa::object::{DSA_set0_key, DSA_set0_pqg};
        use crate::dsa::sign::{DSA_SIG_free, DSA_SIG_get0, DSA_do_sign};
        use crate::dsa::vrf::DSA_do_verify;
        use crate::rand::rand_lib::deterministic_test_source;

        // `courts/phase17/fixtures/dsa-key.pem` (1024-bit p, 160-bit q).
        const P: &core::ffi::CStr = c"fed9f0e3065a87eb5d8f22dda84343b6b511f03039652b103a794654abb99a9fe4e83f44b2ad3695da689a26ef6204932d1fc347a1bf25c89b5f13efcd7bf9174d4964ef4733ef71cb4312ecc233b45ccab0ddfc1084ff3748b4a6c5721aa86f903b915725732a1f6de561c0ec0b97c00f470a7b2af82a8783406d58bd98fcdb";
        const Q: &core::ffi::CStr = c"faa892ea39244bc4701fdbd3a1afa82e75ea10e36e095c4fc9df5279";
        const G: &core::ffi::CStr = c"b0fb0d1679b56cbcf62709ae4c6891e57acdf1e8ef56f4b3e26da747bc40b8db3efda4a67b200b6fa98c41a0719be52bc2867c44ee72dffc669a87f790146afc4438153bd753991ace262135e899b73a0fd3f4ad3a31199e7f80b842205562d29eef74150883e2d6c8c74b601f37ba2c5aa08a2f4c0b80abee300796dbbda858";
        const X: &core::ffi::CStr = c"74dc933accd915e4446fdc8cbfe569f984f9dd7976030e1e4c06a8a9";
        const Y: &core::ffi::CStr = c"0a7ec3f036cc0f20bcd26a68aa2b0bc8c357b48ddf3227a387c97c4f2c3ed07c8a6533d377da1cbd79917c48ba1f85e97a6154d74e7d7db5495cf13e776858ec3bbe41dd75af8e07c253a1627b7532c503edde681d5d404d8775b3e36bb313255d761965c8da4b2250ef2c878d265ca997288c50a32cb45f60aebac16a2b40ed";

        // SAFETY: every object below is this case's own, null-checked, and the key
        // parameters are the fixture's.
        unsafe {
            let dsa = DSA_new();
            assert!(!dsa.is_null());
            let mut p: *mut BigNum = ptr::null_mut();
            let mut q: *mut BigNum = ptr::null_mut();
            let mut g: *mut BigNum = ptr::null_mut();
            let mut x: *mut BigNum = ptr::null_mut();
            let mut y: *mut BigNum = ptr::null_mut();
            assert!(BN_hex2bn(ptr::addr_of_mut!(p), P.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(q), Q.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(g), G.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(x), X.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(y), Y.as_ptr()) != 0);
            assert_eq!(DSA_set0_pqg(dsa, p, q, g), 1);
            assert_eq!(DSA_set0_key(dsa, y, x), 1);

            taint_magnitude((*dsa).priv_key);
            if std::env::var_os("CTGRIND_CONTROL").is_some() {
                // Negative control: a real conditional jump on an undefined limb.
                #[inline(never)]
                fn control_odd(v: u64) -> u64 {
                    core::hint::black_box(v.wrapping_add(1))
                }
                #[inline(never)]
                fn control_even(v: u64) -> u64 {
                    core::hint::black_box(v.wrapping_sub(1))
                }
                let mut acc = 0u64;
                for &limb in &(*(*dsa).priv_key).d {
                    acc = if core::hint::black_box(limb & 1) == 1 {
                        control_odd(acc)
                    } else {
                        control_even(acc)
                    };
                }
                core::hint::black_box(acc);
            }

            let dgst: [u8; 20] = [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
                0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c,
            ];
            // The nonce derivation and the blinding factor are the two internal
            // random draws; arming the tainted stream makes both undefined.
            let sig = {
                let _source = deterministic_test_source::arm_tainted(0x5a5a_1f1f_c3c3_0909);
                DSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, dsa)
            };
            assert!(!sig.is_null(), "the tainted sign must succeed");

            let mut r: *const BigNum = ptr::null();
            let mut s: *const BigNum = ptr::null();
            DSA_SIG_get0(sig, ptr::addr_of_mut!(r), ptr::addr_of_mut!(s));
            assert!(!r.is_null() && !s.is_null());
            assert!(
                !core::ptr::eq(r, (*dsa).priv_key) && !core::ptr::eq(s, (*dsa).priv_key),
                "the published components must not alias the private key"
            );
            declassify(r);
            declassify(s);
            assert_eq!(BN_is_zero(r), 0);
            assert_eq!(BN_is_zero(s), 0);
            assert_eq!(
                DSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, dsa),
                1,
                "the declassified signature verifies against its key"
            );

            DSA_SIG_free(sig);
            DSA_free(dsa);
        }
    }

    // ---------------------------------------------------------------------
    // `CT-DSA-REDUCTION` order-domain differential
    // ---------------------------------------------------------------------

    /// The order-domain product must be exactly `BN_mod_mul`'s residue for every
    /// operand shape the signing body can present: an `ordinary` residue in
    /// `[0, q)`, and a `convert` operand that may exceed `q` (the digest `m`, or an
    /// unvalidated private key). `convert` is held below `R = 2^(64*width)`, which
    /// is what the conversion's REDC bound requires; a wider operand is refused by
    /// the helper and takes the `BN_mod_mul` fallback in the signing body.
    #[test]
    fn mont_scale_order_matches_bn_mod_mul() {
        use crate::bn::arith::{BN_add, BN_sub_word, BN_ucmp};
        use crate::bn::bignum::BN_dup;
        use crate::bn::ctx::BN_CTX_new;

        // The fixture order (224-bit prime, four limbs).
        const Q: &core::ffi::CStr = c"faa892ea39244bc4701fdbd3a1afa82e75ea10e36e095c4fc9df5279";

        // SAFETY: every object below is this test's own and live.
        unsafe {
            let mut q: *mut BigNum = ptr::null_mut();
            assert!(crate::bn::bignum::BN_hex2bn(ptr::addr_of_mut!(q), Q.as_ptr()) != 0);
            let ctx = BN_CTX_new();
            let dst = BN_new();
            let expect = BN_new();
            assert!(!ctx.is_null() && !dst.is_null() && !expect.is_null());

            let one = BN_new();
            let q_minus_1 = BN_dup(q);
            assert!(!one.is_null() && !q_minus_1.is_null());
            assert_eq!(BN_set_word(one, 1), 1);
            assert_eq!(BN_sub_word(q_minus_1, 1), 1);
            // 2q - 1, the widest `convert` below `2q`.
            let two_q_minus_1 = BN_new();
            assert!(!two_q_minus_1.is_null());
            assert_eq!(BN_add(two_q_minus_1, q, q), 1);
            assert_eq!(BN_sub_word(two_q_minus_1, 1), 1);

            // `ordinary < q`; `convert` includes q and 2q-1, i.e. an unreduced operand.
            let ordinary = [one, q_minus_1];
            let convert = [one, q_minus_1, q, two_q_minus_1];
            let order = OrderMont::prepare(q);
            assert!(
                order.is_some(),
                "the fixture order carries a Montgomery domain"
            );
            let Some(order) = order else {
                return;
            };
            for &o in ordinary.iter() {
                for &c in convert.iter() {
                    assert_eq!(BN_mod_mul(expect, c, o, q, ctx), 1);
                    assert!(
                        mont_scale_order(order.as_ptr(), dst, c, o, false, 4),
                        "the conversion must accept every case below R"
                    );
                    assert_eq!(BN_ucmp(dst, expect), 0, "normalised store");
                    assert!(
                        mont_scale_order(order.as_ptr(), dst, c, o, true, 4),
                        "the fixed store must accept the same operands"
                    );
                    assert_eq!(BN_ucmp(dst, expect), 0, "fixed-width store");
                }
            }

            // An even order has no Montgomery inverse; the signing body must fall
            // back rather than compute a wrong residue, and the refused preparation
            // must leave the error queue exactly as the authority leaves it.
            let even = BN_new();
            assert!(!even.is_null());
            assert_eq!(BN_set_word(even, 0x100), 1);
            crate::runtime::err::ERR_clear_error();
            assert!(OrderMont::prepare(even).is_none());
            // SAFETY: every output pointer is NULL, which `ERR_peek_error_all` accepts.
            assert_eq!(
                crate::runtime::err::ERR_peek_error_all(
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                ),
                0,
                "a refused preparation must not enqueue an error record"
            );

            BN_free(even);
            BN_free(two_q_minus_1);
            BN_free(q_minus_1);
            BN_free(one);
            BN_free(expect);
            BN_free(dst);
            BN_free(q);
            BN_CTX_free(ctx);
        }
    }

    /// Value-identity check across a change to the signature's order arithmetic.
    ///
    /// DSA has no interface for supplying a nonce or blinding factor, so a
    /// cross-implementation byte comparison is impossible. The test-only
    /// deterministic source can, however, pin the two internal draws, which makes
    /// the whole signing operation a deterministic function of the key and digest.
    /// The recorded `r`/`s` bytes below were captured from the pre-change
    /// implementation (the `BN_mod_mul` reductions) with this same seed; a
    /// representation that computes the same residues must reproduce them exactly,
    /// so a changed value anywhere in the chain is a hard failure rather than a
    /// signature that merely verifies.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn dsa_sign_fixed_draw_matches_the_recorded_reduction() {
        use crate::bn::bignum::BN_hex2bn;
        use crate::dsa::object::{DSA_set0_key, DSA_set0_pqg};
        use crate::dsa::sign::{DSA_SIG_free, DSA_SIG_get0, DSA_do_sign};
        use crate::dsa::vrf::DSA_do_verify;
        use crate::rand::rand_lib::deterministic_test_source;

        // `courts/phase17/fixtures/dsa-key.pem` (1024-bit p, 224-bit q).
        const P: &core::ffi::CStr = c"fed9f0e3065a87eb5d8f22dda84343b6b511f03039652b103a794654abb99a9fe4e83f44b2ad3695da689a26ef6204932d1fc347a1bf25c89b5f13efcd7bf9174d4964ef4733ef71cb4312ecc233b45ccab0ddfc1084ff3748b4a6c5721aa86f903b915725732a1f6de561c0ec0b97c00f470a7b2af82a8783406d58bd98fcdb";
        const Q: &core::ffi::CStr = c"faa892ea39244bc4701fdbd3a1afa82e75ea10e36e095c4fc9df5279";
        const G: &core::ffi::CStr = c"b0fb0d1679b56cbcf62709ae4c6891e57acdf1e8ef56f4b3e26da747bc40b8db3efda4a67b200b6fa98c41a0719be52bc2867c44ee72dffc669a87f790146afc4438153bd753991ace262135e899b73a0fd3f4ad3a31199e7f80b842205562d29eef74150883e2d6c8c74b601f37ba2c5aa08a2f4c0b80abee300796dbbda858";
        const X: &core::ffi::CStr = c"74dc933accd915e4446fdc8cbfe569f984f9dd7976030e1e4c06a8a9";
        const Y: &core::ffi::CStr = c"0a7ec3f036cc0f20bcd26a68aa2b0bc8c357b48ddf3227a387c97c4f2c3ed07c8a6533d377da1cbd79917c48ba1f85e97a6154d74e7d7db5495cf13e776858ec3bbe41dd75af8e07c253a1627b7532c503edde681d5d404d8775b3e36bb313255d761965c8da4b2250ef2c878d265ca997288c50a32cb45f60aebac16a2b40ed";
        // Captured from the pre-change build with `arm(0x5a5a_1f1f_c3c3_0909)`.
        const EXPECTED_R: &str = "d75432715ae9e0f15f9dfb2c00ecc498bdade11de0cc544a6edfab49";
        const EXPECTED_S: &str = "8d4bfd9c6c70796bcef82afbfa8c4ed0dc40aeeab4ff150d0e932a1f";

        let dgst: [u8; 20] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c,
        ];

        fn hex_order(b: *const BigNum) -> String {
            let mut bytes = [0u8; 28];
            // SAFETY: `b` is a live `BIGNUM` this test owns and `bytes` is the
            // order's byte length (28 for the fixture's 224-bit q).
            let n = unsafe { crate::bn::bignum::BN_bn2bin(b, bytes.as_mut_ptr()) };
            assert_eq!(n, 28);
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        // SAFETY: every object below is this test's own, null-checked, and the key
        // parameters are the fixture's.
        unsafe {
            let dsa = DSA_new();
            assert!(!dsa.is_null());
            let mut p: *mut BigNum = ptr::null_mut();
            let mut q: *mut BigNum = ptr::null_mut();
            let mut g: *mut BigNum = ptr::null_mut();
            let mut x: *mut BigNum = ptr::null_mut();
            let mut y: *mut BigNum = ptr::null_mut();
            assert!(BN_hex2bn(ptr::addr_of_mut!(p), P.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(q), Q.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(g), G.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(x), X.as_ptr()) != 0);
            assert!(BN_hex2bn(ptr::addr_of_mut!(y), Y.as_ptr()) != 0);
            assert_eq!(DSA_set0_pqg(dsa, p, q, g), 1);
            assert_eq!(DSA_set0_key(dsa, y, x), 1);

            let sig = {
                let _source = deterministic_test_source::arm(0x5a5a_1f1f_c3c3_0909);
                DSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, dsa)
            };
            assert!(!sig.is_null(), "the fixed-draw sign must succeed");

            let mut r: *const BigNum = ptr::null();
            let mut s: *const BigNum = ptr::null();
            DSA_SIG_get0(sig, ptr::addr_of_mut!(r), ptr::addr_of_mut!(s));
            assert!(!r.is_null() && !s.is_null());
            let (produced_r, produced_s) = (hex_order(r), hex_order(s));
            println!("fixed-draw r={produced_r} s={produced_s}");
            assert_eq!(
                (produced_r.as_str(), produced_s.as_str()),
                (EXPECTED_R, EXPECTED_S)
            );
            assert_eq!(
                DSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, dsa),
                1,
                "the recorded signature verifies against its key"
            );

            DSA_SIG_free(sig);
            DSA_free(dsa);
        }
    }
}
