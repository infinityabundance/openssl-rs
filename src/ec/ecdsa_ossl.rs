//! `crypto/ec/ecdsa_ossl.c` — the `ossl_ecdsa_*` signature entry points, Phase 8.7.
//!
//! Five hundred and forty-seven lines: **nine internals** plus the unit's static `ecdsa_sign_setup`.
//! Three of the nine are the `ecdsa_sign_setup`/`ecdsa_sign_sig`/`ecdsa_verify_sig` columns of every
//! landed `EC_METHOD`, and each dispatches to the table's own callback; the three `_simple_` ones
//! are the implementations those columns name; the remaining three — `ossl_ecdsa_sign`,
//! `ossl_ecdsa_deterministic_sign` and `ossl_ecdsa_verify` — are the `EC_KEY_METHOD` row's three
//! entry points, which take an `int type` the tables' columns do not have.
//!
//! ## The two things the crate reaches for and does not build, named with their coordinates
//!
//! * **The `top`-fixup BN family.** `ossl_ecdsa_simple_sign_sig` computes its signature through
//!   `bn_to_mont_fixed_top`, `bn_mul_mont_fixed_top` and `bn_mod_add_fixed_top`
//!   (`crypto/bn/bn_mont.c`, `crypto/bn/bn_mod.c`). This crate models the fixed-top discipline
//!   with the same representation-preserving helpers the RSA CRT path uses
//!   (`bn::mont::to_montgomery_fixed_width`, `bn::mont::mod_mul_montgomery_fixed_width` and
//!   `bn::arith::mod_add_reduced_ct_fixed`, stored through
//!   `bn::bignum::store_consttime_fixed`), so every intermediate keeps the order's public word
//!   count and only the final `BN_mod_mul_montgomery` normalises, exactly at the authority's
//!   boundary. Unlike `BN_mod_add`, the fixed add requires both addends reduced, so the digest
//!   is reduced into `[0, q)` before the add; the digest is public, so that reduction's control
//!   flow is public (see the site comment), while the add itself is fixed-pattern over the
//!   order's limb count.
//! * **The DER codec.** `ossl_ecdsa_sign` and `ossl_ecdsa_verify` reach `ECDSA_size`,
//!   `i2d_ECDSA_SIG` and `d2i_ECDSA_SIG`, all three of which are `crypto/ec/ec_asn1.c`'s — 8.8's
//!   stratum, and outside the plan's closure. They are **imported from their eventual crate path**
//!   ([`crate::ec::asn1`], following `ec_curve.c` -> [`crate::ec::curve`]) rather than stubbed, so
//!   the reference is a named one and its absence is an unresolved import rather than a link-time
//!   surprise. The `ECDSA_SIG` object's own four accessors (`ECDSA_SIG_new`/`_free`/`_set0`/`_get0`)
//!   are landed in [`crate::ec::ecdsa`] beside the sign/verify wrappers, because the object is what
//!   those wrappers return and nothing here builds a second definition of it.
//!
//! ## The deterministic-nonce arm is D333's recorded reduction
//!
//! `ecdsa_sign_setup`'s `nonce_type == 1` arm calls `ossl_gen_deterministic_nonce_rfc6979`
//! (`crypto/deterministic_nonce.c:181`), whose first act is a fetch of the `HMAC-DRBG-KDF` row this
//! crate's default provider does not publish. The arm therefore answers 0 through the authority's
//! own `EC_R_RANDOM_NUMBER_GENERATION_FAILED` refusal, exactly as `src/dsa/ossl.rs` does for
//! `dsa_sign_setup`, and the coordinate is named at the site rather than the arm being dropped.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void};
use core::ptr;

use crate::asn1::owned::OwnedBlock;
use crate::bn::arith::{mod_add_reduced_ct_fixed, BN_mod_mul, BN_nnmod, BN_rshift, BN_ucmp};
use crate::bn::bignum::{
    as_mut, as_ref, magnitude, ossl_bn_is_word_fixed_top, store_consttime_fixed, BN_bin2bn,
    BN_clear_free, BN_copy, BN_is_negative, BN_is_zero, BN_new, BN_num_bits, BN_secure_new,
    BN_set_bit, BigNum,
};
use crate::bn::ctx::{BN_CTX_end, BN_CTX_free, BN_CTX_get, BN_CTX_new_ex, BN_CTX_start, BnCtx};
use crate::bn::mont::BN_mod_mul_montgomery;
use crate::bn::rand::{ossl_bn_gen_dsa_nonce_fixed_top, ossl_bn_priv_rand_range_fixed_top};
use crate::ec::asn1::{d2i_ECDSA_SIG, i2d_ECDSA_SIG, ECDSA_size};
use crate::ec::ecdsa::{ECDSA_SIG_free, ECDSA_SIG_new, ECDSA_do_sign_ex, ECDSA_do_verify};
use crate::ec::key::{
    EC_KEY_can_sign, EC_KEY_get0_group, EC_KEY_get0_private_key, EC_KEY_get0_public_key,
};
use crate::ec::lib::{
    ossl_ec_group_do_inverse_ord, ossl_ec_group_do_inverse_ord_fixed_top, EC_GROUP_get0_order,
    EC_POINT_free, EC_POINT_get_affine_coordinates, EC_POINT_mul, EC_POINT_new,
};
use crate::ec::p256::fixed_base::TypedSetup;
use crate::ec::{ec_point_is_compat, EcKey, EcPoint, EcdsaSig};
use crate::runtime::err::err_sites;
use crate::runtime::err::raise_site;

/// The translation-unit coordinate the one `OPENSSL_free` in this unit is attributed to, as the
/// allocator reports it: `OPENSSL_free(der)` is a macro expanded at `ecdsa_ossl.c:437`, so
/// `OPENSSL_FILE` there is this unit's own path.
const FILE: *const c_char = c"../../src/openssl-3.6.4/crypto/ec/ecdsa_ossl.c".as_ptr();

/// `MIN_ECDSA_SIGN_ORDERBITS` — `crypto/ec/ecdsa_ossl.c:24`. The floor below which `ecdsa_sign_setup`
/// refuses rather than risking the pre-allocation loop never terminating.
const MIN_ECDSA_SIGN_ORDERBITS: c_int = 64;
/// `MAX_ECDSA_SIGN_RETRIES` — `crypto/ec/ecdsa_ossl.c:31`. "Multiple retries would indicate that
/// something is wrong with the group parameters (which would normally only happen with a bad custom
/// group)."
const MAX_ECDSA_SIGN_RETRIES: c_int = 8;

extern "C" {
    /// `int memcmp(const void *, const void *, size_t)`.
    fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
}

/// `int ossl_ecdsa_sign_setup(EC_KEY *eckey, BN_CTX *ctx_in, BIGNUM **kinvp, BIGNUM **rp)` —
/// `crypto/ec/ecdsa_ossl.c:39-48`. Internal.
///
/// The `ecdsa_sign_setup` column of every landed `EC_METHOD`: a table without one raises
/// `EC_R_CURVE_DOES_NOT_SUPPORT_ECDSA` rather than answering.
///
/// # Safety
///
/// `eckey` is a live key with a group; `kinvp` and `rp` are writable; `ctx_in` is NULL or a live
/// `BN_CTX`.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_sign_setup(
    eckey: *mut EcKey,
    ctx_in: *mut BnCtx,
    kinvp: *mut *mut BigNum,
    rp: *mut *mut BigNum,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        match (*(*eckey).group)
            .meth
            .as_ref()
            .and_then(|m| m.ecdsa_sign_setup)
        {
            // SAFETY: the table's own callback, handed the caller's four arguments unchanged.
            Some(setup) => setup(eckey, ctx_in, kinvp, rp),
            None => {
                // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:43`,
                // EC_R_CURVE_DOES_NOT_SUPPORT_ECDSA).
                raise_site(&err_sites::ECDSA_OSSL_43);
                0
            }
        }
    }
}

/// `ECDSA_SIG *ossl_ecdsa_sign_sig(const unsigned char *dgst, int dgst_len, const BIGNUM *in_kinv,
/// const BIGNUM *in_r, EC_KEY *eckey)` — `crypto/ec/ecdsa_ossl.c:50-61`. Internal.
///
/// The `ecdsa_sign_sig` column of every landed `EC_METHOD`.
///
/// # Safety
///
/// `dgst` is readable for `dgst_len`; `in_kinv`/`in_r` are NULL or live; `eckey` is a live key with
/// a group behind a table that has an `ecdsa_sign_sig`.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_sign_sig(
    dgst: *const c_uchar,
    dgst_len: c_int,
    in_kinv: *const BigNum,
    in_r: *const BigNum,
    eckey: *mut EcKey,
) -> *mut EcdsaSig {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        match (*(*eckey).group)
            .meth
            .as_ref()
            .and_then(|m| m.ecdsa_sign_sig)
        {
            // SAFETY: the table's own callback, handed the caller's five arguments unchanged.
            Some(sign_sig) => sign_sig(dgst, dgst_len, in_kinv, in_r, eckey),
            None => {
                // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:55`,
                // EC_R_CURVE_DOES_NOT_SUPPORT_ECDSA).
                raise_site(&err_sites::ECDSA_OSSL_55);
                ptr::null_mut()
            }
        }
    }
}

/// `int ossl_ecdsa_verify_sig(const unsigned char *dgst, int dgst_len, const ECDSA_SIG *sig,
/// EC_KEY *eckey)` — `crypto/ec/ecdsa_ossl.c:63-72`. Internal.
///
/// The `ecdsa_verify_sig` column of every landed `EC_METHOD`.
///
/// # Safety
///
/// `dgst` is readable for `dgst_len`; `sig` is a live signature; `eckey` is a live key with a group
/// behind a table that has an `ecdsa_verify_sig`.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_verify_sig(
    dgst: *const c_uchar,
    dgst_len: c_int,
    sig: *const EcdsaSig,
    eckey: *mut EcKey,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        match (*(*eckey).group)
            .meth
            .as_ref()
            .and_then(|m| m.ecdsa_verify_sig)
        {
            // SAFETY: the table's own callback, handed the caller's four arguments unchanged.
            Some(verify_sig) => verify_sig(dgst, dgst_len, sig, eckey),
            None => {
                // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:67`,
                // EC_R_CURVE_DOES_NOT_SUPPORT_ECDSA).
                raise_site(&err_sites::ECDSA_OSSL_67);
                0
            }
        }
    }
}

/// `int ossl_ecdsa_sign(int type, const unsigned char *dgst, int dlen, unsigned char *sig,
/// unsigned int *siglen, const BIGNUM *kinv, const BIGNUM *r, EC_KEY *eckey)` —
/// `crypto/ec/ecdsa_ossl.c:74-93`. Internal.
///
/// The `sign` column of `EC_KEY_METHOD`. `sig == NULL` with no `(kinv, r)` pair is the **sizing
/// call**: it writes `ECDSA_size(eckey)` into `*siglen` and answers 1 without signing anything.
///
/// `i2d_ECDSA_SIG(s, sig != NULL ? &sig : NULL)` passes the address of its own `sig` parameter
/// rather than the caller's buffer variable, which is the authority's spelling and is transcribed
/// with a local of the same name.
///
/// **Deliberate divergence (FRC-3 item 7.7, `AGENTS.md` §17).** The authority assigns the
/// encoder's `-1` to the `unsigned int` `*siglen` and returns success, leaving the caller with
/// `UINT_MAX` as the length of a buffer `ECDSA_size` sized. That is a caller-facing defect, not
/// a compatibility obligation, so an encoder refusal is reported instead: `*siglen = 0` and
/// return 0. `r` and `s` come from signing and are non-negative, so the reachable refusal is an
/// allocation failure, and the seam has already raised `ERR_R_MALLOC_FAILURE`.
///
/// # Safety
///
/// `dgst` is readable for `dlen`; `sig` is NULL or writable; `siglen` is writable; `eckey` is a live
/// key.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_sign(
    _type: c_int,
    dgst: *const c_uchar,
    dlen: c_int,
    sig: *mut c_uchar,
    siglen: *mut c_uint,
    kinv: *const BigNum,
    r: *const BigNum,
    eckey: *mut EcKey,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if sig.is_null() && (kinv.is_null() || r.is_null()) {
            *siglen = ECDSA_size(eckey) as c_uint;
            return 1;
        }

        let s = ECDSA_do_sign_ex(dgst, dlen, kinv, r, eckey);
        if s.is_null() {
            *siglen = 0;
            return 0;
        }
        let mut sigp: *mut c_uchar = sig;
        let encoded = i2d_ECDSA_SIG(
            s,
            if !sig.is_null() {
                &raw mut sigp
            } else {
                ptr::null_mut()
            },
        );
        ECDSA_SIG_free(s);
        // DELIBERATE DIVERGENCE (FRC-3 item 7.7, AGENTS.md §17): report the encoder
        // refusal rather than the authority's success with `*siglen = UINT_MAX`.
        if encoded < 0 {
            *siglen = 0;
            return 0;
        }
        *siglen = encoded as c_uint;
        1
    }
}

/// True when the `ECDSA_do_sign_ex` dispatch would reach [`ossl_ecdsa_simple_sign_sig`] for this
/// key: the default `EC_KEY_METHOD` (`sign_sig = ossl_ecdsa_sign_sig`) over a group method whose
/// `ecdsa_sign_sig` is the simple body. Only then can the deterministic entry hand the typed nonce
/// to [`sign_sig_impl`] directly and stay byte-for-byte equivalent to the `BIGNUM` re-entry.
///
/// `eckey` is a live key, borrowed for the call.
fn sign_dispatch_is_default(eckey: &EcKey) -> bool {
    // SAFETY: a live `EcKey`'s group and method pointers are NULL or live
    // objects it references; every read below is guarded by a null check.
    unsafe {
        let key = eckey;
        if key.meth.is_null() {
            return false;
        }
        if !(*key.meth).sign_sig.is_some_and(|f| {
            core::ptr::fn_addr_eq(f, ossl_ecdsa_sign_sig as crate::ec::EcKeySignSigFn)
        }) {
            return false;
        }
        if key.group.is_null() {
            return false;
        }
        let group_meth = (*key.group).meth;
        if group_meth.is_null() {
            return false;
        }
        (*group_meth).ecdsa_sign_sig.is_some_and(|f| {
            core::ptr::fn_addr_eq(f, ossl_ecdsa_simple_sign_sig as crate::ec::EcKeySignSigFn)
        })
    }
}

/// `int ossl_ecdsa_deterministic_sign(const unsigned char *dgst, int dlen, unsigned char *sig,
/// unsigned int *siglen, EC_KEY *eckey, unsigned int nonce_type, const char *digestname,
/// OSSL_LIB_CTX *libctx, const char *propq)` — `crypto/ec/ecdsa_ossl.c:95-130`. Internal.
///
/// The deterministic signature path the provider calls; it takes the long `ecdsa_sign_setup` with a
/// nonce type and a digest name. When the default signing dispatch is in effect it threads the
/// typed nonce hand-off straight into [`sign_sig_impl`], so the crate-produced inverse never becomes
/// a normalised `BIGNUM`; on any custom method/curve it keeps the `BIGNUM` re-entry. Its one
/// reachable `nonce_type == 1` arm on this crate is D333's reduction (see the module documentation).
///
/// **Deliberate divergence (FRC-3 item 7.7, `AGENTS.md` §17).** The authority assigns the
/// encoder's `-1` to the `unsigned int` `*siglen` and still returns 1, so the provider forwards
/// `UINT_MAX` as the signature length. An encoder refusal is reported instead: `*siglen` stays
/// 0 and the entry returns 0. The reachable refusal is an allocation failure (signing's `r` and
/// `s` are non-negative), and the seam has already raised `ERR_R_MALLOC_FAILURE`.
///
/// # Safety
///
/// `dgst` is readable for `dlen`; `sig` is writable; `siglen` is writable; `eckey` is a live key;
/// `digestname`/`propq` are NULL or NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_deterministic_sign(
    dgst: *const c_uchar,
    dlen: c_int,
    sig: *mut c_uchar,
    siglen: *mut c_uint,
    eckey: *mut EcKey,
    nonce_type: c_uint,
    digestname: *const c_char,
    libctx: *mut c_void,
    propq: *const c_char,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let mut kinv: *mut BigNum = ptr::null_mut();
        let mut r: *mut BigNum = ptr::null_mut();
        let mut ret: c_int = 0;

        if sig.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:106`,
            // ERR_R_PASSED_NULL_PARAMETER).
            raise_site(&err_sites::ECDSA_OSSL_106);
            return 0;
        }
        if digestname.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:110`, EC_R_INVALID_DIGEST).
            raise_site(&err_sites::ECDSA_OSSL_110);
            return 0;
        }

        *siglen = 0;
        // Thread the typed nonce hand-off only when the dispatch below is our own
        // simple signing body. A caller that installed a custom `EC_KEY_METHOD` or
        // a custom curve method expects the `BIGNUM` `(kinv, r)` contract, so the
        // slot stays NULL and `ecdsa_sign_setup` keeps the generic path.
        let default_path = sign_dispatch_is_default(&*eckey);
        let mut typed_setup: Option<TypedSetup> = None;
        if ecdsa_sign_setup(
            eckey,
            ptr::null_mut(),
            &raw mut kinv,
            &raw mut r,
            dgst,
            dlen,
            nonce_type,
            digestname,
            libctx,
            propq,
            if default_path {
                &raw mut typed_setup
            } else {
                ptr::null_mut()
            },
        ) == 0
        {
            return 0;
        }

        // On the typed path `kinv` is NULL and `r` is the published component. The
        // body copies `r` (the entry keeps ownership) and consumes the typed
        // inverse directly, so no `BIGNUM` `k⁻¹` is built and no `stage_limbs` read
        // of a crate-produced secret occurs. The generic arm re-enters exactly as
        // before.
        let s = if let Some(setup) = typed_setup.take() {
            sign_sig_impl(
                dgst,
                dlen,
                ptr::null(),
                ptr::null(),
                eckey,
                Some(PresetTyped { setup, r }),
            )
        } else {
            ECDSA_do_sign_ex(dgst, dlen, kinv, r, eckey)
        };
        if s.is_null() {
            BN_clear_free(kinv);
            BN_clear_free(r);
            return ret;
        }

        let mut sigp: *mut c_uchar = sig;
        let encoded = i2d_ECDSA_SIG(s, &raw mut sigp);
        ECDSA_SIG_free(s);
        // DELIBERATE DIVERGENCE (FRC-3 item 7.7, AGENTS.md §17): a refused encoding
        // is an error, never the authority's success with `*siglen = UINT_MAX`.
        if encoded < 0 {
            *siglen = 0;
            BN_clear_free(kinv);
            BN_clear_free(r);
            return ret;
        }
        *siglen = encoded as c_uint;
        ret = 1;
        BN_clear_free(kinv);
        BN_clear_free(r);
        ret
    }
}

/// `static int ecdsa_sign_setup(EC_KEY *eckey, BN_CTX *ctx_in, BIGNUM **kinvp, BIGNUM **rp,
/// const unsigned char *dgst, int dlen, unsigned int nonce_type, const char *digestname,
/// OSSL_LIB_CTX *libctx, const char *propq)` — `crypto/ec/ecdsa_ossl.c:132-259`. The unit's static.
///
/// The nonce's two nested loops: the inner one redraws while `k == 0` (`ossl_bn_is_word_fixed_top`),
/// the outer one recomputes while `r == 0`. Both temporaries are pre-grown to `order_bits` through
/// `BN_set_bit`, which allocates the words rather than setting a value — the authority's comment
/// says so and it is the reason `order_bits < MIN_ECDSA_SIGN_ORDERBITS` refuses before the loop.
///
/// The `dgst != NULL` arm splits on `nonce_type`: 1 is the RFC 6979 deterministic nonce (D333's
/// reduction), 0 the DSA-style random-from-digest nonce. A NULL `dgst` draws from the range.
///
/// # Safety
///
/// `eckey` is NULL or a live key; `ctx_in` is NULL or a live `BN_CTX`; `kinvp`/`rp` are distinct
/// writable slots, and the values they point at (when non-NULL) are distinct owned `BIGNUM`s or
/// NULL. The call clears and replaces `*kinvp`/`*rp`, so two slots that aliased each other (or two
/// slots holding the same `BIGNUM`) would be a double release. `dgst` is NULL or readable for
/// `dlen` bytes when `dlen` is positive; `digestname`/`propq` are NULL or NUL-terminated.
///
/// `typed_setup` is the **internal typed hand-off**. It is non-NULL for
/// `ossl_ecdsa_simple_sign_sig` and for `ossl_ecdsa_deterministic_sign` when the
/// default signing dispatch is in effect; in both cases the consumer cannot
/// observe a `BIGNUM` `k⁻¹`. The ABI entry point `ossl_ecdsa_simple_sign_setup`
/// behind `ECDSA_sign_setup`, and a deterministic entry over a custom key or
/// curve method, pass NULL and therefore keep the `BIGNUM` path below unchanged.
/// A non-NULL slot receives
/// the typed `k⁻¹` (and, when the typed comb is admitted, the typed
/// `r = x(k·G) mod n`) on success and `*kinvp` is left NULL, so no `BIGNUM` `k⁻¹`
/// is ever written; the published `r` `BIGNUM` is still written, as the output
/// boundary. On any other outcome the slot is untouched and the generic sequence
/// runs exactly as before. It is NULL or a writable slot.
#[allow(clippy::too_many_arguments)] // the authority's own static, `ecdsa_ossl.c:33`'s ten-parameter declaration, whose `digestname`/`libctx`/`propq` tail is read only in the `nonce_type == 1` arm -- and that arm is D333's recorded reduction, which is why three of the names are `_`-prefixed; the reader who lands `ossl_gen_deterministic_nonce_rfc6979` is the one who un-prefixes them
unsafe fn ecdsa_sign_setup(
    eckey: *mut EcKey,
    ctx_in: *mut BnCtx,
    kinvp: *mut *mut BigNum,
    rp: *mut *mut BigNum,
    dgst: *const c_uchar,
    dlen: c_int,
    nonce_type: c_uint,
    _digestname: *const c_char,
    _libctx: *mut c_void,
    _propq: *const c_char,
    typed_setup: *mut Option<TypedSetup>,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let mut ctx: *mut BnCtx;
        let mut k: *mut BigNum;
        let mut r: *mut BigNum;
        let mut tmp_point: *mut EcPoint = ptr::null_mut();
        let mut ret: c_int = 0;

        if eckey.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:148`,
            // ERR_R_PASSED_NULL_PARAMETER).
            raise_site(&err_sites::ECDSA_OSSL_148);
            return 0;
        }
        let group = EC_KEY_get0_group(eckey);
        if group.is_null() {
            raise_site(&err_sites::ECDSA_OSSL_148);
            return 0;
        }
        let priv_key = EC_KEY_get0_private_key(eckey);
        if priv_key.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:152`, EC_R_MISSING_PRIVATE_KEY).
            raise_site(&err_sites::ECDSA_OSSL_152);
            return 0;
        }

        if EC_KEY_can_sign(eckey) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:157`,
            // EC_R_CURVE_DOES_NOT_SUPPORT_SIGNING).
            raise_site(&err_sites::ECDSA_OSSL_157);
            return 0;
        }

        ctx = ctx_in;
        if ctx.is_null() {
            ctx = BN_CTX_new_ex((*eckey).libctx);
            if ctx.is_null() {
                // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:163`, ERR_R_BN_LIB).
                raise_site(&err_sites::ECDSA_OSSL_163);
                return 0;
            }
        }

        /*
         * Design B step 3 — nonce-draw admission.
         *
         * On the internal path (`typed_setup != NULL`) with a canonical private
         * scalar and a group/kernel for which the typed comb, inverse and signing
         * arm are all taken, the nonce is drawn directly as a fixed-width scalar
         * (see `draw_typed_nonce`). No `BIGNUM` `k` is then allocated or written.
         *
         * `typed_private` is `None` for every other curve, every non-admitted key
         * and every method/kernel the typed pipeline refuses; the whole generic
         * `BIGNUM` sequence below then runs byte for byte as before. The value is
         * fixed for the whole function (nothing here depends on a drawn nonce).
         *
         * `typed_disabled` is a test-only control that makes the pre-change
         * generic sequence reachable in the same build, so a test can compare the
         * two paths on identical inputs.
         */
        #[cfg(test)]
        let typed_disabled = crate::ec::p256::fixed_base::probe::typed_disabled();
        #[cfg(not(test))]
        let typed_disabled = false;
        let wants_typed = !typed_setup.is_null() && !typed_disabled;
        // One admission of `d`: `adopts_scalar` checks its fixed-width shape
        // once. When the fully typed nonce path is available, that same value is
        // imported for the signing arm through `TypedSetup::typed_d`, so `d` is
        // not re-imported there. The shape is constant for a standard key; there
        // is no canonical-range predicate (the typed reduction matches the
        // authority's Montgomery product — see `LEAKAGE-MODEL.md` §3.7).
        let want_typed = wants_typed && crate::ec::p256::fixed_base::adopts_scalar(&*priv_key);
        let mut typed_private =
            if want_typed && crate::ec::p256::fixed_base::typed_nonce_admits(&*group) {
                crate::ec::p256::fixed_base::admit_private_scalar(&*priv_key)
            } else {
                None
            };

        k = if typed_private.is_some() {
            ptr::null_mut()
        } else {
            BN_secure_new() /* this value is later returned in *kinvp */
        };
        r = BN_new(); /* this value is later returned in *rp */
        let x: *mut BigNum = BN_new();
        if (typed_private.is_none() && k.is_null()) || r.is_null() || x.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:172`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_172);
            return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
        }
        tmp_point = EC_POINT_new(group);
        if tmp_point.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:176`, ERR_R_EC_LIB).
            raise_site(&err_sites::ECDSA_OSSL_176);
            return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
        }

        let order = EC_GROUP_get0_order(group);
        if order.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:181`, ERR_R_EC_LIB).
            raise_site(&err_sites::ECDSA_OSSL_181);
            return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
        }

        /* Preallocate space */
        let order_bits = BN_num_bits(order);
        /* Check the number of bits here so that an infinite loop is not possible */
        if order_bits < MIN_ECDSA_SIGN_ORDERBITS
            || (typed_private.is_none() && BN_set_bit(k, order_bits) == 0)
            || BN_set_bit(r, order_bits) == 0
            || BN_set_bit(x, order_bits) == 0
        {
            return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
        }

        // `want_typed`/`typed_private` are fixed for the whole loop (nothing they
        // depend on changes while a nonce is drawn).
        let mut typed_nonce: Option<crate::ec::p256::fixed_base::TypedNonce> = None;

        loop {
            /*
             * Design B step 3 — typed nonce draw.
             *
             * The nonce is drawn as fixed-width bytes and admitted directly as a
             * `P256Scalar`; no `BIGNUM` `k` exists on this path. The draw
             * reproduces the authority's two byte generators and their rejection
             * bounds exactly (64 KDF candidates, 100 range draws), and the range
             * test is the same `value < order` decision on the typed value. A
             * zero candidate is accepted by that decision — exactly as the
             * authority's draws accept it — and redrawn here by the same outer
             * branch the generic `k == 0` test selects.
             */
            if typed_private.is_some() {
                // The KDF consumes the raw fixed-width scalar (the authority's
                // `BN_bn2binpad(d, 96)`), not the reduced `P256Scalar` the
                // signing arm uses. `admit_private_scalar` already established
                // the shape, so this cannot be `None`; report the authority's
                // generation failure rather than invent a value if it ever is.
                let Some(d_kdf) = crate::ec::p256::fixed_base::private_scalar_kdf_input(&*priv_key)
                else {
                    raise_site(&err_sites::ECDSA_OSSL_214);
                    return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
                };
                let Some(k_scalar) = crate::ec::p256::fixed_base::draw_typed_nonce(
                    &d_kdf,
                    dgst,
                    if dlen > 0 { dlen as usize } else { 0 },
                    nonce_type,
                    ctx,
                ) else {
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:214`,
                    // EC_R_RANDOM_NUMBER_GENERATION_FAILED).
                    raise_site(&err_sites::ECDSA_OSSL_214);
                    return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
                };
                if k_scalar.is_zero_mask() != 0 {
                    // The authority's inner `do { ... } while (k == 0)` redraw.
                    continue;
                }
                let Some(r_typed) = crate::ec::p256::fixed_base::typed_base_mul_x(&k_scalar) else {
                    // Unreachable: `typed_private` admission requires the
                    // Montgomery field kernel. Report the multiplication
                    // coordinate rather than invent a value.
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:221`, ERR_R_EC_LIB).
                    raise_site(&err_sites::ECDSA_OSSL_221);
                    return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
                };
                #[cfg(test)]
                let forced_zero = crate::ec::p256::fixed_base::probe::take_forced_r_zero();
                #[cfg(not(test))]
                let forced_zero = false;
                if r_typed.is_zero_mask() != 0 || forced_zero {
                    // A rejected `r` redraws the nonce, exactly as the generic
                    // `r == 0` branch below does.
                    continue;
                }
                typed_nonce = Some(crate::ec::p256::fixed_base::TypedNonce::new(
                    k_scalar, r_typed,
                ));
                break;
            }

            /* get random or deterministic value of k */
            loop {
                let res: c_int;

                if !dgst.is_null() {
                    if nonce_type == 1 {
                        // D333's recorded reduction: the authority calls
                        // `ossl_gen_deterministic_nonce_rfc6979` (`crypto/deterministic_nonce.c:181`)
                        // here, whose first act is a fetch of the HMAC-DRBG-KDF row this crate's
                        // default provider does not publish, so a faithful transcription answers 0
                        // through the same `EC_R_RANDOM_NUMBER_GENERATION_FAILED` refusal. See
                        // `src/dsa/ossl.rs`'s header and the module documentation above.
                        res = 0;
                    } else {
                        res = ossl_bn_gen_dsa_nonce_fixed_top(
                            k,
                            order,
                            priv_key,
                            dgst,
                            if dlen > 0 { dlen as usize } else { 0 },
                            ctx,
                        );
                    }
                } else {
                    res = ossl_bn_priv_rand_range_fixed_top(k, order, 0, ctx);
                }
                if res == 0 {
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:214`,
                    // EC_R_RANDOM_NUMBER_GENERATION_FAILED).
                    raise_site(&err_sites::ECDSA_OSSL_214);
                    return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
                }
                if ossl_bn_is_word_fixed_top(k, 0) == 0 {
                    break;
                }
            }

            /*
             * Design B step 2 — the generic `x(k·G) mod n`.
             *
             * The typed residue is produced only by the fully typed nonce draw
             * above (`typed_private.is_some()`). The former mixed adoption of a
             * `BIGNUM` nonce is removed: whenever this branch is reachable, the
             * typed comb cannot run for that nonce (a method-provided `mul`, or a
             * field kernel that is not the Montgomery one), so the adoption could
             * never produce a typed `r`; its only effect was a secret-length
             * staging read of `k` (`LEAKAGE-MODEL.md` §3.9). Removing it
             * eliminates that read rather than leaving it latent.
             *
             * `r == 0` is the authority's redraw condition. The accept/redraw
             * branch is on the published component, so it reveals public output,
             * not a secret.
             */
            /* compute r the x-coordinate of generator * k */
            if EC_POINT_mul(group, tmp_point, k, ptr::null(), ptr::null(), ctx) == 0 {
                // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:221`, ERR_R_EC_LIB).
                raise_site(&err_sites::ECDSA_OSSL_221);
                return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
            }

            if EC_POINT_get_affine_coordinates(group, tmp_point, x, ptr::null_mut(), ctx) == 0 {
                // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:226`, ERR_R_EC_LIB).
                raise_site(&err_sites::ECDSA_OSSL_226);
                return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
            }

            if BN_nnmod(r, x, order, ctx) == 0 {
                // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:231`, ERR_R_BN_LIB).
                raise_site(&err_sites::ECDSA_OSSL_231);
                return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
            }
            if BN_is_zero(r) == 0 {
                break;
            }
            // A rejected `r` redraws the nonce.
            continue;
        }

        /*
         * Design B step 2 — publish `r` at the output boundary.
         *
         * When the typed residue exists, the signature's first component is the
         * one-way declassification of the typed `r` into the `BIGNUM` the ABI
         * returns. The engine value is four limbs wide, and
         * `declassify_coordinate_fixed` writes all four: the installed length is
         * the public constant, not the position of `r`'s highest non-zero limb.
         * That removes the MECH-01 pre-publication length without normalising a
         * pending output (LEAKAGE-MODEL.md §5.4, measured 2026-11-30). The value
         * is byte-identical through every public operation, which the
         * fixed-width enumeration test checks. This is the only place the typed
         * `r` becomes a `BIGNUM`, and the value is never read back into the typed
         * interior.
         */
        if let Some(nonce) = typed_nonce.as_ref() {
            if let Some(r_typed) = nonce.r() {
                if !crate::ec::smpl::declassify_coordinate_fixed(&mut *r, &r_typed.to_canonical()) {
                    // The published component's write. `r` was pre-grown with
                    // `BN_set_bit(r, order_bits)`, so this cannot allocate; a
                    // refusal is reported at the generic reduction's coordinate.
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:231`, ERR_R_BN_LIB).
                    raise_site(&err_sites::ECDSA_OSSL_231);
                    return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
                }
            }
        }

        /*
         * INTERNAL TYPED HAND-OFF — the ABI boundary of Design B steps 1–2.
         *
         * `ossl_ecdsa_simple_sign_sig` passes a non-NULL `typed_setup` because on
         * that path the inverse (and, when the typed comb ran, `r`) is consumed by
         * a typed signing entry and no caller can observe a `BIGNUM` `k⁻¹`.
         * `ossl_ecdsa_deterministic_sign` also passes one when the default signing
         * dispatch is in effect, for the same reason. The remaining ABI entry
         * point — `ECDSA_sign_setup` through `ossl_ecdsa_simple_sign_setup`, and a
         * deterministic entry over a custom key or curve method — passes NULL and
         * keeps the `BIGNUM` path below unchanged, so a caller that supplied
         * `kinvp` still receives exactly the same value, with the same error
         * semantics.
         *
         * The typed values are produced only where the generic sequence would
         * have reached the typed kernels: the same group admission, no
         * method-provided `field_inverse_mod_ord`, `mont_data` present, and the
         * same operand-shape refusals. The private scalar is checked for the
         * fixed-width shape the typed *signing* entry adopts. Canonicality is not
         * checked: a four-limb `d >= n` is value-equivalent on both paths, because
         * the authority's Montgomery product reduces `d mod n` exactly as the
         * typed entry does (`LEAKAGE-MODEL.md` §3.7). A scalar that the typed entry
         * cannot stage (five limbs) keeps the `BIGNUM` nonce path end to end; the
         * signing arm then refuses a scalar wider than the order at the authority's
         * coordinate (§3.11). Otherwise the generic sequence below runs unchanged. `k`
         * is wiped here instead of at the end of the caller, since it is no longer
         * needed once its inverse is typed.
         */
        if let Some(nonce) = typed_nonce {
            /* clear old values if necessary */
            BN_clear_free(*rp);
            BN_clear_free(*kinvp);
            /* save the pre-computed r; k⁻¹ stays typed and never becomes a BIGNUM */
            *rp = r;
            *kinvp = ptr::null_mut();
            // Assignment drops (and therefore wipes) any previous typed value.
            // `typed_private` is the typed `d` this nonce's KDF consumed; it is
            // moved into the hand-off so the signing arm does not re-read `d`.
            *typed_setup = Some(nonce.into_setup(typed_private.take()));
            r = ptr::null_mut();
            BN_clear_free(k);
            k = ptr::null_mut();
            ret = 1;
            #[cfg(test)]
            crate::ec::p256::fixed_base::probe::record_typed_kinv();
            return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
        }

        /*
         * Compute the inverse of k at the order's public limb count.
         *
         * `k⁻¹` is secret-derived and is read again by the signing arm's
         * `s = s·k⁻¹` Montgomery product, whose `pad_to` copies `k⁻¹`'s stored
         * limb count. The generic `ossl_ec_group_do_inverse_ord` leaves that
         * count value-dependent (the Fermat ladder's normalising store), so the
         * copy count would be a function of the nonce inverse. The fixed-store
         * ladder variant stores at the modulus' public width instead, making the
         * later read public geometry; the value is unchanged. This is the same
         * per-call entry the SM2 signing equation (CT-SM2-PRODUCT-B) uses; the
         * shared normalising entry kept for verify is untouched.
         *
         * `k` is this call's fresh, uniquely-owned scratch, so the in-place base
         * staging the public-exponent arm performs is unobserved; it may alias
         * `res` (it is passed as both here), which that arm's contract allows.
         */
        if ossl_ec_group_do_inverse_ord_fixed_top(group, k, k, ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:238`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_238);
            return setup_err(ctx, ctx_in, k, r, x, tmp_point, ret);
        }

        /* clear old values if necessary */
        BN_clear_free(*rp);
        BN_clear_free(*kinvp);
        /* save the pre-computed values  */
        *rp = r;
        *kinvp = k;
        // The two values are handed to the caller; the `err:` label below must not release them.
        k = ptr::null_mut();
        r = ptr::null_mut();
        ret = 1;
        setup_err(ctx, ctx_in, k, r, x, tmp_point, ret)
    }
}

/// The authority's `err:` label of [`ecdsa_sign_setup`] (`ecdsa_ossl.c:249-258`).
///
/// On failure the two nonce values are cleared and freed; the context is released **only when this
/// call made it** (`ctx != ctx_in`), which is what the `ctx_in` argument is carried for. The point
/// and `X` are always released.
///
/// # Safety
///
/// Each pointer is NULL or is an object [`ecdsa_sign_setup`] holds; `ctx_in` is the caller's.
unsafe fn setup_err(
    ctx: *mut BnCtx,
    ctx_in: *mut BnCtx,
    k: *mut BigNum,
    r: *mut BigNum,
    x: *mut BigNum,
    tmp_point: *mut EcPoint,
    ret: c_int,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if ret == 0 {
            BN_clear_free(k);
            BN_clear_free(r);
        }
        if ctx != ctx_in {
            BN_CTX_free(ctx);
        }
        EC_POINT_free(tmp_point);
        BN_clear_free(x);
        ret
    }
}

/// `int ossl_ecdsa_simple_sign_setup(EC_KEY *eckey, BN_CTX *ctx_in, BIGNUM **kinvp, BIGNUM **rp)` —
/// `crypto/ec/ecdsa_ossl.c:261-266`. Internal. The `ecdsa_sign_setup` column every landed table
/// names: [`ecdsa_sign_setup`] with no digest and no nonce type.
///
/// # Safety
///
/// `eckey` is a live key with a private scalar; `ctx_in` is NULL or a live `BN_CTX`; `kinvp`/`rp`
/// are writable.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_simple_sign_setup(
    eckey: *mut EcKey,
    ctx_in: *mut BnCtx,
    kinvp: *mut *mut BigNum,
    rp: *mut *mut BigNum,
) -> c_int {
    // SAFETY: this function's own contract.
    unsafe {
        ecdsa_sign_setup(
            eckey,
            ctx_in,
            kinvp,
            rp,
            ptr::null(),
            0,
            0,
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            // ABI path: the caller's `kinvp` must receive a real `BIGNUM`.
            ptr::null_mut(),
        )
    }
}

/// `ECDSA_SIG *ossl_ecdsa_simple_sign_sig(const unsigned char *dgst, int dgst_len,
/// const BIGNUM *in_kinv, const BIGNUM *in_r, EC_KEY *eckey)` — `crypto/ec/ecdsa_ossl.c:268-409`.
/// Internal. The `ecdsa_sign_sig` column every landed table names.
///
/// The digest is truncated to the order's bit length — whole bytes first, then a right shift of
/// the remaining bits — before `s` is formed. The width comparison is performed in `i64`: the
/// authority's `8 * dgst_len` is a signed `int` multiply, so a `dgst_len` above `INT_MAX / 8` (or
/// near `INT_MIN`) is undefined behaviour there, while `i64` is the mathematical value intended.
/// The signature arithmetic itself is the Montgomery-domain
/// chain `s = (m + r·priv)·k⁻¹ mod n`, computed through the fixed-top wrappers this crate models
/// with their public equivalents (see the module documentation). The outer `do … while (1)` retries
/// on `s == 0`, refusing after `MAX_ECDSA_SIGN_RETRIES` and refusing immediately when the caller
/// supplied its own `(kinv, r)`.
///
/// # Safety
///
/// `dgst` is readable for `dgst_len`; `in_kinv`/`in_r` are NULL or live and are supplied together;
/// `eckey` is a live key with a group and a private scalar.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_simple_sign_sig(
    dgst: *const c_uchar,
    dgst_len: c_int,
    in_kinv: *const BigNum,
    in_r: *const BigNum,
    eckey: *mut EcKey,
) -> *mut EcdsaSig {
    // SAFETY: this function's own contract.
    unsafe { sign_sig_impl(dgst, dgst_len, in_kinv, in_r, eckey, None) }
}

/// A typed nonce hand-off pre-computed by [`ossl_ecdsa_deterministic_sign`].
///
/// The deterministic entry itself calls `ecdsa_sign_setup`, so it can hand the
/// typed inverse (and typed `r`) it produced straight to the signing body instead
/// of re-entering through `ECDSA_do_sign_ex` with a normalised `BIGNUM` `kinv`.
/// `r` is the published first component; the entry keeps ownership and the body
/// copies it, exactly as the caller-supplied `in_r` arm copies its operand.
struct PresetTyped {
    setup: TypedSetup,
    r: *const BigNum,
}

/// The shared body of [`ossl_ecdsa_simple_sign_sig`] and the deterministic entry.
///
/// `preset_typed` is `None` on every ABI path. When it is `Some`, the one
/// permitted attempt consumes the supplied typed nonce and `nonce_fixed` is true,
/// so an `s == 0` result raises `EC_R_NEED_NEW_SETUP_VALUES` exactly as the
/// caller-supplied `(kinv, r)` arm does instead of redrawing.
///
/// # Safety
///
/// The requirements are [`ossl_ecdsa_simple_sign_sig`]'s. In addition, when
/// `preset_typed` is `Some`, its `r` is a live `BIGNUM` that outlives the call and
/// its typed setup belongs to this call.
unsafe fn sign_sig_impl(
    dgst: *const c_uchar,
    dgst_len: c_int,
    in_kinv: *const BigNum,
    in_r: *const BigNum,
    eckey: *mut EcKey,
    preset_typed: Option<PresetTyped>,
) -> *mut EcdsaSig {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let mut ok: c_int = 0;
        let mut retries: c_int = 0;
        let mut kinv: *mut BigNum = ptr::null_mut();
        let mut m: *mut BigNum = ptr::null_mut();
        let mut ctx: *mut BnCtx = ptr::null_mut();
        let mut dgst_len = dgst_len;
        let mut preset_typed = preset_typed;
        // A caller-supplied `(kinv, r)` pair, or a pre-computed typed nonce, is
        // fixed: the authority raises `EC_R_NEED_NEW_SETUP_VALUES` on `s == 0`
        // rather than drawing a fresh nonce.
        let nonce_fixed = preset_typed.is_some() || (!in_kinv.is_null() && !in_r.is_null());

        let group = EC_KEY_get0_group(eckey);
        let priv_key = EC_KEY_get0_private_key(eckey);

        if group.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:285`,
            // ERR_R_PASSED_NULL_PARAMETER).
            raise_site(&err_sites::ECDSA_OSSL_285);
            return ptr::null_mut();
        }
        if priv_key.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:289`, EC_R_MISSING_PRIVATE_KEY).
            raise_site(&err_sites::ECDSA_OSSL_289);
            return ptr::null_mut();
        }

        if EC_KEY_can_sign(eckey) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:294`,
            // EC_R_CURVE_DOES_NOT_SUPPORT_SIGNING).
            raise_site(&err_sites::ECDSA_OSSL_294);
            return ptr::null_mut();
        }

        let ret = ECDSA_SIG_new();
        if ret.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:300`, ERR_R_ECDSA_LIB).
            raise_site(&err_sites::ECDSA_OSSL_300);
            return ptr::null_mut();
        }
        (*ret).r = BN_new();
        (*ret).s = BN_new();
        if (*ret).r.is_null() || (*ret).s.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:306`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_306);
            return sign_sig_err(ret, ctx, m, kinv, ok);
        }
        let s = (*ret).s;

        ctx = BN_CTX_new_ex((*eckey).libctx);
        if ctx.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:313`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_313);
            return sign_sig_err(ret, ctx, m, kinv, ok);
        }
        m = BN_new();
        if m.is_null() {
            raise_site(&err_sites::ECDSA_OSSL_313);
            return sign_sig_err(ret, ctx, m, kinv, ok);
        }

        let order = EC_GROUP_get0_order(group);
        if order.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:318`, ERR_R_EC_LIB).
            raise_site(&err_sites::ECDSA_OSSL_318);
            return sign_sig_err(ret, ctx, m, kinv, ok);
        }

        let i = BN_num_bits(order);
        // The modulus' word count as the authority derives it: `BN_MONT_CTX_set`
        // sets `ri = ceil(BN_num_bits(mod) / BN_BITS2) * BN_BITS2`, so
        // `mont->N.top` is this many words for a normalised order. `i` is public
        // curve geometry, not secret data.
        let order_words = (i as usize).div_ceil(64);
        /*
         * Need to truncate digest if it is too long: first truncate whole bytes.
         */
        if i64::from(dgst_len) * 8 > i64::from(i) {
            dgst_len = (i + 7) / 8;
        }
        if BN_bin2bn(dgst, dgst_len, m).is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:329`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_329);
            return sign_sig_err(ret, ctx, m, kinv, ok);
        }
        /* If still too long, truncate remaining bits with a shift */
        if (i64::from(dgst_len) * 8 > i64::from(i)) && BN_rshift(m, m, 8 - (i & 0x7)) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:334`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_334);
            return sign_sig_err(ret, ctx, m, kinv, ok);
        }
        /*
         * Precondition of the fixed-pattern addition inside the loop: both addends
         * must be reduced into `[0, order)`. `s` already is, being a Montgomery
         * product; the digest is not, so it is reduced once here rather than on
         * every retry.
         *
         * SECRET CLASSIFICATION: the digest is `PUBLIC_DATA` — the hash of the
         * message — so this reduction's work and control flow depend only on public
         * values, `m` and the curve order, and on no part of `s`, `k` or `d`. A
         * value-dependent path here is therefore not a secret-dependent path. The
         * addition that follows has a secret-derived addend and is the operation
         * that must be fixed-pattern.
         *
         * The site is the authority's own add coordinate: there the digest enters
         * `bn_mod_add_fixed_top` unreduced and that call's width check is what can
         * refuse it, so a refused reduction is reported at the same coordinate.
         */
        if BN_nnmod(m, m, order, ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:366`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_366);
            return sign_sig_err(ret, ctx, m, kinv, ok);
        }
        loop {
            // The internal typed hand-off, scoped to this attempt so a redraw can
            // never reuse a previous inverse. It stays `Some` only for a signature
            // whose nonce was drawn by `ecdsa_sign_setup` on the typed kernels; a
            // caller-supplied `(kinv, r)` leaves it `None` and keeps the generic
            // `BIGNUM` operand. `P256Scalar` wipes on `Drop`, so success, error,
            // each redraw and an unwind all cleanse it.
            let mut typed_setup: Option<TypedSetup> = None;
            #[cfg(test)]
            crate::ec::p256::fixed_base::probe::record_slot_state(typed_setup.is_none());
            let ckinv: *const BigNum;
            if let Some(preset) = preset_typed.take() {
                // Deterministic entry: `ecdsa_sign_setup` already drew the nonce
                // and produced the typed inverse, so no `BIGNUM` `kinv` exists.
                // The published `r` is copied, exactly as the caller-supplied arm
                // below copies `in_r`; the entry retains ownership of it.
                typed_setup = Some(preset.setup);
                ckinv = ptr::null();
                if BN_copy((*ret).r, preset.r).is_null() {
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:348`, ERR_R_BN_LIB).
                    raise_site(&err_sites::ECDSA_OSSL_348);
                    return sign_sig_err(ret, ctx, m, kinv, ok);
                }
            } else if in_kinv.is_null() || in_r.is_null() {
                let mut kinvp: *mut BigNum = kinv;
                let mut rp: *mut BigNum = (*ret).r;
                if ecdsa_sign_setup(
                    eckey,
                    ctx,
                    &raw mut kinvp,
                    &raw mut rp,
                    dgst,
                    dgst_len,
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    // Internal path: `k⁻¹` (and, when the typed comb ran, `r`) is
                    // consumed below as a typed scalar and is never exposed to a
                    // caller, so no `BIGNUM` is built for the inverse.
                    &raw mut typed_setup,
                ) == 0
                {
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:341`, ERR_R_ECDSA_LIB).
                    raise_site(&err_sites::ECDSA_OSSL_341);
                    return sign_sig_err(ret, ctx, m, kinv, ok);
                }
                kinv = kinvp;
                (*ret).r = rp;
                ckinv = kinv;
            } else {
                ckinv = in_kinv;
                if BN_copy((*ret).r, in_r).is_null() {
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:348`, ERR_R_BN_LIB).
                    raise_site(&err_sites::ECDSA_OSSL_348);
                    return sign_sig_err(ret, ctx, m, kinv, ok);
                }
            }

            /*
             * MECH-03 / Design B steps 1–2: compute the whole sequence over the
             * fixed-width P-256 order kernel when the group is the standard one.
             * The generic sequence below is retained unchanged for every other
             * group, and the admission test (`admits`) is the same public predicate
             * the typed `k·G` and inverse arms use, so a custom curve, generator or
             * method keeps its own semantics.
             *
             * When the nonce was drawn on this path, `typed_setup` holds `k⁻¹` as
             * a `P256Scalar`, produced by the typed inverse and never written to a
             * `BIGNUM`, and — when the typed comb ran — `r = x(k·G) mod n` as a
             * typed residue that was never written back to a `BIGNUM` and read
             * again. The fully typed arm consumes both directly, so no
             * secret-derived length is staged for either. If only the inverse is
             * typed (a field kernel or `mul` column the comb refuses), the mix
             * arm stages `r` from its published `BIGNUM` exactly as step 1 did. A
             * caller-supplied `(kinv, r)` leaves `typed_setup` `None` and takes
             * the unchanged `BIGNUM` entry. Every typed arm computes
             * `s = k⁻¹(m + r·d) mod n` entirely inside `P256Scalar`: no operand
             * crosses into the variable-length `BIGNUM` Montgomery form, and the
             * only `BIGNUM` write is the final declassification of the published
             * output. A write-back failure (the single allocation on the path) is
             * reported at the first generic Montgomery coordinate it replaces.
             */
            let outcome = match typed_setup.as_ref() {
                Some(setup) => match setup.r() {
                    Some(r_typed) => crate::ec::p256::fixed_base::try_sign_scalar_typed(
                        &*group,
                        &mut *s,
                        r_typed,
                        &*priv_key,
                        setup.kinv(),
                        &*m,
                        setup.typed_d(),
                    ),
                    None => crate::ec::p256::fixed_base::try_sign_scalar_with_typed_inverse(
                        &*group,
                        &mut *s,
                        &*(*ret).r,
                        &*priv_key,
                        setup.kinv(),
                        &*m,
                    ),
                },
                // The private scalar is admitted on its fixed-width shape alone.
                // The typed entry reduces `d mod n`, which is exactly what the
                // authority's Montgomery product does; a four-limb `d >= n`
                // therefore produces the authority's value (LEAKAGE-MODEL.md
                // §3.7), so there is no canonical-range predicate here. A negative
                // four-limb scalar is admitted too: the authority accepts it and
                // signs its magnitude (measured, `evidence/frc3/negd/`), and the
                // fixed-width ingress preserves the sign only as stored data, so it
                // does not select this arm. A wider-than-four-limb scalar is
                // refused by `adopts_scalar` and stays on the generic sequence
                // below, whose word-count check reproduces the authority's refusal
                // of the five-limb class (LEAKAGE-MODEL.md §3.11).
                None if crate::ec::p256::fixed_base::adopts_scalar(&*priv_key) => {
                    crate::ec::p256::fixed_base::try_sign_scalar(
                        &*group,
                        &mut *s,
                        &*(*ret).r,
                        &*priv_key,
                        &*ckinv,
                        &*m,
                    )
                }
                None => None,
            };
            match outcome {
                Some(1) => {
                    #[cfg(test)]
                    if crate::ec::p256::fixed_base::probe::take_forced_redraw() {
                        // Test-only seam: turn a successful typed attempt into the
                        // authority's `s == 0` redraw so a test can observe that the
                        // next attempt starts with a fresh typed `k⁻¹`. Compiled
                        // only under `cfg(test)`.
                        let _ = crate::bn::bignum::BN_set_word(s, 0);
                    }
                }
                Some(_) => {
                    // A non-success answer is the write-back failure; the typed
                    // entry only ever returns `Some(0)` or `Some(1)`. Reported at
                    // the first generic Montgomery coordinate it replaces.
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:362`, ERR_R_BN_LIB).
                    raise_site(&err_sites::ECDSA_OSSL_362);
                    return sign_sig_err(ret, ctx, m, kinv, ok);
                }
                None => {
                    /*
                     * `None` is the generic-sequence fall-through. It is reached
                     * when the private scalar's shape was refused
                     * (`adopts_scalar` false: wider than the fixed width), or when a
                     * typed entry declined an operand shape (`r`, `kinv` or `m`
                     * outside the fixed width). In both cases a real `BIGNUM`
                     * `ckinv` exists — the caller's in the `_ex` arm, or the generic
                     * setup's — and the sequence below is exactly the authority
                     * path, including the authority's own refusal of a private
                     * scalar wider than the order (see the width check before
                     * `BN_mod_mul_montgomery` below).
                     *
                     * The one `None` with a NULL `ckinv` would be a typed
                     * hand-off entry (`typed_setup` present) declining an operand
                     * it admitted in setup. That is unreachable by construction;
                     * stop at the typed entry's failure coordinate rather than
                     * dereference NULL.
                     */
                    if ckinv.is_null() {
                        raise_site(&err_sites::ECDSA_OSSL_362);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    }
                    /*
                     * With only one multiplicant being in Montgomery domain multiplication
                     * yields real result without post-conversion. All operations but the
                     * last are performed at the modulus' fixed word count; the last,
                     * `BN_mod_mul_montgomery` below, normalises the user-visible value.
                     *
                     * `bn_to_mont_fixed_top`/`bn_mul_mont_fixed_top`/`bn_mod_add_fixed_top`
                     * are modelled by the fixed-width helpers
                     * (`to_montgomery_fixed_width`/`mod_mul_montgomery_fixed_width`/
                     * `mod_add_reduced_ct_fixed`), each stored through
                     * `store_consttime_fixed`, so the intermediate `s` keeps `order_words`
                     * limbs with no value-dependent trim or length read between the secret
                     * products. The fixed-pattern add writes `s` in place, so it is handed the
                     * same object as its first operand.
                     */
                    // SAFETY: `(*ret).r` is live and owned by this call; `group`'s Montgomery
                    // context is live and unmutated on the signing path. The conversion reads
                    // `r` only. A value wider than the modulus is the authority's own refusal
                    // (`bn_mul_mont_fixed_top`'s `a->top + b->top > 2 * num` bound).
                    let Some(r_mont) = crate::bn::mont::to_montgomery_fixed_width(
                        (*group).mont_data,
                        magnitude(as_ref((*ret).r)),
                    ) else {
                        // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:362`, ERR_R_BN_LIB).
                        raise_site(&err_sites::ECDSA_OSSL_362);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    };
                    // SAFETY: `s` is live and uniquely owned here; the store writes the
                    // fixed-width product into it. `order_words` is the public modulus width
                    // the product was produced at.
                    if !store_consttime_fixed(as_mut(s), r_mont, false, order_words) {
                        // SAFETY: as above.
                        raise_site(&err_sites::ECDSA_OSSL_362);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    }
                    /*
                     * The authority's refusal of a private scalar wider than the
                     * order, at its own coordinate.
                     *
                     * `bn_to_mont_fixed_top(s, ret->r, ...)` above leaves `s` at
                     * the modulus' fixed word count `num`
                     * (`bn_from_montgomery_word` sets `ret->top = nl`, and the
                     * assembly arm sets `r->top = num`). The following
                     * `bn_mul_mont_fixed_top(s, s, priv_key, ...)` returns 0
                     * *before allocating* when `a->top + b->top > 2 * num`, which
                     * with `a->top == num` is exactly `priv_key->top > num`
                     * (`crypto/bn/bn_mont.c:56`). The authority reports it as
                     * `ERR_R_BN_LIB` at `ecdsa_ossl.c:362`, after the key import
                     * (which accepts it) and after the nonce setup on the
                     * internally drawn arm.
                     *
                     * The stored word count of the private scalar is the same
                     * public-invalid representation class the `adopts_scalar` shape
                     * test already branches on: no limb value, no reduced magnitude
                     * and no nonce-derived length is read, and every `d < order` has
                     * at most `num` words, so the predicate is constant-false on the
                     * whole valid domain and its taken arm is exactly the input class
                     * the authority refuses (LEAKAGE-MODEL.md §3.11).
                     */
                    // SAFETY: `priv_key` is live; it came from
                    // `EC_KEY_get0_private_key` above and this call does not mutate it.
                    let private_words = (*priv_key).d.len();
                    if private_words > order_words {
                        // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:362`, ERR_R_BN_LIB).
                        raise_site(&err_sites::ECDSA_OSSL_362);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    }
                    // SAFETY: `s` and `priv_key` are live; `s` is at the fixed width
                    // `order_words` and both operands are below the order (the width check
                    // above and the Montgomery product's range ensure it).
                    let Some(product) = crate::bn::mont::mod_mul_montgomery_fixed_width(
                        (*group).mont_data,
                        magnitude(as_ref(s)),
                        magnitude(as_ref(priv_key)),
                    ) else {
                        // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:362`, ERR_R_BN_LIB).
                        raise_site(&err_sites::ECDSA_OSSL_362);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    };
                    if !store_consttime_fixed(as_mut(s), product, false, order_words) {
                        // SAFETY: as above.
                        raise_site(&err_sites::ECDSA_OSSL_362);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    }
                    // SAFETY: `s`, `m` and `order` are live objects this function owns and
                    // `s` is uniquely owned here; `mod_add_reduced_ct_fixed` supports `r == a`,
                    // and both addends are in `[0, order)` by the reduction above and by the
                    // Montgomery product's range. `m` remains a read-only operand.
                    if !mod_add_reduced_ct_fixed(s, s, m, order) {
                        // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:366`, ERR_R_BN_LIB).
                        raise_site(&err_sites::ECDSA_OSSL_366);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    }
                    /*
                     * |s| can still be larger than modulus, because |m| can be. In such case we
                     * count on Montgomery reduction to tie it up.
                     */
                    // SAFETY: `s` is live and uniquely owned; the fixed-width conversion
                    // reads it and the store writes the product back at the same width.
                    let Some(s_mont) = crate::bn::mont::to_montgomery_fixed_width(
                        (*group).mont_data,
                        magnitude(as_ref(s)),
                    ) else {
                        // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:375`, ERR_R_BN_LIB).
                        raise_site(&err_sites::ECDSA_OSSL_375);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    };
                    if !store_consttime_fixed(as_mut(s), s_mont, false, order_words) {
                        // SAFETY: as above.
                        raise_site(&err_sites::ECDSA_OSSL_375);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    }
                    // This is the authority's one normalising store on the chain: `s`
                    // becomes the published signature component here.
                    if BN_mod_mul_montgomery(s, s, ckinv, (*group).mont_data, ctx) == 0 {
                        // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:375`, ERR_R_BN_LIB).
                        raise_site(&err_sites::ECDSA_OSSL_375);
                        return sign_sig_err(ret, ctx, m, kinv, ok);
                    }
                }
            }

            #[cfg(test)]
            crate::ec::p256::fixed_base::probe::record_attempt_r((*ret).r);

            if BN_is_zero(s) != 0 {
                /*
                 * if kinv and r have been supplied by the caller -- or the
                 * deterministic entry supplied a fixed typed nonce -- don't generate
                 * new kinv and r values
                 */
                if nonce_fixed {
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:385`,
                    // EC_R_NEED_NEW_SETUP_VALUES).
                    raise_site(&err_sites::ECDSA_OSSL_385);
                    return sign_sig_err(ret, ctx, m, kinv, ok);
                }
                /* Avoid infinite loops cause by invalid group parameters */
                if retries > MAX_ECDSA_SIGN_RETRIES {
                    // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:390`,
                    // EC_R_TOO_MANY_RETRIES).
                    raise_site(&err_sites::ECDSA_OSSL_390);
                    return sign_sig_err(ret, ctx, m, kinv, ok);
                }
                retries += 1;
            } else {
                /* s != 0 => we have a valid signature */
                break;
            }
        }

        ok = 1;
        sign_sig_err(ret, ctx, m, kinv, ok)
    }
}

/// The authority's `err:` label of [`ossl_ecdsa_simple_sign_sig`] (`ecdsa_ossl.c:400-408`).
///
/// A failure releases the half-built signature and answers NULL; the context and the two temporaries
/// are released either way.
///
/// # Safety
///
/// Each pointer is NULL or is an object the caller holds.
unsafe fn sign_sig_err(
    ret: *mut EcdsaSig,
    ctx: *mut BnCtx,
    m: *mut BigNum,
    kinv: *mut BigNum,
    ok: c_int,
) -> *mut EcdsaSig {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let mut ret = ret;
        if ok == 0 {
            ECDSA_SIG_free(ret);
            ret = ptr::null_mut();
        }
        BN_CTX_free(ctx);
        BN_clear_free(m);
        BN_clear_free(kinv);
        ret
    }
}

/// `int ossl_ecdsa_verify(int type, const unsigned char *dgst, int dgst_len,
/// const unsigned char *sigbuf, int sig_len, EC_KEY *eckey)` — `crypto/ec/ecdsa_ossl.c:417-440`.
/// Internal. The `verify` column of `EC_KEY_METHOD`.
///
/// The DER encoding is decoded and then **re-encoded and compared byte for byte**, so a signature
/// with trailing garbage is refused before any arithmetic runs. The decode and encode are
/// `d2i_ECDSA_SIG`/`i2d_ECDSA_SIG`, which are `ec_asn1.c`'s (see the module documentation).
///
/// # Safety
///
/// `dgst` is readable for `dgst_len`; `sigbuf` is readable for `sig_len`; `eckey` is a live key.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_verify(
    _type: c_int,
    dgst: *const c_uchar,
    dgst_len: c_int,
    sigbuf: *const c_uchar,
    sig_len: c_int,
    eckey: *mut EcKey,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let mut p = sigbuf;
        // `unsigned char *der = NULL;` -- the encoder's block, adopted below. The authority frees
        // it at each of its three exits (all at `ecdsa_ossl.c:437`), so the owner's `Drop` sits at
        // those exact positions.
        let mut der: Option<OwnedBlock<c_uchar>> = None;
        let mut ret: c_int = -1;

        let mut s = ECDSA_SIG_new();
        if s.is_null() {
            return ret;
        }
        if d2i_ECDSA_SIG(&raw mut s, &raw mut p, sig_len as c_long).is_null() {
            // `OPENSSL_free(der)`: still NULL on this path, exactly as in the authority.
            drop(der);
            ECDSA_SIG_free(s);
            return ret;
        }
        /* Ensure signature uses DER and doesn't have trailing garbage */
        let mut der_raw: *mut c_uchar = ptr::null_mut();
        let derlen = i2d_ECDSA_SIG(s, &raw mut der_raw);
        // SAFETY: `i2d_ECDSA_SIG` answered a fresh block of `derlen` bytes through the crate's
        // allocator seam (or NULL when it refused); this frame owns that block exclusively and no
        // other owner will release it. The owner's `Drop` is the authority's `:437` plain free.
        der = OwnedBlock::<c_uchar>::from_raw(der_raw, FILE, 437);
        let der_ptr = der.as_ref().map_or(ptr::null_mut(), |block| block.as_ptr());
        if derlen != sig_len || memcmp(sigbuf.cast(), der_ptr.cast(), derlen as usize) != 0 {
            // `OPENSSL_free(der); ECDSA_SIG_free(s);` -- the authority's middle exit.
            drop(der);
            ECDSA_SIG_free(s);
            return ret;
        }
        ret = ECDSA_do_verify(dgst, dgst_len, s, eckey);
        // `OPENSSL_free(der)`, line 437.
        drop(der);
        ECDSA_SIG_free(s);
        ret
    }
}

/// `int ossl_ecdsa_simple_verify_sig(const unsigned char *dgst, int dgst_len, const ECDSA_SIG *sig,
/// EC_KEY *eckey)` — `crypto/ec/ecdsa_ossl.c:442-547`. Internal. The `ecdsa_verify_sig` column
/// every landed table names.
///
/// The verification equation `u1·G + u2·Q` with `u1 = m·s⁻¹` and `u2 = r·s⁻¹`, and the range checks
/// on `r` and `s` before any of it — a signature whose `r` or `s` is zero, negative or not less than
/// the order raises `EC_R_BAD_SIGNATURE` and answers **0** rather than -1, which is the authority's
/// own distinction between "invalid" and "error". The digest-width comparison is in `i64` for the
/// reason [`ossl_ecdsa_simple_sign_sig`] records.
///
/// # Safety
///
/// `dgst` is readable for `dgst_len` bytes (when `dgst_len` is positive); `sig` is NULL or a live
/// signature; `eckey` is a live key with a group and a public point.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdsa_simple_verify_sig(
    dgst: *const c_uchar,
    dgst_len: c_int,
    sig: *const EcdsaSig,
    eckey: *mut EcKey,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let mut ret: c_int = -1;
        let mut dgst_len = dgst_len;

        /* check input values */
        if eckey.is_null() || sig.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:455`, EC_R_MISSING_PARAMETERS).
            raise_site(&err_sites::ECDSA_OSSL_455);
            return -1;
        }
        let group = EC_KEY_get0_group(eckey);
        let pub_key = EC_KEY_get0_public_key(eckey);
        if group.is_null() || pub_key.is_null() {
            raise_site(&err_sites::ECDSA_OSSL_455);
            return -1;
        }

        if EC_KEY_can_sign(eckey) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:460`,
            // EC_R_CURVE_DOES_NOT_SUPPORT_SIGNING).
            raise_site(&err_sites::ECDSA_OSSL_460);
            return -1;
        }

        let ctx = BN_CTX_new_ex((*eckey).libctx);
        if ctx.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:466`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_466);
            return -1;
        }
        BN_CTX_start(ctx);
        let u1 = BN_CTX_get(ctx);
        let u2 = BN_CTX_get(ctx);
        let m = BN_CTX_get(ctx);
        let x = BN_CTX_get(ctx);
        if x.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:475`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_475);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return ret;
        }

        let order = EC_GROUP_get0_order(group);
        if order.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:481`, ERR_R_EC_LIB).
            raise_site(&err_sites::ECDSA_OSSL_481);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return ret;
        }

        if BN_is_zero((*sig).r) != 0
            || BN_is_negative((*sig).r) != 0
            || BN_ucmp((*sig).r, order) >= 0
            || BN_is_zero((*sig).s) != 0
            || BN_is_negative((*sig).s) != 0
            || BN_ucmp((*sig).s, order) >= 0
        {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:486`, EC_R_BAD_SIGNATURE).
            raise_site(&err_sites::ECDSA_OSSL_486);
            ret = 0; /* signature is invalid */
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return ret;
        }
        /* calculate tmp1 = inv(S) mod order */
        if ossl_ec_group_do_inverse_ord(group, u2, (*sig).s, ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:492`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_492);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return ret;
        }
        /* digest -> m */
        let i = BN_num_bits(order);
        /*
         * Need to truncate digest if it is too long: first truncate whole bytes.
         */
        if i64::from(dgst_len) * 8 > i64::from(i) {
            dgst_len = (i + 7) / 8;
        }
        if BN_bin2bn(dgst, dgst_len, m).is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:503`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_503);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return ret;
        }
        /* If still too long truncate remaining bits with a shift */
        if (i64::from(dgst_len) * 8 > i64::from(i)) && BN_rshift(m, m, 8 - (i & 0x7)) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:508`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_508);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return ret;
        }
        /* u1 = m * tmp mod order */
        if BN_mod_mul(u1, m, u2, order, ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:513`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_513);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return ret;
        }
        /* u2 = r * w mod q */
        if BN_mod_mul(u2, (*sig).r, u2, order, ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:518`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_518);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            return ret;
        }

        let point: *mut EcPoint = EC_POINT_new(group);
        if point.is_null() {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:523`, ERR_R_EC_LIB).
            raise_site(&err_sites::ECDSA_OSSL_523);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            EC_POINT_free(point);
            return ret;
        }
        // The verification equation `u1·G + u2·Q` is the one place every operand
        // is established public: `u1` and `u2` are functions of the signature and
        // digest, and `pub_key` is the signer's public key. Route it through the
        // verification-specific entry point, the only caller allowed to select
        // the fused public arm. A group whose method supplies its own `mul`, or a
        // point the engine does not admit, makes that entry decline, and this
        // call falls back to the unchanged `EC_POINT_mul` dispatch. Every other
        // `u1·G + u2·Q` shape keeps the generic arm.
        let point_mul = if ec_point_is_compat(point, group) && ec_point_is_compat(pub_key, group) {
            match crate::ec::p256::fixed_base::try_verify_double_scalar_mul(
                &*group, point, &*u1, &*pub_key, &*u2, ctx,
            ) {
                Some(ret) => ret,
                None => EC_POINT_mul(group, point, u1, pub_key, u2, ctx),
            }
        } else {
            // Preserve the authority's incompatible-object rejection.
            EC_POINT_mul(group, point, u1, pub_key, u2, ctx)
        };
        if point_mul == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:527`, ERR_R_EC_LIB).
            raise_site(&err_sites::ECDSA_OSSL_527);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            EC_POINT_free(point);
            return ret;
        }

        if EC_POINT_get_affine_coordinates(group, point, x, ptr::null_mut(), ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:532`, ERR_R_EC_LIB).
            raise_site(&err_sites::ECDSA_OSSL_532);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            EC_POINT_free(point);
            return ret;
        }

        if BN_nnmod(u1, x, order, ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdsa_ossl.c:537`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDSA_OSSL_537);
            BN_CTX_end(ctx);
            BN_CTX_free(ctx);
            EC_POINT_free(point);
            return ret;
        }
        /*  if the signature is correct u1 is equal to sig->r */
        ret = c_int::from(BN_ucmp(u1, (*sig).r) == 0);
        BN_CTX_end(ctx);
        BN_CTX_free(ctx);
        EC_POINT_free(point);
        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::bn::arith::{
        mod_add_reduced_ct, BN_add, BN_add_word, BN_cmp, BN_mod_add, BN_mod_inverse, BN_sub_word,
    };
    use crate::bn::bignum::{
        BN_abs_is_word, BN_bn2bin, BN_dup, BN_free, BN_get_flags, BN_get_word, BN_hex2bn,
        BN_is_negative, BN_is_one, BN_is_word, BN_set_flags, BN_set_negative, BN_set_word,
        BN_FLG_CONSTTIME, BN_FLG_SECURE,
    };
    use crate::bn::mont::BN_to_montgomery;
    use crate::ec::asn1::i2d_ECDSA_SIG;
    use crate::ec::curve::EC_GROUP_new_by_curve_name;
    use crate::ec::ecdsa::{
        ECDSA_SIG_get0, ECDSA_SIG_set0, ECDSA_do_sign, ECDSA_sign, ECDSA_sign_setup, ECDSA_verify,
    };
    use crate::ec::key::{
        EC_KEY_free, EC_KEY_generate_key, EC_KEY_get0_private_key, EC_KEY_new_by_curve_name,
        EC_KEY_set_private_key, EC_KEY_set_public_key,
    };
    use crate::ec::kmeth::ECDH_compute_key;
    use crate::ec::lib::{EC_GROUP_free, EC_POINT_cmp};
    use crate::runtime::obj::{NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1};

    /// `VALGRIND_MAKE_MEM_UNDEFINED` as the amd64 client request.
    ///
    /// Same sequence as `bn::arith`'s and `rsa::ossl`'s test helpers: `valgrind.h`'s
    /// preamble and an `xchgq rbx, rbx`, which valgrind replaces during translation.
    /// Outside valgrind it is a few harmless register rotations.
    #[cfg(target_arch = "x86_64")]
    unsafe fn valgrind_make_mem_undefined(addr: *mut u8, len: usize) {
        let args: [usize; 6] = [0x4D43_0001, addr as usize, len, 0, 0, 0];
        let _result: usize;
        // SAFETY: the sequence is the documented valgrind client-request pattern; `args`
        // lives for the duration of the asm and is only read.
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

    /// `VALGRIND_MAKE_MEM_DEFINED` as the amd64 client request (client request 2).
    ///
    /// The authorised declassification point: it marks a produced signature public, so
    /// the case measures the signing interior and not the encoding of its output.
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

    /// Taint the limb storage **and the stored-length word** of a live `BIGNUM`'s
    /// magnitude.
    ///
    /// The limbs alone are not enough: `normalise` derives the `Vec<Limb>` length from
    /// the value, and a contents-only taint leaves that word defined, so a downstream
    /// read of it (`BN_copy`'s copy length, `pad_to`, `memmove` sizes, `BN_num_bits`,
    /// slice bounds) is invisible. Marking the length word undefined is what makes
    /// those reads fire; this is the instrument fix recorded as
    /// `CT-LENGTH-TAINT-INSTRUMENT`.
    ///
    /// # Safety
    ///
    /// `b` is a live `BIGNUM` this test owns and it is not mutated between the taint
    /// and the operation the case measures.
    #[cfg(target_arch = "x86_64")]
    unsafe fn taint_magnitude(b: *const BigNum) {
        // Diagnostic axis for attribution. The default taints both; `CTGRIND_TAINT`
        // selects `limbs` or `length` alone so a reported context can be assigned to
        // a value read or a stored-length read instead of assumed.
        let mode = std::env::var("CTGRIND_TAINT").unwrap_or_default();
        let taint_limbs = mode != "length";
        let taint_length = mode != "limbs";
        // SAFETY: `b` is live per this helper's contract; only the initialised limbs
        // are marked, never the spare capacity. The limbs are marked first while the
        // length is still defined, then the stored-length word itself.
        unsafe {
            let d = &(*b).d;
            if taint_limbs {
                valgrind_make_mem_undefined(d.as_ptr() as *mut u8, d.len() * 8);
            }
            if taint_length {
                valgrind_make_mem_undefined(component_len_word(b), core::mem::size_of::<usize>());
            }
        }
    }

    /// Inverse of [`taint_magnitude`]: mark a live `BIGNUM`'s limb storage and its
    /// stored-length word defined again, so the harness' own comparison and teardown
    /// do not branch on the taint.
    ///
    /// # Safety
    ///
    /// `b` is live and these are exactly the ranges `taint_magnitude` marked.
    #[cfg(target_arch = "x86_64")]
    unsafe fn untaint_magnitude(b: *const BigNum) {
        unsafe {
            // SAFETY: `b` is live, and these are exactly the two ranges
            // `taint_magnitude` marked, so both are valid to redefine.
            // The length word first, so the `d.len()` used for the limb range below is
            // a defined read.
            valgrind_make_mem_defined(component_len_word(b), core::mem::size_of::<usize>());
            let d = &(*b).d;
            valgrind_make_mem_defined(d.as_ptr() as *mut u8, d.len() * 8);
        }
    }

    /// `VALGRIND_CHECK_MEM_IS_DEFINED` (memcheck client request 5).
    ///
    /// Returns `true` only when the whole range is addressable and defined. Under
    /// valgrind an undefined byte also produces an error record; outside valgrind the
    /// request is a no-op that answers `0`, so callers gate on
    /// [`running_on_valgrind`] before trusting a `true`/`false` verdict.
    ///
    /// # Safety
    ///
    /// `addr` is NULL or points to `len` live, addressable bytes; the request only reads
    /// their shadow state.
    #[cfg(target_arch = "x86_64")]
    unsafe fn valgrind_range_is_defined(addr: *const u8, len: usize) -> bool {
        let args: [usize; 6] = [0x4D43_0005, addr as usize, len, 0, 0, 0];
        let result: usize;
        // SAFETY: the sequence is the documented valgrind client-request pattern; `args`
        // lives for the duration of the asm and is only read.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => result,
                out("rdi") _,
                options(nostack),
            );
        }
        result == 0
    }

    /// `RUNNING_ON_VALGRIND`. Outside valgrind it answers `false`.
    ///
    /// # Safety
    ///
    /// No pointer precondition: the request reads no memory. It is `unsafe` only because
    /// it uses the client-request assembly sequence.
    #[cfg(target_arch = "x86_64")]
    unsafe fn running_on_valgrind() -> bool {
        let args: [usize; 6] = [0x1001, 0, 0, 0, 0, 0];
        let result: usize;
        // SAFETY: as `valgrind_make_mem_undefined`.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => result,
                out("rdi") _,
                options(nostack),
            );
        }
        result != 0
    }

    /// The byte offset of the `len` word inside a `Vec<Limb>` header on this toolchain.
    ///
    /// **Layout relied on.** `BigNum` is `#[repr(C)] { d: Vec<Limb>, neg: c_int,
    /// flags: c_int }` and `Limb = u64`, so `d`'s header is inline in the boxed
    /// `BigNum`. On the crate's pinned toolchain (rustc 1.98.1,
    /// `x86_64-unknown-linux-gnu`, 64-bit `usize`) a `Vec<T>` for non-zero-sized `T` is
    /// the three-word header `(ptr, cap, len)`; the length word is therefore the third
    /// word: byte offset `2 * size_of::<usize>() == 16`, eight bytes long. `Vec`'s field
    /// order is not a language guarantee, so the offset is validated once against a probe
    /// whose pointer, capacity and length are all distinct. A toolchain that reorders the
    /// header makes the tests fail loudly instead of silently marking the wrong word.
    #[cfg(target_arch = "x86_64")]
    const VEC_LEN_WORD_OFFSET: usize = 2 * core::mem::size_of::<usize>();

    #[cfg(target_arch = "x86_64")]
    fn vec_len_word_offset() -> usize {
        static OFFSET: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *OFFSET.get_or_init(|| {
            assert_eq!(
                core::mem::size_of::<Vec<u64>>(),
                3 * core::mem::size_of::<usize>(),
                "the instrument assumes a three-word Vec header"
            );
            let mut probe: Vec<u64> = Vec::with_capacity(7);
            probe.push(0x0123_4567_89ab_cdef);
            probe.push(0xdead_beef_feed_face);
            assert_eq!((probe.len(), probe.capacity()), (2, 7));
            let base = core::ptr::from_ref(&probe).cast::<usize>();
            // SAFETY: a `Vec<Limb>` is three initialised `usize`-sized words on this
            // toolchain (asserted above); every byte of them is initialised.
            let words = unsafe { [base.read(), base.add(1).read(), base.add(2).read()] };
            let (data, len, cap) = (probe.as_ptr() as usize, probe.len(), probe.capacity());
            let mut found = None;
            for (index, &word) in words.iter().enumerate() {
                if word == len && word != cap && word != data {
                    assert!(found.is_none(), "the Vec length word is not unique");
                    found = Some(index * core::mem::size_of::<usize>());
                }
            }
            assert!(found.is_some(), "the Vec length word must be findable");
            let offset = found.unwrap_or(VEC_LEN_WORD_OFFSET);
            assert_eq!(
                offset, VEC_LEN_WORD_OFFSET,
                "unexpected Vec<Limb> field order on this toolchain"
            );
            offset
        })
    }

    /// The address of a live `BigNum` component's `Vec` length word.
    ///
    /// # Safety
    ///
    /// `b` is a live, non-NULL `BigNum`.
    #[cfg(target_arch = "x86_64")]
    unsafe fn component_len_word(b: *const BigNum) -> *mut u8 {
        // SAFETY: `b` is live per this helper's contract.
        let d = unsafe { &(*b).d };
        (core::ptr::from_ref(d).cast::<u8>()).wrapping_add(vec_len_word_offset()) as *mut u8
    }

    /// The byte ranges a published component's declassification makes defined: its
    /// length word and its initialised limb storage. The pointer and capacity words are
    /// public metadata and are deliberately left alone (narrower than the 24-byte header).
    #[cfg(target_arch = "x86_64")]
    #[must_use = "the guard re-taints exactly these bytes on drop; bind it for the declassified scope"]
    struct SignaturePublic<'a> {
        ranges: [(*mut u8, usize); 4],
        _signature: core::marker::PhantomData<&'a EcdsaSig>,
    }

    #[cfg(target_arch = "x86_64")]
    impl Drop for SignaturePublic<'_> {
        fn drop(&mut self) {
            for &(addr, len) in &self.ranges {
                if len != 0 {
                    // SAFETY: the guard's lifetime ties it to a live signature, and these
                    // are exactly the ranges it marked defined; re-tainting is the inverse
                    // client request on the same live bytes. The harness drops the guard
                    // before freeing the signature.
                    unsafe { valgrind_make_mem_undefined(addr, len) };
                }
            }
        }
    }

    /// Declare a produced signature's two components public for the guard's scope.
    ///
    /// The published signature is `(r, s)`; once signing has completed both are
    /// `PUBLIC_DATA` (AGENTS.md §5/§12), and so is the part of the representation a
    /// caller legitimately branches on. The declassification therefore covers, for each
    /// component the returned `EcdsaSig` owns, **only** the `Vec` header's **length
    /// word** (the branchless normalisation derives it from the just-published limbs)
    /// and the initialised limb storage. The pointer and capacity words are not
    /// secret-derived for a published value and stay untouched.
    ///
    /// It touches no other object: `d`, `k`, `k⁻¹`, the nonce-derivation buffers and
    /// every typed intermediate are not reachable from `sig`, and the function only
    /// iterates the two component pointers. The ctgrind cases assert that neither
    /// pointer is the private key or the nonce objects.
    ///
    /// **Definedness cannot outlive the object.** The returned [`SignaturePublic`] owns
    /// the exact byte ranges it marked and re-taints them with
    /// `VALGRIND_MAKE_MEM_UNDEFINED` on drop. The harness performs that drop before
    /// `ECDSA_SIG_free`, so no marked byte is still defined when the block is released;
    /// a later allocation that reuses the block cannot inherit a defined length word.
    ///
    /// # Safety
    ///
    /// `sig` is a live signature this test owns, and `(*sig).r`/`(*sig).s` are its own
    /// live components (not aliases of an operand the sign read as a secret). The guard
    /// must be dropped before `sig` is freed.
    #[cfg(target_arch = "x86_64")]
    unsafe fn declare_signature_public(sig: &EcdsaSig) -> SignaturePublic<'_> {
        let components = [sig.r, sig.s];
        let mut ranges = [(core::ptr::null_mut::<u8>(), 0usize); 4];
        for (index, &b) in components.iter().enumerate() {
            // SAFETY: `b` is one of the signature's live components per the contract.
            let len_word = unsafe { component_len_word(b) };
            let word = core::mem::size_of::<usize>();
            // Mark the length word first; reading `len` afterwards is then a defined read.
            // SAFETY: `len_word` is the live component's length word.
            unsafe { valgrind_make_mem_defined(len_word, word) };
            // SAFETY: `b` is live per the contract.
            let d = unsafe { &(*b).d };
            let checked = d.len().checked_mul(core::mem::size_of::<u64>());
            assert!(
                checked.is_some(),
                "a live BIGNUM's limb count cannot overflow a byte length"
            );
            let limb_bytes = checked.unwrap_or(0);
            let limbs = d.as_ptr() as *mut u8;
            // SAFETY: `limbs` is the component's initialised limb storage, which is
            // `limb_bytes` long.
            unsafe { valgrind_make_mem_defined(limbs, limb_bytes) };
            ranges[index * 2] = (len_word, word);
            ranges[index * 2 + 1] = (limbs, limb_bytes);
        }
        SignaturePublic {
            ranges,
            _signature: core::marker::PhantomData,
        }
    }

    /// Deterministic test bytes: `out[i] = start + i*step` (wrapping).
    ///
    /// A `const fn` so the fixed population below is spelled once and cannot drift at
    /// runtime.
    const fn ct_bytes<const N: usize>(start: u8, step: u8) -> [u8; N] {
        let mut out = [0u8; N];
        let mut i = 0usize;
        while i < N {
            out[i] = start.wrapping_add((i as u8).wrapping_mul(step));
            i += 1;
        }
        out
    }

    /// `d = 1`: the smallest canonical private scalar, one limb wide.
    const CT_D_SMALL: [u8; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 1,
    ];
    /// A fixed canonical random-looking scalar, below `n` because its top byte is `0x3f`.
    const CT_D_CANONICAL: [u8; 32] = [
        0x3f, 0x6a, 0x1c, 0x9e, 0x5b, 0x7d, 0x20, 0x48, 0xa1, 0xc3, 0xe5, 0xf7, 0x09, 0x2b, 0x4d,
        0x6e, 0x8f, 0x0a, 0x1c, 0x2b, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6,
        0xd7, 0xe8,
    ];
    /// `n - 1` for the P-256 order: the top of the legal scalar range, four limbs wide.
    const CT_D_NEAR_N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x50,
    ];
    /// A 32-byte digest (the order width).
    const CT_DIGEST_32: [u8; 32] = ct_bytes(0x5a, 37);
    /// A 48-byte digest, longer than the 32-byte order, so the truncation path runs.
    const CT_DIGEST_48: [u8; 48] = ct_bytes(0xa5, 29);

    /// A fixed P-384 private scalar: 48 bytes, top byte `0x3f`, well below the
    /// P-384 order. Used by the `CT-ECDSA-FIXEDTOP` cases, which must reach the
    /// generic Montgomery arm (P-384 is not adopted by the typed P-256 path).
    const CT_D384_CANONICAL: [u8; 48] = ct_bytes(0x3f, 37);

    /// A fixed P-521 private scalar: 66 bytes, top byte `0x01`, second `0x42`, so the
    /// value is below the P-521 order (`0x01ff…`) and reaches the generic Montgomery
    /// ladder without the variable-time reduction fallback.
    const CT_D521_CANONICAL: [u8; 66] = ct_bytes(0x01, 65);

    /// The fixed synthetic input population for the T12 ctgrind cases.
    ///
    /// Before this population the harnesses generated a fresh random EC key and (complete
    /// signing) drew a fresh random nonce on every run, so a per-context occurrence weight
    /// could move with the key and a difference between two builds could not be attributed
    /// to the build (AGENTS.md §5/§11). The entries are fixed, test-owned values: a small
    /// scalar, a canonical random-looking scalar, `n - 1`, and a digest longer than the
    /// order so the truncation arm runs. Every scalar is in `[1, n)`.
    const CTGRIND_POPULATION: &[(&str, &[u8], &[u8])] = &[
        ("d=1, dgst32", &CT_D_SMALL, &CT_DIGEST_32),
        ("d=canonical, dgst32", &CT_D_CANONICAL, &CT_DIGEST_32),
        ("d=n-1, dgst32", &CT_D_NEAR_N, &CT_DIGEST_32),
        ("d=canonical, dgst48", &CT_D_CANONICAL, &CT_DIGEST_48),
    ];

    /// Build the P-256 key for one population entry with **no** DRBG draw: the fixed scalar
    /// as the private key and `scalar * G` as the public point. The synthetic scalar is
    /// test-owned secret material, so the key's copy carries `BN_FLG_SECURE` and takes the
    /// secure-release path the harness asserts on.
    ///
    /// # Safety
    ///
    /// The returned key is owned by the caller, which frees it with `EC_KEY_free`.
    #[cfg(target_arch = "x86_64")]
    unsafe fn ctgrind_key(scalar: &[u8]) -> *mut EcKey {
        // SAFETY: forwarded to `ctgrind_key_on`, with the same ownership contract.
        unsafe { ctgrind_key_on(NID_X9_62_prime256v1, scalar) }
    }

    /// Build the key for one population entry on a **named** curve, with no DRBG
    /// draw, exactly as [`ctgrind_key`] does for P-256.
    ///
    /// # Safety
    ///
    /// The returned key is owned by the caller, which frees it with `EC_KEY_free`.
    #[cfg(target_arch = "x86_64")]
    unsafe fn ctgrind_key_on(curve_nid: c_int, scalar: &[u8]) -> *mut EcKey {
        // SAFETY: every object is created and released here; the returned key is the only
        // live value that escapes.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(curve_nid);
            assert!(!ec.is_null(), "the P-256 key must allocate");
            let d = fixed_bn(scalar);
            assert!(!d.is_null(), "the fixed scalar must convert");
            assert_eq!(
                EC_KEY_set_private_key(ec, d),
                1,
                "the fixed scalar is admitted"
            );
            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());
            // `EC_KEY_set_private_key` sets `BN_FLG_CONSTTIME`; the fixed scalar is also
            // secret-bearing storage, so give it the secure-release flag as well.
            BN_set_flags(priv_key as *mut BigNum, BN_FLG_SECURE);

            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1,
                "the fixed scalar must have a public point"
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);
            BN_CTX_free(ctx);
            BN_free(d);
            ec
        }
    }

    /// The signature satisfies the equation that defines it: `s ≡ (m + r·d)·k⁻¹ (mod q)`.
    ///
    /// `ECDSA_sign_setup` produces `k⁻¹` and `r` (the supplied-nonce arm), so the two
    /// secret sides of the signing arithmetic are available to the test and the published
    /// definition can be evaluated independently of `ossl_ecdsa_simple_sign_sig`'s own
    /// Montgomery sequence. This is the arithmetic the ctgrind cases above measure, so
    /// the correctness of the converted sequence is pinned next to their timing result.
    #[test]
    fn the_signature_satisfies_its_defining_equation() {
        let dgst = [0x3cu8; 32];
        // SAFETY: every pointer below is a fresh object this test owns, null-checked.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            assert_eq!(EC_KEY_generate_key(ec), 1);
            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());

            let mut kinv: *mut BigNum = ptr::null_mut();
            let mut r: *mut BigNum = ptr::null_mut();
            assert_eq!(ECDSA_sign_setup(ec, ptr::null_mut(), &mut kinv, &mut r), 1);

            let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
            assert!(!sig.is_null());
            let s = (*sig).s;
            // The supplied-nonce arm copies `r` straight into the signature.
            assert_eq!(BN_ucmp((*sig).r, r), 0, "r is the supplied value");

            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let order = EC_GROUP_get0_order(EC_KEY_get0_group(ec));
            let m = BN_bin2bn(dgst.as_ptr(), dgst.len() as c_int, ptr::null_mut());
            let t = BN_new();
            let expected = BN_new();
            assert!(!m.is_null() && !t.is_null() && !expected.is_null());

            assert_eq!(BN_mod_mul(t, r, priv_key, order, ctx), 1);
            assert_eq!(BN_mod_add(t, t, m, order, ctx), 1);
            assert_eq!(BN_mod_mul(expected, t, kinv, order, ctx), 1);
            assert_eq!(BN_ucmp(expected, s), 0, "s == (m + r*d) * k^-1 mod q");
            assert_eq!(
                ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                1,
                "and the signature verifies"
            );

            ECDSA_SIG_free(sig);
            BN_free(m);
            BN_free(t);
            BN_free(expected);
            BN_CTX_free(ctx);
            BN_clear_free(kinv);
            BN_clear_free(r);
            EC_KEY_free(ec);
        }
    }

    /// Deterministic big-endian bytes. Fixed by construction, not random; `len`
    /// is chosen per case so the operand's normalised width (1, 2, 3 or 4 limbs)
    /// is exercised directly.
    fn fixed_be(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i as u8).wrapping_mul(37)))
            .collect()
    }

    /// An owning `BIGNUM` from fixed bytes.
    ///
    /// # Safety
    ///
    /// `bytes` is readable for its length; the result is null-checked by the caller.
    unsafe fn fixed_bn(bytes: &[u8]) -> *mut BigNum {
        // SAFETY: the caller guarantees the source is readable for `len`.
        unsafe { BN_bin2bn(bytes.as_ptr(), bytes.len() as c_int, ptr::null_mut()) }
    }

    /// An owning `BIGNUM` from little-endian limbs, normalised as a caller's
    /// value is.
    ///
    /// # Safety
    ///
    /// The result is a fresh object the caller owns and must free.
    unsafe fn bn_from_limbs(limbs: &[u64]) -> *mut BigNum {
        // SAFETY: `BN_new` is called with no live aliases; the result is checked.
        let bn = unsafe { BN_new() };
        assert!(!bn.is_null());
        // SAFETY: `bn` is a fresh, live object this helper owns.
        unsafe {
            (*bn).d.clear();
            (*bn).d.extend_from_slice(limbs);
            crate::bn::limbs::normalise_branchless(&mut (*bn).d);
            (*bn).neg = 0;
        }
        bn
    }

    /// MECH-03 equivalence: the fixed-width order arm must reproduce the generic
    /// Montgomery sequence bit for bit, over a fixed synthetic population whose
    /// operands span every normalised limb width.
    ///
    /// The reference is the sequence the typed arm replaces
    /// (`BN_to_montgomery`/`BN_mod_mul_montgomery`/`mod_add_reduced_ct`), evaluated
    /// through the public `BIGNUM` API on the same values. Every case is checked on
    /// both secret populations in the sense that matters for the arithmetic: the
    /// typed entry takes `d` and `kinv` (the `_ex` taint pair) as independent fixed
    /// values, and the same entry is what the complete-sign arm reaches after a
    /// setup-derived `(kinv, r)`. The test also asserts the typed arm ran, so a
    /// silent fallback cannot make the equality vacuous.
    #[test]
    fn the_typed_scalar_path_matches_the_generic_montgomery_sequence() {
        // `(d, kinv, r, m)` as `(seed, byte length)`. Every 32-byte seed has a top
        // byte below 0x80, so every operand is below n and therefore valid.
        type Operand = (u8, usize);
        let cases: [(Operand, Operand, Operand, Operand); 7] = [
            ((1, 1), (1, 1), (1, 1), (2, 1)),
            ((2, 1), (5, 1), (3, 1), (7, 1)),
            ((0x11, 8), (0x22, 8), (0x33, 8), (0x44, 8)),
            ((0x11, 16), (0x22, 16), (0x33, 16), (0x44, 16)),
            ((0x11, 24), (0x22, 24), (0x33, 24), (0x44, 24)),
            ((0x11, 32), (0x22, 32), (0x33, 32), (0x44, 32)),
            ((0x7f, 32), (0x01, 32), (0x02, 32), (0x03, 32)),
        ];
        // SAFETY: every object is created and released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            for (case, &((ds, dl), (ks, kl), (rs, rl), (ms, ml))) in cases.iter().enumerate() {
                let d = fixed_bn(&fixed_be(ds, dl));
                let kinv = fixed_bn(&fixed_be(ks, kl));
                let r = fixed_bn(&fixed_be(rs, rl));
                let m = fixed_bn(&fixed_be(ms, ml));
                assert!(!d.is_null() && !kinv.is_null() && !r.is_null() && !m.is_null());
                // The production key ingress stores `d` at the fixed four-limb
                // width; establish the same storage before the typed entry reads
                // it at fixed offsets. `r`, `kinv` and `m` keep the ordinary
                // variable-length operands.
                assert!(
                    crate::ec::p256::fixed_base::establish_private_scalar_storage(&mut *d),
                    "case {case}: the private scalar must be established at fixed width"
                );
                assert_eq!(BN_nnmod(m, m, order, ctx), 1, "case {case}: reduce m");

                // Old path: the exact Montgomery sequence MECH-03 replaces.
                let old = BN_new();
                assert!(!old.is_null());
                assert_eq!(BN_to_montgomery(old, r, (*group).mont_data, ctx), 1);
                assert_eq!(
                    BN_mod_mul_montgomery(old, old, d, (*group).mont_data, ctx),
                    1
                );
                assert!(mod_add_reduced_ct(old, old, m, order), "case {case}: add");
                assert_eq!(BN_to_montgomery(old, old, (*group).mont_data, ctx), 1);
                assert_eq!(
                    BN_mod_mul_montgomery(old, old, kinv, (*group).mont_data, ctx),
                    1
                );

                // New path: the typed entry, on the same operands.
                let new = BN_new();
                assert!(!new.is_null());
                let before = crate::ec::p256::fixed_base::probe::sign_count();
                assert_eq!(
                    crate::ec::p256::fixed_base::try_sign_scalar(
                        &*group, &mut *new, &*r, &*d, &*kinv, &*m,
                    ),
                    Some(1),
                    "case {case}: the typed arm must be admitted"
                );
                assert_eq!(
                    crate::ec::p256::fixed_base::probe::sign_count(),
                    before + 1,
                    "case {case}: the typed arm must have run, not fallen back"
                );
                assert_eq!(
                    BN_ucmp(new, old),
                    0,
                    "case {case}: typed s must equal the generic Montgomery sequence"
                );

                BN_free(old);
                BN_free(new);
                BN_free(d);
                BN_free(kinv);
                BN_free(r);
                BN_free(m);
            }

            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// Mutation control for the equivalence test: perturbing one operand by one
    /// must change the reference, so the equality above can fail.
    #[test]
    fn a_one_limb_perturbation_changes_the_reference() {
        // SAFETY: every object is created and released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let order = EC_GROUP_get0_order(group);
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let one = fixed_bn(&[1]);
            assert!(!one.is_null());

            let d = fixed_bn(&fixed_be(0x11, 32));
            let kinv = fixed_bn(&fixed_be(0x22, 32));
            let r = fixed_bn(&fixed_be(0x33, 32));
            let m = fixed_bn(&fixed_be(0x44, 32));
            assert!(!d.is_null() && !kinv.is_null() && !r.is_null() && !m.is_null());

            let typed = BN_new();
            assert_eq!(
                crate::ec::p256::fixed_base::try_sign_scalar(
                    &*group,
                    &mut *typed,
                    &*r,
                    &*d,
                    &*kinv,
                    &*m,
                ),
                Some(1)
            );

            // The reference with `d + 1` instead of `d`.
            let d_mut = BN_new();
            assert!(!d_mut.is_null());
            assert_eq!(BN_add(d_mut, d, one), 1);
            let mutated = BN_new();
            assert!(!mutated.is_null());
            assert_eq!(BN_to_montgomery(mutated, r, (*group).mont_data, ctx), 1);
            assert_eq!(
                BN_mod_mul_montgomery(mutated, mutated, d_mut, (*group).mont_data, ctx),
                1
            );
            assert!(mod_add_reduced_ct(mutated, mutated, m, order));
            assert_eq!(
                BN_to_montgomery(mutated, mutated, (*group).mont_data, ctx),
                1
            );
            assert_eq!(
                BN_mod_mul_montgomery(mutated, mutated, kinv, (*group).mont_data, ctx),
                1
            );
            assert_ne!(
                BN_ucmp(typed, mutated),
                0,
                "the mutation control must be detected by the equality test"
            );

            BN_free(typed);
            BN_free(d_mut);
            BN_free(mutated);
            BN_free(d);
            BN_free(kinv);
            BN_free(r);
            BN_free(m);
            BN_free(one);
            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// MECH-03 D1: the typed sign entry must reproduce the generic Montgomery
    /// sequence for operands **at or above** the group order.
    ///
    /// ECDSA operands are not required to be pre-reduced: the generic sequence's
    /// Montgomery products reduce every product modulo `n`, and the typed ingress
    /// reduces each staged operand with `P256Scalar::from_canonical_reduced`. This
    /// case pins that agreement for `d`, `kinv` and `r` individually in
    /// `[n, 2^256)`, and for all three together. Each case asserts that at least
    /// one operand really is `>= n`, so it cannot pass by silently using a
    /// below-order value.
    #[test]
    fn the_typed_scalar_path_matches_the_generic_sequence_at_or_above_the_order() {
        // `2^256 - 1`, `2^256 - 2` and `2^256 - 3` — all strictly above P-256's
        // order. `fixed_be`'s top byte is always `seed`, so its 32-byte values
        // stay below `0x8000…` and therefore below `n`.
        let max = [0xffu8; 32];
        let mut max_minus_1 = max;
        max_minus_1[31] = 0xfe;
        let mut max_minus_2 = max;
        max_minus_2[31] = 0xfd;
        let small_d = fixed_be(0x11, 32);
        let small_k = fixed_be(0x22, 32);
        let small_r = fixed_be(0x33, 32);
        let small_m = fixed_be(0x44, 32);

        // `(d, kinv, r)`; at least one value in every case is `>= n`.
        let cases: [(&[u8], &[u8], &[u8]); 4] = [
            (&max_minus_2[..], &small_k[..], &small_r[..]),
            (&small_d[..], &max_minus_1[..], &small_r[..]),
            (&small_d[..], &small_k[..], &max[..]),
            (&max_minus_2[..], &max_minus_1[..], &max[..]),
        ];
        // SAFETY: every object is created and released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            for (case, &(d_bytes, k_bytes, r_bytes)) in cases.iter().enumerate() {
                let d = fixed_bn(d_bytes);
                let kinv = fixed_bn(k_bytes);
                let r = fixed_bn(r_bytes);
                let m = fixed_bn(&small_m);
                assert!(!d.is_null() && !kinv.is_null() && !r.is_null() && !m.is_null());
                assert!(
                    BN_ucmp(d, order) >= 0 || BN_ucmp(kinv, order) >= 0 || BN_ucmp(r, order) >= 0,
                    "case {case}: at least one operand must be >= n"
                );
                assert_eq!(BN_nnmod(m, m, order, ctx), 1, "case {case}: reduce m");

                // Old path: the exact Montgomery sequence MECH-03 replaces. Its
                // products reduce each operand modulo `n`, so an operand in
                // `[n, 2^256)` is in the generic path's domain.
                let old = BN_new();
                assert!(!old.is_null());
                assert_eq!(BN_to_montgomery(old, r, (*group).mont_data, ctx), 1);
                assert_eq!(
                    BN_mod_mul_montgomery(old, old, d, (*group).mont_data, ctx),
                    1
                );
                assert!(mod_add_reduced_ct(old, old, m, order), "case {case}: add");
                assert_eq!(BN_to_montgomery(old, old, (*group).mont_data, ctx), 1);
                assert_eq!(
                    BN_mod_mul_montgomery(old, old, kinv, (*group).mont_data, ctx),
                    1
                );

                // New path: the typed entry, on the same operands.
                let new = BN_new();
                assert!(!new.is_null());
                let before = crate::ec::p256::fixed_base::probe::sign_count();
                assert_eq!(
                    crate::ec::p256::fixed_base::try_sign_scalar(
                        &*group, &mut *new, &*r, &*d, &*kinv, &*m,
                    ),
                    Some(1),
                    "case {case}: an admitted operand at or above n must still take the typed arm"
                );
                assert_eq!(
                    crate::ec::p256::fixed_base::probe::sign_count(),
                    before + 1,
                    "case {case}: the typed arm must have run, not fallen back"
                );
                assert_eq!(
                    BN_ucmp(new, old),
                    0,
                    "case {case}: typed s must equal the generic sequence for operands >= n"
                );

                BN_free(old);
                BN_free(new);
                BN_free(d);
                BN_free(kinv);
                BN_free(r);
                BN_free(m);
            }

            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// A private scalar **wider than the group order's word count** is refused at
    /// the authority's own coordinate, and the observable outcome matches the
    /// measured OpenSSL 3.6.4 transcript.
    ///
    /// `bn_mul_mont_fixed_top` returns 0 before allocating when
    /// `a->top + b->top > 2 * num`; the preceding `bn_to_mont_fixed_top` leaves
    /// `a = s` at the fixed word count `num`, so the condition is exactly
    /// `priv_key->top > num` (`crypto/bn/bn_mont.c:56`). The authority reports it
    /// as `ERR_R_BN_LIB` at `ecdsa_ossl.c:362`, after key import (which accepts
    /// the scalar) and after nonce setup on the internally drawn arm.
    ///
    /// **Authority measurement** (`court/frc4/fivelimb/probe.c`, pinned
    /// `openssl-3.6.4-production`): `d = 2n`, `2n + 1` and `2^256` (five limbs)
    /// each give
    /// - `EC_KEY_set_private_key` / `EC_KEY_set_public_key` return 1, no error;
    /// - `ECDSA_do_sign_ex` and `ECDSA_do_sign` return NULL with **exactly one**
    ///   queued record, code `0x08080003` (lib 16, reason 524291 = `ERR_R_BN_LIB`,
    ///   file `../../src/openssl-3.6.4/crypto/ec/ecdsa_ossl.c`, line 362, func
    ///   `ossl_ecdsa_simple_sign_sig`);
    /// - `ECDSA_sign` returns 0, writes `*siglen = 0`, and leaves every byte of
    ///   the output buffer untouched;
    /// - `in_r`, `in_kinv`, the stored private key and the public key are
    ///   unchanged, and a repeated call fails identically (no cached state).
    ///
    /// The four-limb non-canonical cases (`n`, `n + 1`, `n + 2`, `2^256 - 1`),
    /// which the authority *accepts*, remain asserted by
    /// [`a_four_limb_private_scalar_at_or_above_the_order_takes_the_typed_arm`].
    ///
    /// *What makes this fail:* removing the word-count check makes the first
    /// call sign (returns a signature, error queue empty); moving the check to
    /// key import makes `EC_KEY_set_private_key` return 0; raising any site
    /// other than `ECDSA_OSSL_362` changes the code/line; routing the refusal
    /// through the typed entry changes `sign_count`; and any check that reads a
    /// limb value rather than the stored word count is not the class measured
    /// here.
    #[test]
    fn a_private_scalar_wider_than_the_order_is_refused_at_the_authority_site() {
        use crate::bn::arith::{BN_lshift, BN_lshift1};
        use crate::runtime::err::{
            ERR_clear_error, ERR_get_error, ERR_get_error_all, ERR_peek_error,
        };

        let dgst = [0x5au8; 32];
        // SAFETY: every object is created and released inside this test.
        unsafe {
            let order_owner = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!order_owner.is_null());
            let order = EC_GROUP_get0_order(EC_KEY_get0_group(order_owner));
            assert!(!order.is_null());

            // `2n` (five limbs) and `2^256` (five limbs): two values whose only
            // shared property is the word count, so the test distinguishes the
            // width class from a particular value.
            let two_n = BN_dup(order);
            let two_256 = BN_new();
            assert!(!two_n.is_null() && !two_256.is_null());
            assert_eq!(BN_lshift1(two_n, order), 1);
            assert_eq!(BN_set_word(two_256, 1), 1);
            assert_eq!(BN_lshift(two_256, two_256, 256), 1);

            for (label, d) in [("2n", two_n), ("2^256", two_256)] {
                assert_eq!((*d).d.len(), 5, "{label}: five-limb input");

                let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
                assert!(!ec.is_null());
                let group = EC_KEY_get0_group(ec);
                let ctx = BN_CTX_new_ex(ptr::null_mut());
                assert!(!group.is_null() && !ctx.is_null());

                // The probe's fixed nonce: k = 0x11..11, r = x(kG) mod n,
                // kinv = k^-1 mod n.
                let k_bytes = [0x11u8; 32];
                let k = fixed_bn(&k_bytes);
                let point = EC_POINT_new(group);
                let r = BN_new();
                let kinv = BN_new();
                assert!(!k.is_null() && !point.is_null() && !r.is_null() && !kinv.is_null());
                assert_eq!(
                    EC_POINT_mul(group, point, k, ptr::null(), ptr::null(), ctx),
                    1
                );
                assert_eq!(
                    EC_POINT_get_affine_coordinates(group, point, r, ptr::null_mut(), ctx),
                    1
                );
                assert_eq!(BN_nnmod(r, r, order, ctx), 1);
                assert!(!BN_mod_inverse(kinv, k, order, ctx).is_null());

                // Import accepts the scalar, exactly as the authority does.
                ERR_clear_error();
                assert_eq!(EC_KEY_set_private_key(ec, d), 1, "{label}: import accepted");
                assert_eq!(ERR_peek_error(), 0, "{label}: import raises nothing");
                let public = EC_POINT_new(group);
                assert!(!public.is_null());
                assert_eq!(
                    EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                    1
                );
                assert_eq!(EC_KEY_set_public_key(ec, public), 1);
                EC_POINT_free(public);

                let priv_before = EC_KEY_get0_private_key(ec);
                assert!(!priv_before.is_null());
                let pub_before = EC_KEY_get0_public_key(ec);
                let r_before = BN_dup(r);
                let kinv_before = BN_dup(kinv);
                assert!(!r_before.is_null() && !kinv_before.is_null());
                let typed_before = crate::ec::p256::fixed_base::probe::typed_kinv_count();
                let sign_before = crate::ec::p256::fixed_base::probe::sign_count();

                // `ECDSA_do_sign_ex` with the caller's fixed (kinv, r): NULL and
                // the authority's single record.
                ERR_clear_error();
                let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
                assert!(sig.is_null(), "{label}: do_sign_ex must refuse");
                assert_eq!(
                    ERR_peek_error(),
                    0x0808_0003,
                    "{label}: EC lib, ERR_R_BN_LIB"
                );
                let mut file: *const c_char = ptr::null();
                let mut line: c_int = 0;
                let mut func: *const c_char = ptr::null();
                let mut data: *const c_char = ptr::null();
                let mut flags: c_int = 0;
                assert_eq!(
                    ERR_get_error_all(
                        &raw mut file,
                        &raw mut line,
                        &raw mut func,
                        &raw mut data,
                        &raw mut flags
                    ),
                    0x0808_0003
                );
                assert_eq!(line, 362, "{label}: ecdsa_ossl.c:362");
                assert_eq!(
                    core::ffi::CStr::from_ptr(file).to_bytes(),
                    b"../../src/openssl-3.6.4/crypto/ec/ecdsa_ossl.c",
                    "{label}: the authority's own file"
                );
                assert_eq!(
                    core::ffi::CStr::from_ptr(func).to_bytes(),
                    b"ossl_ecdsa_simple_sign_sig",
                    "{label}: the authority's own function"
                );
                assert_eq!(ERR_get_error(), 0, "{label}: exactly one record");

                // Caller objects untouched: the signature object was never
                // published and the inputs the caller still owns are unchanged.
                assert_eq!(BN_ucmp(r, r_before), 0, "{label}: in_r unchanged");
                assert_eq!(BN_ucmp(kinv, kinv_before), 0, "{label}: in_kinv unchanged");
                assert!(EC_KEY_get0_private_key(ec) == priv_before);
                assert!(EC_KEY_get0_public_key(ec) == pub_before);

                // The internally drawn nonce arm fails the same way, after the
                // same setup the authority performs.
                ERR_clear_error();
                let random_sig = ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec);
                assert!(random_sig.is_null(), "{label}: do_sign must refuse");
                assert_eq!(ERR_peek_error(), 0x0808_0003);
                ERR_clear_error();

                // `ECDSA_sign` answers 0, zeroes `*siglen`, and does not write
                // the caller's output buffer.
                let mut out = [0xa5u8; 144];
                let mut outlen: c_uint = 0xdead_beef;
                ERR_clear_error();
                assert_eq!(
                    ECDSA_sign(
                        0,
                        dgst.as_ptr(),
                        dgst.len() as c_int,
                        out.as_mut_ptr(),
                        &raw mut outlen,
                        ec
                    ),
                    0,
                    "{label}: ECDSA_sign refuses"
                );
                assert_eq!(outlen, 0, "{label}: *siglen is zeroed");
                assert!(out.iter().all(|&b| b == 0xa5), "{label}: output untouched");
                assert_eq!(ERR_peek_error(), 0x0808_0003);
                ERR_clear_error();

                // The refusal is on the generic `BIGNUM` sequence, not the typed
                // arm, and nothing about it is cached.
                assert_eq!(
                    crate::ec::p256::fixed_base::probe::typed_kinv_count(),
                    typed_before,
                    "{label}: no typed inverse hand-off"
                );
                assert_eq!(
                    crate::ec::p256::fixed_base::probe::sign_count(),
                    sign_before,
                    "{label}: the typed arm must not have run"
                );

                BN_free(kinv_before);
                BN_free(r_before);
                BN_free(kinv);
                BN_free(r);
                BN_free(k);
                EC_POINT_free(point);
                BN_CTX_free(ctx);
                EC_KEY_free(ec);
            }

            BN_free(two_n);
            BN_free(two_256);
            EC_KEY_free(order_owner);
        }
    }

    /// Design B step 1 — the typed `k⁻¹` hand-off is value-identical to the
    /// pre-change path, and the ABI `kinvp` contract is unchanged.
    ///
    /// **Fixed synthetic population.** For each fixed nonce `k` the typed inverse
    /// ([`typed_order_inverse`]) is compared byte for byte with the pre-change
    /// `ossl_ec_group_do_inverse_ord` result on the *same* `k`, over a population
    /// spanning one limb, two limbs, four limbs and a value at or above the order.
    /// `r`, the two signing arms and the authority's defining formula are then
    /// evaluated on those same fixed values, and the typed signature is verified
    /// end to end against `Q = d·G`. This reference is not derived from the typed
    /// value, so a missing inversion is detected.
    ///
    /// **Live populations.** The internal hand-off (`ecdsa_sign_setup` with the
    /// typed slot, which must leave the `BIGNUM` `kinvp` NULL) and the ABI path
    /// (`ECDSA_sign_setup` with a caller `kinvp`, which must still receive a real
    /// `BIGNUM`) are each exercised for three draws; both produced signatures
    /// verify.
    ///
    /// *What makes this fail:* dropping the inversion (`Some(scalar)` instead of
    /// `Some(scalar.invert())`) breaks `typed_inv == generic_inv` and the
    /// end-to-end verify; writing a `BIGNUM` `k⁻¹` on the internal path breaks
    /// `kinv_bn.is_null()`; making the ABI path take the typed hand-off breaks
    /// `!kinv_abi.is_null()`; replacing `r = BN_nnmod(x(R))` breaks
    /// `(*sig).r == r_abi` and the verify.
    #[test]
    fn the_typed_inverse_hand_off_matches_the_bignum_path() {
        let dgst = [0x5au8; 32];
        // SAFETY: every object and buffer is created and released here; the
        // private `ecdsa_sign_setup` is called with this test's own slots.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let d = fixed_bn(&fixed_be(0x11, 32));
            assert!(!d.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);

            // Publish `Q = d·G` so the produced signatures can be verified.
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            // `m` exactly as `ossl_ecdsa_simple_sign_sig` forms it.
            let m = fixed_bn(&dgst);
            assert!(!m.is_null());
            assert_eq!(BN_nnmod(m, m, order, ctx), 1);

            // --- fixed population: typed inverse against the pre-change inverse ---
            let fixed_k: [&[u8]; 4] =
                [&[1], &fixed_be(0x22, 8), &fixed_be(0x33, 32), &[0xffu8; 32]];
            for (case, k_bytes) in fixed_k.iter().enumerate() {
                let k = fixed_bn(k_bytes);
                assert!(!k.is_null());

                // `r = x(k·G) mod n`, the coordinate the setup publishes.
                let point = EC_POINT_new(group);
                let x = BN_new();
                let r = BN_new();
                assert!(!point.is_null() && !x.is_null() && !r.is_null());
                assert_eq!(
                    EC_POINT_mul(group, point, k, ptr::null(), ptr::null(), ctx),
                    1
                );
                assert_eq!(
                    EC_POINT_get_affine_coordinates(group, point, x, ptr::null_mut(), ctx),
                    1
                );
                assert_eq!(BN_nnmod(r, x, order, ctx), 1);

                // The pre-change inverse on the same `k`.
                let generic_inv = BN_new();
                assert!(!generic_inv.is_null());
                assert_eq!(
                    ossl_ec_group_do_inverse_ord(group, generic_inv, k, ctx),
                    1,
                    "case {case}: the pre-change inverse must succeed"
                );

                // The typed hand-off: adopt `k` once and invert in the typed kernel.
                let typed = crate::ec::p256::fixed_base::typed_order_inverse(&*group, &*k);
                assert!(
                    typed.is_some(),
                    "case {case}: the typed inverse must be admitted"
                );
                let Some(typed_inverse) = typed.as_ref() else {
                    continue;
                };
                let typed_inv_bn = fixed_bn(typed_inverse.to_be_bytes().as_bytes());
                assert!(!typed_inv_bn.is_null());
                assert_eq!(
                    BN_ucmp(typed_inv_bn, generic_inv),
                    0,
                    "case {case}: the typed inverse must equal the pre-change inverse"
                );

                // Both signing entries and the defining formula, same values.
                let s_typed = BN_new();
                let s_staged = BN_new();
                assert!(!s_typed.is_null() && !s_staged.is_null());
                assert_eq!(
                    crate::ec::p256::fixed_base::try_sign_scalar_with_typed_inverse(
                        &*group,
                        &mut *s_typed,
                        &*r,
                        &*d,
                        typed_inverse,
                        &*m,
                    ),
                    Some(1),
                    "case {case}: the typed hand-off must be admitted"
                );
                assert_eq!(
                    crate::ec::p256::fixed_base::try_sign_scalar(
                        &*group,
                        &mut *s_staged,
                        &*r,
                        &*d,
                        &*generic_inv,
                        &*m,
                    ),
                    Some(1),
                    "case {case}: the pre-change entry must be admitted"
                );
                assert_eq!(
                    BN_ucmp(s_typed, s_staged),
                    0,
                    "case {case}: typed k^-1 must give the pre-change s"
                );

                let t = BN_new();
                let s_formula = BN_new();
                assert!(!t.is_null() && !s_formula.is_null());
                assert_eq!(BN_mod_mul(t, r, d, order, ctx), 1);
                assert_eq!(BN_mod_add(t, t, m, order, ctx), 1);
                assert_eq!(BN_mod_mul(s_formula, t, generic_inv, order, ctx), 1);
                assert_eq!(
                    BN_ucmp(s_typed, s_formula),
                    0,
                    "case {case}: the typed hand-off must equal the defining formula"
                );

                // End to end: the typed signature verifies against `Q = d·G`.
                let sig = ECDSA_SIG_new();
                assert!(!sig.is_null());
                assert_eq!(ECDSA_SIG_set0(sig, BN_dup(r), BN_dup(s_typed)), 1);
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    1,
                    "case {case}: the typed (r, s) must verify under Q"
                );
                ECDSA_SIG_free(sig);

                EC_POINT_free(point);
                BN_free(x);
                BN_free(t);
                BN_free(s_formula);
                BN_free(s_typed);
                BN_free(s_staged);
                BN_free(typed_inv_bn);
                BN_free(generic_inv);
                BN_free(r);
                BN_free(k);
            }

            for case in 0..3 {
                // --- live population 1: the internal typed hand-off ---
                let mut kinv_bn: *mut BigNum = ptr::null_mut();
                let mut rp: *mut BigNum = ptr::null_mut();
                let mut typed: Option<TypedSetup> = None;
                let typed_before = crate::ec::p256::fixed_base::probe::typed_kinv_count();
                assert_eq!(
                    ecdsa_sign_setup(
                        ec,
                        ctx,
                        &raw mut kinv_bn,
                        &raw mut rp,
                        dgst.as_ptr(),
                        dgst.len() as c_int,
                        0,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null(),
                        &raw mut typed,
                    ),
                    1,
                    "case {case}: the internal setup must succeed"
                );
                assert_eq!(
                    crate::ec::p256::fixed_base::probe::typed_kinv_count(),
                    typed_before + 1,
                    "case {case}: the internal path must hand off a typed inverse"
                );
                assert!(
                    kinv_bn.is_null(),
                    "case {case}: the internal path must not materialise a BIGNUM k^-1"
                );
                assert!(!rp.is_null(), "case {case}: r must be written");
                assert_eq!(BN_is_zero(rp), 0, "case {case}: r is non-zero");
                assert!(
                    typed.is_some(),
                    "case {case}: the internal path must hand back a typed k^-1"
                );
                let Some(setup) = typed.as_ref() else {
                    continue;
                };
                let typed_inverse = setup.kinv();

                // Design B step 2: the typed `r` the setup computed is exactly
                // the published component, including its normalised length.
                assert!(
                    setup.r().is_some(),
                    "case {case}: the typed comb must be admitted"
                );
                let Some(r_typed) = setup.r() else {
                    continue;
                };
                let typed_r_bn = BN_new();
                assert!(!typed_r_bn.is_null());
                assert!(
                    crate::ec::smpl::declassify_coordinate(
                        &mut *typed_r_bn,
                        &r_typed.to_canonical()
                    ),
                    "case {case}: the typed r must declassify"
                );
                assert_eq!(
                    BN_ucmp(typed_r_bn, rp),
                    0,
                    "case {case}: the typed r must equal the published r"
                );
                assert_eq!(
                    (*typed_r_bn).d,
                    (*rp).d,
                    "case {case}: the published r must keep the same normalised limbs"
                );
                BN_free(typed_r_bn);

                let s_typed = BN_new();
                assert!(!s_typed.is_null());
                let before = crate::ec::p256::fixed_base::probe::sign_count();
                assert_eq!(
                    crate::ec::p256::fixed_base::try_sign_scalar_with_typed_inverse(
                        &*group,
                        &mut *s_typed,
                        &*rp,
                        &*d,
                        typed_inverse,
                        &*m,
                    ),
                    Some(1),
                    "case {case}: the typed hand-off must be admitted"
                );
                assert_eq!(
                    crate::ec::p256::fixed_base::probe::sign_count(),
                    before + 1,
                    "case {case}: the typed arm must have run"
                );

                // The canonical `BIGNUM` of the same inverse: the operand the
                // pre-change hand-off would have written through
                // `store_coordinate`. The pre-change entry must agree on it.
                let kinv_bn_ref = fixed_bn(typed_inverse.to_be_bytes().as_bytes());
                let s_staged = BN_new();
                assert!(!kinv_bn_ref.is_null() && !s_staged.is_null());
                assert_eq!(
                    crate::ec::p256::fixed_base::try_sign_scalar(
                        &*group,
                        &mut *s_staged,
                        &*rp,
                        &*d,
                        &*kinv_bn_ref,
                        &*m,
                    ),
                    Some(1)
                );
                assert_eq!(
                    BN_ucmp(s_typed, s_staged),
                    0,
                    "case {case}: typed k^-1 must give the pre-change s"
                );

                let sig = ECDSA_SIG_new();
                assert!(!sig.is_null());
                assert_eq!(ECDSA_SIG_set0(sig, BN_dup(rp), BN_dup(s_typed)), 1);
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    1,
                    "case {case}: the internal typed signature must verify"
                );
                ECDSA_SIG_free(sig);

                BN_free(s_staged);
                BN_free(kinv_bn_ref);
                BN_free(s_typed);
                BN_clear_free(rp);
                // `typed` drops here and wipes its limbs.

                // --- live population 2: the ABI path with a caller `kinvp` ---
                let mut kinv_abi: *mut BigNum = ptr::null_mut();
                let mut r_abi: *mut BigNum = ptr::null_mut();
                let typed_before = crate::ec::p256::fixed_base::probe::typed_kinv_count();
                assert_eq!(
                    ECDSA_sign_setup(ec, ctx, &raw mut kinv_abi, &raw mut r_abi),
                    1,
                    "case {case}: ECDSA_sign_setup must succeed"
                );
                assert_eq!(
                    crate::ec::p256::fixed_base::probe::typed_kinv_count(),
                    typed_before,
                    "case {case}: the ABI path must not hand off a typed inverse"
                );
                assert!(
                    !kinv_abi.is_null(),
                    "case {case}: a non-NULL kinvp must receive a BIGNUM k^-1"
                );
                assert!(!r_abi.is_null());

                let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv_abi, r_abi, ec);
                assert!(
                    !sig.is_null(),
                    "case {case}: the supplied-nonce sign must succeed"
                );
                assert_eq!(
                    BN_ucmp((*sig).r, r_abi),
                    0,
                    "case {case}: the published r is the setup's r"
                );
                let s_abi_formula = BN_new();
                let t_abi = BN_new();
                assert!(!s_abi_formula.is_null() && !t_abi.is_null());
                assert_eq!(BN_mod_mul(t_abi, r_abi, d, order, ctx), 1);
                assert_eq!(BN_mod_add(t_abi, t_abi, m, order, ctx), 1);
                assert_eq!(BN_mod_mul(s_abi_formula, t_abi, kinv_abi, order, ctx), 1);
                assert_eq!(
                    BN_ucmp((*sig).s, s_abi_formula),
                    0,
                    "case {case}: the ABI (r, s) must equal the defining formula"
                );
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    1,
                    "case {case}: the ABI signature must verify"
                );

                ECDSA_SIG_free(sig);
                BN_free(s_abi_formula);
                BN_free(t_abi);
                BN_clear_free(kinv_abi);
                BN_clear_free(r_abi);
            }

            BN_free(m);
            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// A four-limb private scalar **at or above the group order** is still a valid
    /// typed input: the authority's Montgomery product reduces `d` modulo `n`, and
    /// the typed entry performs the same reduction. The typed arm must run and the
    /// caller must observe the authority's value.
    ///
    /// **Authority measurement** (OpenSSL 3.6.4, `court/authority-dsign-measure`):
    /// with `k = 0x11…11`, `dgst = 0x5a…5a`, `r = x(kG) mod n`,
    /// `kinv = k⁻¹ mod n`,
    /// - `d = n + 1` → `s = A45F14A0E74893B8800E6C428FB154135865EEDF5481EDF682FC3FDA33E80D92`
    /// - `d = n` → `s = D2D2D200000000D2D2D2D2D2D2D2D29B910AAD2031919AAA9901554851A648`
    /// - `d = 2^256 - 1` → `s = F2394E391AADFF5A2D243CA5D31B035406349FEAB248FAFBC1A0771D6DFC202B`
    ///
    /// Each is exactly `k⁻¹(m + r·(d mod n)) mod n`; the raw and reduced formulae
    /// agree because the product is modular. A five-limb `d` (`2n`) is outside the
    /// fixed width and the authority itself refuses it, so it is not admitted here.
    ///
    /// **`ECDSA_do_sign_ex`** supplies the fixed `(kinv, r)`: the typed arm must run
    /// and `s` must equal the authority value above. **`ECDSA_do_sign`** draws its
    /// nonce from the deterministic test stream: the typed path (whose KDF input is
    /// now the raw `d`, matching the authority) must produce exactly the
    /// authority-faithful generic path's `(r, s)`.
    ///
    /// *What makes each half fail (mutations).* For `ECDSA_do_sign_ex`: using the
    /// **unreduced** `d` instead of its residue, or refusing the key back to the
    /// generic path (the `sign_count` assertion), changes/fails the `s` check; the
    /// three hardcoded authority values are the exact OpenSSL 3.6.4 outputs for
    /// this fixed `(k, r, kinv, m)`. For `ECDSA_do_sign`: feeding the KDF the
    /// **reduced** `d` (`P256Scalar::to_be_bytes`) instead of the raw bytes makes
    /// the typed and generic `(r, s)` differ on the same seed; a silent fallback
    /// fails the `typed_draw_count` assertion.
    #[test]
    fn a_four_limb_private_scalar_at_or_above_the_order_takes_the_typed_arm() {
        use crate::ec::p256::fixed_base::probe::{
            set_typed_disabled, sign_count, typed_draw_count,
        };
        use crate::rand::rand_lib::deterministic_test_source::arm;

        let dgst = [0x5au8; 32];
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            // The fixed nonce the authority measurement used.
            let k_bytes = [0x11u8; 32];
            let k = fixed_bn(&k_bytes);
            assert!(!k.is_null());
            let point = EC_POINT_new(group);
            let x = BN_new();
            let r = BN_new();
            assert!(!point.is_null() && !x.is_null() && !r.is_null());
            assert_eq!(
                EC_POINT_mul(group, point, k, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(
                EC_POINT_get_affine_coordinates(group, point, x, ptr::null_mut(), ctx),
                1
            );
            assert_eq!(BN_nnmod(r, x, order, ctx), 1);
            let kinv = BN_mod_inverse(ptr::null_mut(), k, order, ctx);
            assert!(!kinv.is_null());

            let just_n = BN_dup(order);
            let n_plus_1 = BN_dup(order);
            let all_ones = fixed_bn(&[0xffu8; 32]);
            assert!(!just_n.is_null() && !n_plus_1.is_null() && !all_ones.is_null());
            assert_eq!(BN_add_word(n_plus_1, 1), 1);

            let cases: [(&str, *mut BigNum, &str); 3] = [
                (
                    "n",
                    just_n,
                    "D2D2D2D200000000D2D2D2D2D2D2D2D29B910AAD2031919AAA9901554851A648",
                ),
                (
                    "n+1",
                    n_plus_1,
                    "A45F14A0E74893B8800E6C428FB154135865EEDF5481EDF682FC3FDA33E80D92",
                ),
                (
                    "2^256-1",
                    all_ones,
                    "F2394E391AADFF5A2D243CA5D31B035406349FEAB248FAFBC1A0771D6DFC202B",
                ),
            ];

            for (label, d, expected_hex) in cases {
                assert!(BN_ucmp(d, order) >= 0, "{label}: d must be >= n");
                assert_eq!((*d).d.len(), 4, "{label}: d must be four limbs");
                assert_eq!(EC_KEY_set_private_key(ec, d), 1);

                let public = EC_POINT_new(group);
                assert!(!public.is_null());
                assert_eq!(
                    EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                    1
                );
                assert_eq!(EC_KEY_set_public_key(ec, public), 1);
                EC_POINT_free(public);

                let before = sign_count();
                let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
                assert!(!sig.is_null(), "{label}: the sign must succeed");
                assert_eq!(
                    sign_count(),
                    before + 1,
                    "{label}: a four-limb d >= n must take the typed arm"
                );

                let mut hex_bytes = expected_hex.as_bytes().to_vec();
                hex_bytes.push(0);
                let mut expected_ptr: *mut BigNum = ptr::null_mut();
                assert!(BN_hex2bn(&mut expected_ptr, hex_bytes.as_ptr().cast()) > 0);
                assert!(!expected_ptr.is_null());
                assert_eq!(
                    BN_ucmp((*sig).s, expected_ptr),
                    0,
                    "{label}: the typed s must equal the authority's value"
                );
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    1,
                    "{label}: the signature must verify under Q = d*G"
                );

                // The same value is the defining formula modulo n (the authority's
                // arithmetic); `BN_mod_mul` reduces `d` in the product.
                let m = fixed_bn(&dgst);
                let t = BN_new();
                let expected = BN_new();
                assert!(!m.is_null() && !t.is_null() && !expected.is_null());
                assert_eq!(BN_nnmod(m, m, order, ctx), 1);
                assert_eq!(BN_mod_mul(t, r, d, order, ctx), 1);
                assert_eq!(BN_mod_add(t, t, m, order, ctx), 1);
                assert_eq!(BN_mod_mul(expected, t, kinv, order, ctx), 1);
                assert_eq!(BN_ucmp((*sig).s, expected), 0, "{label}: s is the formula");

                BN_free(expected_ptr);
                BN_free(m);
                BN_free(t);
                BN_free(expected);
                ECDSA_SIG_free(sig);
            }

            // --- `ECDSA_do_sign`: typed == the authority-faithful generic path ---
            assert_eq!(EC_KEY_set_private_key(ec, n_plus_1), 1);
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, n_plus_1, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);
            const SEED: u64 = 0x5a5a_1f1f_c3c3_0909;
            set_typed_disabled(false);
            let typed_draws_before = typed_draw_count();
            let typed = {
                let _g = arm(SEED);
                ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
            };
            assert_eq!(
                typed_draw_count(),
                typed_draws_before + 1,
                "the typed nonce draw must run for a non-canonical four-limb d"
            );
            set_typed_disabled(true);
            let generic_draws_before = typed_draw_count();
            let generic = {
                let _g = arm(SEED);
                ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
            };
            assert_eq!(
                typed_draw_count(),
                generic_draws_before,
                "the disabled typed path must not take a typed draw"
            );
            set_typed_disabled(false);
            assert!(!typed.is_null() && !generic.is_null());
            assert_eq!(BN_ucmp((*typed).r, (*generic).r), 0, "r must be identical");
            assert_eq!(BN_ucmp((*typed).s, (*generic).s), 0, "s must be identical");
            assert_eq!(
                ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, typed, ec),
                1,
                "the typed internal signature must verify"
            );
            ECDSA_SIG_free(typed);
            ECDSA_SIG_free(generic);

            BN_free(k);
            EC_POINT_free(point);
            BN_free(x);
            BN_free(r);
            BN_clear_free(kinv);
            BN_free(n_plus_1);
            BN_free(all_ones);
            BN_free(just_n);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// A caller-supplied **negative** private scalar is contract-invalid metadata,
    /// but the authority has a defined observable and the crate matches it.
    ///
    /// **Authority measurement** (OpenSSL 3.6.4, `evidence/frc3/negd/`):
    /// - `EC_KEY_set_private_key` answers `1` for `-d`, with an empty error queue,
    ///   and stores `-d` (`EC_KEY_get0_private_key` returns the negative value);
    /// - `ECDSA_do_sign_ex` signs and returns the same `s` as the positive
    ///   magnitude (the Montgomery sequence uses the magnitude);
    /// - that signature verifies under `Q = |d|·G` and **not** under the point
    ///   `EC_POINT_mul(d)` produces from the signed value.
    ///
    /// The crate must therefore keep the sign as stored data, admit the fixed-width
    /// magnitude to the typed arm, and sign the magnitude. The test also pins the
    /// arm: `sign_count` must advance, so the negative scalar cannot silently fall
    /// back to the generic sequence (the previously reachable `neg` arm).
    ///
    /// *Mutations.* Reinstating `value.neg != 0` in `stage_private_scalar` (or
    /// `stage_limbs`/`stage_magnitude`) sends the scalar to the generic arm and
    /// fails the `sign_count` assertion; refusing the scalar at
    /// `EC_KEY_set_private_key` fails the import assertion; dropping the sign in
    /// `new_fixed_width_private` fails the stored-sign assertion.
    #[test]
    fn a_negative_private_scalar_takes_the_typed_arm_and_signs_its_magnitude() {
        use crate::ec::p256::fixed_base::probe::sign_count;

        let dgst = [0x5au8; 32];
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            // The fixed nonce the authority measurement used.
            let k_bytes = [0x11u8; 32];
            let k = fixed_bn(&k_bytes);
            assert!(!k.is_null());
            let point = EC_POINT_new(group);
            let x = BN_new();
            let r = BN_new();
            assert!(!point.is_null() && !x.is_null() && !r.is_null());
            assert_eq!(
                EC_POINT_mul(group, point, k, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(
                EC_POINT_get_affine_coordinates(group, point, x, ptr::null_mut(), ctx),
                1
            );
            assert_eq!(BN_nnmod(r, x, order, ctx), 1);
            let kinv = BN_mod_inverse(ptr::null_mut(), k, order, ctx);
            assert!(!kinv.is_null());

            let n_minus_1 = BN_dup(order);
            assert!(!n_minus_1.is_null());
            assert_eq!(BN_sub_word(n_minus_1, 1), 1);
            let neg_one = fixed_bn(&[0x01]);
            assert!(!neg_one.is_null());
            BN_set_negative(neg_one, 1);
            BN_set_negative(n_minus_1, 1);

            let cases: [(&str, *mut BigNum, &str); 2] = [
                (
                    "-1",
                    neg_one,
                    "A45F14A0E74893B8800E6C428FB154135865EEDF5481EDF682FC3FDA33E80D92",
                ),
                (
                    "-(n-1)",
                    n_minus_1,
                    "0146910418B76C482597396315F4519221D52BCD44C996B9DE7BF80D605819AD",
                ),
            ];

            for (label, d, expected_hex) in cases {
                assert_eq!(BN_is_negative(d), 1, "{label}: input must be negative");
                crate::runtime::err::ERR_clear_error();
                assert_eq!(EC_KEY_set_private_key(ec, d), 1, "{label}: import");
                assert_eq!(
                    crate::runtime::err::ERR_peek_error(),
                    0,
                    "{label}: import must not raise, as the authority does not"
                );

                let stored = EC_KEY_get0_private_key(ec);
                assert!(!stored.is_null());
                assert_eq!((*stored).neg, 1, "{label}: the sign is preserved as data");
                assert_eq!(
                    (*stored).d.len(),
                    4,
                    "{label}: a negative scalar is stored at the fixed width"
                );

                // The signature is the magnitude's: verify against |d|*G.
                let magnitude = BN_dup(d);
                assert!(!magnitude.is_null());
                BN_set_negative(magnitude, 0);
                let public = EC_POINT_new(group);
                assert!(!public.is_null());
                assert_eq!(
                    EC_POINT_mul(group, public, magnitude, ptr::null(), ptr::null(), ctx),
                    1
                );
                assert_eq!(EC_KEY_set_public_key(ec, public), 1);

                let before = sign_count();
                let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
                assert!(!sig.is_null(), "{label}: the sign must succeed");
                assert_eq!(
                    sign_count(),
                    before + 1,
                    "{label}: a negative fixed-width d must take the typed arm"
                );
                assert_eq!(
                    crate::runtime::err::ERR_peek_error(),
                    0,
                    "{label}: signing must not raise, as the authority does not"
                );

                let mut hex_bytes = expected_hex.as_bytes().to_vec();
                hex_bytes.push(0);
                let mut expected_ptr: *mut BigNum = ptr::null_mut();
                assert!(BN_hex2bn(&mut expected_ptr, hex_bytes.as_ptr().cast()) > 0);
                assert!(!expected_ptr.is_null());
                assert_eq!(
                    BN_ucmp((*sig).s, expected_ptr),
                    0,
                    "{label}: s must be the authority's magnitude signature"
                );
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    1,
                    "{label}: the magnitude signature verifies under Q = |d|*G"
                );

                // The DER entry point answers the same: 1 under Q(|d|), 0 under
                // the signed point (the authority's measured result).
                let mut der_buf = [0u8; 72];
                let mut der_ptr = der_buf.as_mut_ptr();
                let der_len = i2d_ECDSA_SIG(sig, &raw mut der_ptr);
                assert!(der_len > 0 && der_len as usize <= der_buf.len());
                assert_eq!(
                    ECDSA_verify(
                        0,
                        dgst.as_ptr(),
                        dgst.len() as c_int,
                        der_buf.as_ptr(),
                        der_len,
                        ec
                    ),
                    1,
                    "{label}: ECDSA_verify under Q = |d|*G"
                );

                // The authority's caller-visible consequence: the point from the
                // signed value is the negation, so the same signature does not
                // verify against it.
                assert_eq!(
                    EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                    1
                );
                assert_eq!(EC_KEY_set_public_key(ec, public), 1);
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    0,
                    "{label}: the signature must not verify under the signed point"
                );
                assert_eq!(
                    ECDSA_verify(
                        0,
                        dgst.as_ptr(),
                        dgst.len() as c_int,
                        der_buf.as_ptr(),
                        der_len,
                        ec
                    ),
                    0,
                    "{label}: ECDSA_verify must not accept the signed point"
                );

                EC_POINT_free(public);
                BN_free(magnitude);
                BN_free(expected_ptr);
                ECDSA_SIG_free(sig);
            }

            BN_free(neg_one);
            BN_free(n_minus_1);
            BN_free(k);
            EC_POINT_free(point);
            BN_free(x);
            BN_free(r);
            BN_clear_free(kinv);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// The deterministic entry threads the typed nonce hand-off: on the default
    /// P-256 signing dispatch, `ossl_ecdsa_deterministic_sign` consumes the typed
    /// inverse directly, so the crate-produced `kinv` never becomes a normalised
    /// `BIGNUM` and is never staged. The signature must stay byte-identical to the
    /// pre-change generic re-entry, including for a digest wider than the order
    /// (the nonce KDF consumes the *raw* `dlen`, not the truncated one) and for a
    /// `nonce_type` that is neither 0 nor 1.
    #[test]
    fn the_deterministic_entry_consumes_the_typed_nonce_and_matches_the_generic_path() {
        use crate::ec::p256::fixed_base::probe::{
            set_typed_disabled, sign_count, typed_kinv_count,
        };
        use crate::rand::rand_lib::deterministic_test_source::arm;

        // A digest wider than the P-256 order: the KDF must see all 48 bytes while
        // the signing arithmetic truncates `m` to 32.
        let dgst = [0x9cu8; 48];
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&fixed_be(0x42, 32));
            assert!(!d.is_null());
            assert_eq!((*d).d.len(), 4);
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            let sig_size = ECDSA_size(ec) as usize;
            assert!(sig_size > 0);

            const SEED: u64 = 0x0de7_e2d1_0000_0002;
            const NONCE_TYPE: c_uint = 2; // neither 0 (random) nor 1 (RFC 6979)
            let digestname = c"SHA256".as_ptr();

            let mut typed_sig = vec![0u8; sig_size];
            let mut typed_len: c_uint = 0;
            let kinv_before = typed_kinv_count();
            let sign_before = sign_count();
            set_typed_disabled(false);
            let typed_ret = {
                let _g = arm(SEED);
                ossl_ecdsa_deterministic_sign(
                    dgst.as_ptr(),
                    dgst.len() as c_int,
                    typed_sig.as_mut_ptr(),
                    &mut typed_len,
                    ec,
                    NONCE_TYPE,
                    digestname,
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            assert_eq!(typed_ret, 1, "the deterministic typed sign must succeed");
            assert_eq!(
                typed_kinv_count(),
                kinv_before + 1,
                "the typed inverse must be produced, so the typed arm ran"
            );
            assert_eq!(
                sign_count(),
                sign_before + 1,
                "the typed sign arm must run, not the generic fall-through"
            );

            let mut generic_sig = vec![0u8; sig_size];
            let mut generic_len: c_uint = 0;
            let kinv_before_generic = typed_kinv_count();
            set_typed_disabled(true);
            let generic_ret = {
                let _g = arm(SEED);
                ossl_ecdsa_deterministic_sign(
                    dgst.as_ptr(),
                    dgst.len() as c_int,
                    generic_sig.as_mut_ptr(),
                    &mut generic_len,
                    ec,
                    NONCE_TYPE,
                    digestname,
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            set_typed_disabled(false);
            assert_eq!(
                generic_ret, 1,
                "the generic deterministic sign must succeed"
            );
            assert_eq!(
                typed_kinv_count(),
                kinv_before_generic,
                "the disabled typed path must not produce a typed inverse"
            );

            assert_eq!(typed_len, generic_len);
            assert_eq!(
                &typed_sig[..typed_len as usize],
                &generic_sig[..generic_len as usize],
                "the typed deterministic signature must equal the generic re-entry, DER included"
            );
            assert_eq!(
                ossl_ecdsa_verify(
                    0,
                    dgst.as_ptr(),
                    dgst.len() as c_int,
                    typed_sig.as_ptr(),
                    typed_len as c_int,
                    ec,
                ),
                1,
                "the typed deterministic signature must verify"
            );

            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// The deterministic entry keeps the authority's fixed-nonce `s == 0`
    /// semantics: because the nonce is supplied (now typed), a zero `s` raises
    /// `EC_R_NEED_NEW_SETUP_VALUES` and does not redraw. The forced-redraw seam
    /// turns the first successful typed attempt into `s == 0`; the entry must fail
    /// with exactly one attempt and one typed inverse.
    #[test]
    fn the_deterministic_entry_does_not_redraw_on_zero_s() {
        use crate::ec::p256::fixed_base::probe::{
            arm_forced_redraw, attempt_rs, clear_attempt_rs, set_typed_disabled,
            take_forced_redraw, typed_kinv_count,
        };
        use crate::rand::rand_lib::deterministic_test_source::arm;

        let dgst = [0x6bu8; 32];
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&fixed_be(0x11, 32));
            assert!(!d.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            let sig_size = ECDSA_size(ec) as usize;
            let mut sig = vec![0u8; sig_size];
            let mut siglen: c_uint = 0;

            let _ = take_forced_redraw();
            clear_attempt_rs();
            set_typed_disabled(false);
            let kinv_before = typed_kinv_count();
            arm_forced_redraw();
            let ret = {
                let _g = arm(0x0de7_e2d1_0000_0003);
                ossl_ecdsa_deterministic_sign(
                    dgst.as_ptr(),
                    dgst.len() as c_int,
                    sig.as_mut_ptr(),
                    &mut siglen,
                    ec,
                    2,
                    c"SHA256".as_ptr(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            // Always drain a one-shot seam so it cannot leak to another test.
            let _ = take_forced_redraw();
            assert_eq!(ret, 0, "a zero s with a fixed nonce must fail, not redraw");
            assert_eq!(siglen, 0);
            assert_eq!(
                typed_kinv_count(),
                kinv_before + 1,
                "exactly one typed nonce attempt: no redraw"
            );
            assert_eq!(
                attempt_rs().len(),
                1,
                "exactly one signing attempt: no redraw"
            );

            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// Allocation-failure sweep for the typed nonce setup: the first half of the
    /// deterministic path. Every distinct seam-visible allocation the typed setup
    /// reaches must, when failed, be reported as a setup failure rather than abort,
    /// and the setup must succeed once the seam is disarmed. The encoder half is
    /// covered by `the_deterministic_entry_reports_an_encoder_allocation_failure`,
    /// which pins the item-7.7 divergence from the authority's unchecked return.
    #[test]
    fn every_allocation_failure_in_the_typed_setup_is_reported() {
        use crate::rand::rand_lib::deterministic_test_source::arm;

        let dgst = [0x9cu8; 48];
        const SEED: u64 = 0x0de7_e2d1_0000_0004;
        let digestname = c"SHA256".as_ptr();
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&fixed_be(0x55, 32));
            assert!(!d.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            let allocations = crate::bn::alloc::test_fail::sweep_sites(|| {
                let mut kinv: *mut BigNum = ptr::null_mut();
                let mut r: *mut BigNum = ptr::null_mut();
                let mut typed: Option<TypedSetup> = None;
                let ok = {
                    let _g = arm(SEED);
                    ecdsa_sign_setup(
                        ec,
                        ptr::null_mut(),
                        &raw mut kinv,
                        &raw mut r,
                        dgst.as_ptr(),
                        dgst.len() as c_int,
                        2,
                        digestname,
                        ptr::null_mut(),
                        ptr::null(),
                        &raw mut typed,
                    ) == 1
                };
                let hand_off = ok && typed.is_some();
                drop(typed);
                BN_clear_free(kinv);
                BN_clear_free(r);
                hand_off
            });
            assert!(allocations > 0, "the seam must see the typed setup");

            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// **Item 7.7 — the deterministic entry.** The DER encoder is fallible: a refused
    /// allocation inside `i2d_ECDSA_SIG` makes it answer `-1`. The authority stores
    /// that `-1` into the unsigned `*siglen` and still returns success — measured
    /// against the pinned 3.6.4 prefix, the deterministic and low-level entries both
    /// answer `ret=1, *siglen=0xFFFFFFFF` with `ERR_R_MALLOC_FAILURE` on the queue.
    /// The crate reports the refusal instead: return 0 with `*siglen = 0`, keeping
    /// the authority's own `ERR_R_MALLOC_FAILURE` record (`0x078C0100`).
    ///
    /// **Mutation (statement):** restore `*siglen = i2d_ECDSA_SIG(s, &raw mut sigp)
    /// as c_uint;` and drop the `encoded < 0` check. The encoder-site arm then returns
    /// 1 with `*siglen == 0xFFFF_FFFF`, so the `ret`/`siglen` assertions below fail.
    /// Reverting the check restores the pass.
    #[test]
    fn the_deterministic_entry_reports_an_encoder_allocation_failure() {
        use crate::bn::alloc::test_fail::{fail_at_site, sites_reached};
        use crate::rand::rand_lib::deterministic_test_source::arm;
        use crate::runtime::err::{ERR_clear_error, ERR_peek_error};

        const SEED: u64 = 0x0de7_e2d1_0000_0007;
        const NONCE_TYPE: c_uint = 2;
        let dgst = [0x9cu8; 48];
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&fixed_be(0x77, 32));
            assert!(!d.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            let sig_size = ECDSA_size(ec) as usize;
            assert!(sig_size > 0);
            let sign_once = |siglen: &mut c_uint| {
                let mut sig = vec![0u8; sig_size];
                let _g = arm(SEED);
                ossl_ecdsa_deterministic_sign(
                    dgst.as_ptr(),
                    dgst.len() as c_int,
                    sig.as_mut_ptr(),
                    siglen,
                    ec,
                    NONCE_TYPE,
                    c"SHA256".as_ptr(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };

            let mut scratch: c_uint = 0;
            let sites = sites_reached(|| sign_once(&mut scratch) == 1);
            let encoder: Vec<_> = sites
                .into_iter()
                .filter(|site| site.file().ends_with("src/ec/asn1.rs"))
                .collect();
            assert!(
                !encoder.is_empty(),
                "the DER encoder must reach the allocation seam"
            );
            for site in &encoder {
                let _g = fail_at_site(site);
                let mut siglen: c_uint = c_uint::MAX;
                ERR_clear_error();
                let ret = sign_once(&mut siglen);
                assert_eq!(ret, 0, "an encoder refusal at {site:?} must be reported");
                assert_eq!(
                    siglen, 0,
                    "an encoder refusal at {site:?} must zero *siglen"
                );
                assert_eq!(
                    ERR_peek_error(),
                    0x078C_0100,
                    "the refused block raises the authority's ERR_R_MALLOC_FAILURE"
                );
                ERR_clear_error();
            }

            // Disarmed control: the entry still succeeds with a real length.
            let mut siglen: c_uint = c_uint::MAX;
            assert_eq!(sign_once(&mut siglen), 1);
            assert!(siglen > 0 && siglen as usize <= sig_size);

            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// **Item 7.7 — the low-level `ossl_ecdsa_sign` sibling.** `ECDSA_sign` reaches
    /// this entry, and the authority makes the same unchecked assignment at
    /// `ecdsa_ossl.c:90` as the deterministic entry does at `:123` (both measured to
    /// return 1 with `*siglen = 0xFFFFFFFF` on an encoder refusal). The crate reports
    /// the refusal here too, so the two entries cannot drift apart.
    ///
    /// **Mutation (statement):** restore the unchecked `*siglen = i2d_ECDSA_SIG(...)
    /// as c_uint;` in `ossl_ecdsa_sign`; the `ret`/`siglen` assertions below then fail.
    #[test]
    fn the_low_level_sign_entry_reports_an_encoder_allocation_failure() {
        use crate::bn::alloc::test_fail::{fail_at_site, sites_reached};
        use crate::rand::rand_lib::deterministic_test_source::arm;
        use crate::runtime::err::{ERR_clear_error, ERR_peek_error};

        const SEED: u64 = 0x0de7_e2d1_0000_0008;
        let dgst = [0x3cu8; 32];
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&fixed_be(0x66, 32));
            assert!(!d.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            let sig_size = ECDSA_size(ec) as usize;
            assert!(sig_size > 0);
            let sign_once = |siglen: &mut c_uint| {
                let mut sig = vec![0u8; sig_size];
                let _g = arm(SEED);
                ossl_ecdsa_sign(
                    0,
                    dgst.as_ptr(),
                    dgst.len() as c_int,
                    sig.as_mut_ptr(),
                    siglen,
                    ptr::null(),
                    ptr::null(),
                    ec,
                )
            };

            let mut scratch: c_uint = 0;
            let sites = sites_reached(|| sign_once(&mut scratch) == 1);
            let encoder: Vec<_> = sites
                .into_iter()
                .filter(|site| site.file().ends_with("src/ec/asn1.rs"))
                .collect();
            assert!(
                !encoder.is_empty(),
                "the DER encoder must reach the allocation seam"
            );
            for site in &encoder {
                let _g = fail_at_site(site);
                let mut siglen: c_uint = c_uint::MAX;
                ERR_clear_error();
                let ret = sign_once(&mut siglen);
                assert_eq!(ret, 0, "an encoder refusal at {site:?} must be reported");
                assert_eq!(
                    siglen, 0,
                    "an encoder refusal at {site:?} must zero *siglen"
                );
                assert_eq!(
                    ERR_peek_error(),
                    0x078C_0100,
                    "the refused block raises the authority's ERR_R_MALLOC_FAILURE"
                );
                ERR_clear_error();
            }

            // Disarmed control: the entry still succeeds with a real length.
            let mut siglen: c_uint = c_uint::MAX;
            assert_eq!(sign_once(&mut siglen), 1);
            assert!(siglen > 0 && siglen as usize <= sig_size);

            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// The key's signing path reads only the crate-owned fixed-width private
    /// scalar; the caller's variable-length `BIGNUM` is read once, at
    /// `EC_KEY_set_private_key`, and never again.
    ///
    /// The scalar here has a **zero top limb** (its normalised width is three
    /// limbs; the fixed-width storage is four), so it is exactly the value class
    /// where a consumer that assumed normalisation could differ. This test fixes
    /// what the caller observes at that boundary: `BN_num_bits`, `BN_bn2bin` and
    /// `BN_cmp` are value-based and see the same number as the caller's object.
    ///
    /// The import copies the scalar into a **distinct** object and the sign uses
    /// that copy. Mutating the caller's object afterwards therefore cannot change
    /// a signature: both signs below use the same fixed `(kinv, r)` and the same
    /// key-owned `d`, so `s` must be identical.
    ///
    /// **Mutation (statement):** make `EC_KEY_set_private_key` retain the caller's
    /// object (`(*key).priv_key = priv_key as *mut BigNum` instead of `tmp_key`).
    /// The `BN_set_word(d, 7)` below then changes the scalar the signing path
    /// reads, so the pointer-inequality assertion fails first and the `s`
    /// equality would fail next. Reverting the line restores the pass; the
    /// observed failure output is recorded in `evidence/frc3/ADJUDICATION-1d3aac93.md`
    /// §14.
    #[test]
    fn the_sign_path_reads_the_key_owned_scalar_not_the_callers_bignum() {
        let dgst = [0x3cu8; 32];
        // A 32-byte big-endian scalar whose most significant limb is zero: the
        // normalised width is three limbs, the fixed-width storage four.
        let mut scalar = [0u8; 32];
        scalar[8..].copy_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
        ]);

        // SAFETY: every object is created and released here; every pointer is
        // null-checked before use.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&scalar);
            assert!(!d.is_null());
            assert_eq!(
                (*d).d.len(),
                3,
                "the caller's scalar is normalised to three limbs"
            );
            let bits = BN_num_bits(d);
            let words_before = BN_dup(d);
            assert!(!words_before.is_null());

            assert_eq!(EC_KEY_set_private_key(ec, d), 1);
            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());
            assert!(
                !core::ptr::eq(priv_key, d as *const BigNum),
                "the key must own a distinct scalar, not the caller's object"
            );
            assert_eq!(
                (*priv_key).d.len(),
                4,
                "the key's copy is stored at the fixed four-limb width"
            );
            assert_eq!(
                BN_num_bits(priv_key),
                bits,
                "BN_num_bits is value-based: the zero top limb does not change it"
            );
            assert_eq!(BN_cmp(priv_key, d), 0, "comparison is value-based");

            // Serialisation is value-based too: both encode the same bytes.
            let n = usize::try_from(bits).unwrap_or(0).div_ceil(8);
            let n_c = c_int::try_from(n).unwrap_or(-1);
            let mut from_priv = vec![0u8; n];
            let mut from_caller = vec![0u8; n];
            assert_eq!(BN_bn2bin(priv_key, from_priv.as_mut_ptr()), n_c);
            assert_eq!(BN_bn2bin(d, from_caller.as_mut_ptr()), n_c);
            assert_eq!(from_priv, from_caller, "serialisation is value-based");

            // The public key is the original scalar's; the key keeps signing with
            // the original after the caller's object is overwritten.
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            let mut kinv: *mut BigNum = ptr::null_mut();
            let mut r: *mut BigNum = ptr::null_mut();
            assert_eq!(ECDSA_sign_setup(ec, ptr::null_mut(), &mut kinv, &mut r), 1);
            assert!(!kinv.is_null() && !r.is_null());

            let first = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
            assert!(!first.is_null(), "the first sign must succeed");

            // Overwrite the caller's object. A `BIGNUM` the signing path still
            // read would now be seven (one limb); the key-owned copy is untouched.
            assert_eq!(BN_set_word(d, 7), 1);
            assert_eq!(BN_num_bits(d), 3);

            let second = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
            assert!(!second.is_null(), "the second sign must succeed");
            assert_eq!(
                BN_ucmp((*first).r, (*second).r),
                0,
                "r must not depend on the caller's object"
            );
            assert_eq!(
                BN_ucmp((*first).s, (*second).s),
                0,
                "s must not depend on the caller's object"
            );
            assert_eq!(
                BN_ucmp(priv_key, words_before),
                0,
                "the key's scalar still holds the imported value"
            );
            assert_eq!(
                ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, second, ec),
                1,
                "the signature verifies under the original public key"
            );

            ECDSA_SIG_free(first);
            ECDSA_SIG_free(second);
            BN_clear_free(kinv);
            BN_free(r);
            BN_free(words_before);
            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// The fixed-width storage is **invisible** to the word predicates after the
    /// value-based repair. `EC_KEY_set_private_key` stores the scalar with
    /// `d.len() == 4`, but `BN_is_one`, `BN_is_word`, `BN_abs_is_word` and
    /// `BN_get_word` now compare the trimmed magnitude, so the key's object and
    /// the caller's normalised object answer the same — the authority's answer
    /// for the value.
    ///
    /// The value-based consumers are unaffected too: `BN_num_bits`, `BN_bn2bin`
    /// and `BN_cmp` all use the value. The pre-fix answer (the stored width hid
    /// `len == 1`) is recorded in `ADJUDICATION-1d3aac93.md` §14.5, which also
    /// carries the post-fix note for this repair.
    #[test]
    fn the_fixed_width_storage_is_invisible_to_the_word_predicates() {
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let one = fixed_bn(&[1u8]);
            assert!(!one.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, one), 1);
            let stored = EC_KEY_get0_private_key(ec);
            assert!(!stored.is_null());

            assert_eq!((*one).d.len(), 1, "the caller's object is normalised");
            assert_eq!((*stored).d.len(), 4, "the key's storage is fixed width");
            assert_eq!(BN_is_one(one), 1, "the caller's object is one");
            assert_eq!(
                BN_is_one(stored),
                1,
                "the stored width no longer hides len == 1"
            );
            assert_eq!(BN_is_word(one, 1), 1);
            assert_eq!(BN_is_word(stored, 1), 1, "the stored wide form is the word");
            assert_eq!(BN_abs_is_word(stored, 1), 1);
            assert_eq!(BN_get_word(stored), 1, "the stored wide form fits a word");
            assert_eq!(BN_get_word(one), 1);

            // The three value-based consumers agree for the same value.
            assert_eq!(BN_num_bits(stored), BN_num_bits(one));
            assert_eq!(BN_cmp(stored, one), 0);

            BN_free(one);
            EC_KEY_free(ec);
        }
    }

    /// The nonce admission refuses a method-provided `mul`. With the standard
    /// P-256 group otherwise unchanged, the group still passes the ladder
    /// admission (`admits`) but fails `typed_nonce_admits`, so the generic nonce
    /// draw and the generic sign must run and no typed value may enter the typed
    /// pipeline.
    ///
    /// The patched method table is a local copy of the plain ladder table with
    /// only its `mul` column set, and the function installed is exactly the one
    /// `EC_POINT_mul` falls through to, so the generic sequence's own result is
    /// preserved. The other two extra conditions of `typed_nonce_admits`
    /// (`field_inverse_mod_ord`, `mont_data`) are refused by the same predicate
    /// read.
    #[test]
    fn a_method_provided_mul_refuses_the_typed_nonce_path() {
        let dgst = [0x5au8; 32];
        // SAFETY: every object is created and released here; the method table is
        // a local copy restored before the key is freed.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let group_mut = group.cast_mut();
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&fixed_be(0x11, 32));
            assert!(!d.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);

            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            assert!(crate::ec::p256::fixed_base::admits(group.as_ref()));
            assert!(crate::ec::p256::fixed_base::typed_nonce_admits(&*group));

            // A local copy of the method table with only `mul` set. `EcMethod`
            // has no destructor and all its members are plain pointers, so a
            // bitwise copy from the static table is a complete value.
            let original_meth = (*group_mut).meth;
            let mut patched: crate::ec::EcMethod = ptr::read(original_meth);
            patched.mul = Some(crate::ec::mult::ossl_ec_wNAF_mul as crate::ec::EcPointMulFn);
            (*group_mut).meth = &patched as *const crate::ec::EcMethod;

            assert!(
                crate::ec::p256::fixed_base::admits(group.as_ref()),
                "the ladder admission must be unchanged"
            );
            assert!(
                !crate::ec::p256::fixed_base::typed_nonce_admits(&*group),
                "a method-provided mul must refuse the typed nonce path"
            );

            let typed_draw_before = crate::ec::p256::fixed_base::probe::typed_draw_count();
            let typed_nonce_before = crate::ec::p256::fixed_base::probe::typed_nonce_count();

            let sig = ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec);
            assert!(!sig.is_null(), "the generic path must still sign");
            assert_eq!(
                crate::ec::p256::fixed_base::probe::typed_draw_count(),
                typed_draw_before,
                "no typed nonce may be drawn when the method provides mul"
            );
            // The mixed `BIGNUM`-nonce adoption is removed: when the typed comb
            // cannot run (here, a method-provided `mul`), the generic path draws
            // no typed nonce and stages no secret `k` through a typed entry.
            assert_eq!(
                crate::ec::p256::fixed_base::probe::typed_nonce_count(),
                typed_nonce_before,
                "the generic path must not adopt a typed nonce"
            );

            (*group_mut).meth = original_meth;
            assert_eq!(
                ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                1,
                "the generic signature must verify"
            );

            ECDSA_SIG_free(sig);
            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// The typed `k⁻¹` slot is scoped to one sign attempt. Force the authority's
    /// `s == 0` redraw on the first typed attempt and assert that the second
    /// attempt draws a fresh nonce, takes a fresh typed hand-off, and produces a
    /// verifying signature — i.e. it never observes the first attempt's inverse.
    ///
    /// The redraw is forced through a **test-only** seam
    /// (`fixed_base::probe::arm_forced_redraw`), compiled only under `cfg(test)`.
    #[test]
    fn a_forced_redraw_does_not_reuse_the_previous_typed_inverse() {
        let dgst = [0x6bu8; 32];
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            // Canonical `d`, so the typed hand-off is taken on both attempts.
            let d = fixed_bn(&fixed_be(0x11, 32));
            assert!(!d.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);
            let public = EC_POINT_new(group);
            assert!(!public.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            EC_POINT_free(public);

            // Clear any state a previous test on this thread left behind.
            let _ = crate::ec::p256::fixed_base::probe::take_forced_redraw();
            crate::ec::p256::fixed_base::probe::clear_attempt_rs();
            crate::ec::p256::fixed_base::probe::clear_slot_states();
            let typed_before = crate::ec::p256::fixed_base::probe::typed_kinv_count();
            let sign_before = crate::ec::p256::fixed_base::probe::sign_count();
            crate::ec::p256::fixed_base::probe::arm_forced_redraw();

            let sig = ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec);
            assert!(!sig.is_null(), "the redrawn signature must be produced");
            assert_eq!(
                crate::ec::p256::fixed_base::probe::typed_kinv_count(),
                typed_before + 2,
                "each attempt must hand off its own typed k^-1"
            );
            assert_eq!(
                crate::ec::p256::fixed_base::probe::sign_count(),
                sign_before + 2,
                "each attempt must run the typed sign arm"
            );
            let rs = crate::ec::p256::fixed_base::probe::attempt_rs();
            assert_eq!(rs.len(), 2, "exactly one forced redraw must have occurred");
            assert_ne!(
                rs[0], rs[1],
                "the redraw must draw a fresh nonce, not reuse the first attempt's"
            );
            let slot_states = crate::ec::p256::fixed_base::probe::slot_states();
            assert_eq!(
                slot_states.as_slice(),
                &[true, true],
                "the typed slot must be re-created `None` at the start of every attempt"
            );
            assert_eq!(
                ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                1,
                "the redrawn signature must verify"
            );

            ECDSA_SIG_free(sig);
            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// Design B step 2 — the typed `r` reduction must equal the pre-change
    /// `BN_nnmod(r, x, order)` for every shape of `x(k·G)`.
    ///
    /// **Fixed population.** A value with fewer than four significant limbs
    /// (zero and a one-limb value), a two-limb value, `2^255`, `n - 1` (the
    /// largest `x < n`), and values at or above `n` (`n`, `n + 1`, `p - 1`), plus
    /// the all-ones value. For each, the typed residue is declassified through
    /// the same boundary the sign uses and compared with `BN_nnmod` on the same
    /// `BIGNUM` value. Both the value (`BN_ucmp`) and the normalised limb vector
    /// are compared, so a wrong length fails and not only a wrong value.
    ///
    /// *What makes this fail:* dropping the reduction (the `x >= n` cases: `n`
    /// must reduce to zero and `p - 1` must change), or staging fewer than four
    /// limbs (`from_canonical_reduced(&[x[0], x[1], 0, 0])`, which the two-limb
    /// and four-limb cases detect).
    #[test]
    fn the_typed_r_reduction_matches_bn_nnmod() {
        let order = crate::ec::p256::ORDER_MODULUS;
        let p = crate::ec::p256::FIELD_MODULUS;
        let mut n_minus_1 = order;
        // `n`'s low limb is odd, so no borrow propagates.
        n_minus_1[0] -= 1;
        let mut n_plus_1 = order;
        n_plus_1[0] += 1;
        let mut p_minus_1 = p;
        p_minus_1[0] -= 1;
        let cases: [(&str, [u64; 4]); 9] = [
            ("zero (fewer than four limbs)", [0, 0, 0, 0]),
            ("one limb", [5, 0, 0, 0]),
            (
                "two limbs",
                [0x0123_4567_89ab_cdef, 0x0000_0000_fedc_ba98, 0, 0],
            ),
            ("2^255", [0, 0, 0, 0x8000_0000_0000_0000]),
            ("n - 1", n_minus_1),
            ("n", order),
            ("n + 1", n_plus_1),
            ("p - 1", p_minus_1),
            ("2^256 - 1", [u64::MAX; 4]),
        ];
        // SAFETY: every pointer is a fresh object this test owns and null-checks.
        unsafe {
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let order_bn = bn_from_limbs(&order);

            for (name, x) in cases {
                let x_bn = bn_from_limbs(&x);
                let reference = BN_new();
                assert!(!reference.is_null());
                assert_eq!(
                    BN_nnmod(reference, x_bn, order_bn, ctx),
                    1,
                    "{name}: the reference reduction must succeed"
                );

                let typed = crate::ec::p256::fixed_base::typed_r_from_x(&x);
                let typed_bn = BN_new();
                assert!(!typed_bn.is_null());
                assert!(
                    crate::ec::smpl::declassify_coordinate(&mut *typed_bn, &typed.to_canonical()),
                    "{name}: the typed residue must declassify"
                );

                assert_eq!(
                    BN_ucmp(typed_bn, reference),
                    0,
                    "{name}: the typed r must equal BN_nnmod"
                );
                assert_eq!(
                    (*typed_bn).d,
                    (*reference).d,
                    "{name}: the typed r must keep the normalised limbs"
                );
                assert_eq!((*typed_bn).neg, 0, "{name}: r is non-negative");

                // Non-vacuity: the cases really straddle the order.
                match name {
                    "one limb" => assert_eq!((*typed_bn).d, vec![5u64]),
                    "n" => assert_eq!(BN_is_zero(typed_bn), 1, "n reduces to zero"),
                    "p - 1" => assert_ne!(
                        BN_ucmp(typed_bn, x_bn),
                        0,
                        "p - 1 is above n, so the residue must change"
                    ),
                    _ => {}
                }

                BN_free(x_bn);
                BN_free(reference);
                BN_free(typed_bn);
            }

            BN_free(order_bn);
            BN_CTX_free(ctx);
        }
    }

    /// Design B step 2 — the typed comb's `x(k·G) mod n` is the value the
    /// generic `EC_POINT_mul` → `EC_POINT_get_affine_coordinates` → `BN_nnmod`
    /// sequence produces, for a fixed nonce population.
    ///
    /// *What makes this fail:* reading `affine.y` instead of `affine.x` in the
    /// typed arm, or returning an unreduced `x` — either makes `BN_ucmp` differ
    /// on every case.
    #[test]
    fn the_typed_k_times_g_x_matches_the_generic_path() {
        let fixed_k: [&[u8]; 5] = [
            &[1],
            &fixed_be(0x22, 8),
            &fixed_be(0x33, 32),
            &[0x7fu8; 32],
            &[0xffu8; 32],
        ];
        // SAFETY: every object is created and released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            for (case, k_bytes) in fixed_k.iter().enumerate() {
                let k = fixed_bn(k_bytes);
                assert!(!k.is_null());

                let point = EC_POINT_new(group);
                let x = BN_new();
                let reference = BN_new();
                assert!(!point.is_null() && !x.is_null() && !reference.is_null());
                assert_eq!(
                    EC_POINT_mul(group, point, k, ptr::null(), ptr::null(), ctx),
                    1,
                    "case {case}: the generic multiplication must succeed"
                );
                assert_eq!(
                    EC_POINT_get_affine_coordinates(group, point, x, ptr::null_mut(), ctx),
                    1
                );
                assert_eq!(BN_nnmod(reference, x, order, ctx), 1);

                let mut k_be = [0u8; 32];
                let offset = 32 - k_bytes.len();
                k_be[offset..].copy_from_slice(k_bytes);
                let scalar = crate::ec::p256::P256Scalar::from_be_bytes_admitted(&k_be);
                let typed_r = crate::ec::p256::fixed_base::typed_base_mul_x(&scalar);
                assert!(
                    typed_r.is_some(),
                    "case {case}: the typed comb must be admitted"
                );
                let Some(typed_r) = typed_r else {
                    return;
                };
                let typed_bn = BN_new();
                assert!(!typed_bn.is_null());
                assert!(crate::ec::smpl::declassify_coordinate(
                    &mut *typed_bn,
                    &typed_r.to_canonical()
                ));
                assert_eq!(
                    BN_ucmp(typed_bn, reference),
                    0,
                    "case {case}: the typed x(k·G) mod n must equal the generic sequence"
                );
                assert_eq!(
                    (*typed_bn).d,
                    (*reference).d,
                    "case {case}: the residues must have the same normalised limbs"
                );

                EC_POINT_free(point);
                BN_free(x);
                BN_free(reference);
                BN_free(typed_bn);
                BN_free(k);
            }

            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// Design B step 2 — a forced typed `r == 0` redraws the nonce, exactly like
    /// the authority's `BN_is_zero(r)` branch, and publishes no zero component.
    ///
    /// The forced zero is a **test-only** seam
    /// (`fixed_base::probe::arm_forced_r_zero`), compiled only under `cfg(test)`.
    /// Two typed nonce adoptions are observed (the rejected attempt and the
    /// redraw), one hand-off (only the accepted attempt), and exactly one
    /// published `r`, which is non-zero; the signature verifies.
    #[test]
    fn a_forced_zero_r_redraws_the_nonce() {
        let dgst = [0x7du8; 32];
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            assert_eq!(EC_KEY_generate_key(ec), 1);

            // Clear any state a previous test on this thread left behind.
            let _ = crate::ec::p256::fixed_base::probe::take_forced_r_zero();
            crate::ec::p256::fixed_base::probe::clear_attempt_rs();
            crate::ec::p256::fixed_base::probe::clear_slot_states();
            let nonce_before = crate::ec::p256::fixed_base::probe::typed_nonce_count();
            let kinv_before = crate::ec::p256::fixed_base::probe::typed_kinv_count();
            crate::ec::p256::fixed_base::probe::arm_forced_r_zero();

            let sig = ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec);
            assert!(!sig.is_null(), "the redrawn signature must be produced");
            assert_eq!(
                crate::ec::p256::fixed_base::probe::typed_nonce_count(),
                nonce_before + 2,
                "the forced zero r must redraw the nonce exactly once"
            );
            assert_eq!(
                crate::ec::p256::fixed_base::probe::typed_kinv_count(),
                kinv_before + 1,
                "only the accepted attempt is handed off"
            );
            let rs = crate::ec::p256::fixed_base::probe::attempt_rs();
            assert_eq!(rs.len(), 1, "only the accepted attempt publishes r");
            assert_ne!(rs[0], [0u64; 4], "the published r must not be zero");
            assert!(
                !crate::ec::p256::fixed_base::probe::take_forced_r_zero(),
                "the seam is one-shot"
            );
            assert_eq!(
                ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                1,
                "the redrawn signature must verify"
            );

            ECDSA_SIG_free(sig);
            EC_KEY_free(ec);
        }
    }

    /// Right-pad a big-endian scalar to the typed 32-byte width (the width an
    /// admitted P-256 order element has).
    fn d32(bytes: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let n = bytes.len().min(32);
        out[32 - n..].copy_from_slice(&bytes[bytes.len() - n..]);
        out
    }

    /// Design B step 3, requirement 3 — the typed nonce KDF must be byte-identical
    /// to the pre-change `BIGNUM` KDF for the same `(d, message, randomness)`.
    ///
    /// The population spans a one-limb scalar, a canonical random-looking scalar,
    /// `n - 1` and an 8-byte scalar (three normalised widths), a 32-byte and a
    /// 48-byte message, and two fixed random streams. Both implementations are
    /// armed with the same stream and must consume the same number of RNG draws.
    #[test]
    fn the_typed_nonce_kdf_matches_the_bignum_kdf() {
        use crate::bn::bignum::BN_bn2binpad;
        use crate::bn::rand::ossl_bn_gen_dsa_nonce_fixed_top_be32;
        use crate::rand::rand_lib::deterministic_test_source::{arm, draws, reset_draws};

        const SHORT_D: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let scalars: [&[u8]; 4] = [&CT_D_SMALL, &CT_D_CANONICAL, &CT_D_NEAR_N, &SHORT_D];
        let digests: [&[u8]; 2] = [&CT_DIGEST_32, &CT_DIGEST_48];
        let seeds = [0x1234_5678_9abc_def0u64, 0x0f1e_2d3c_4b5a_6978u64];
        let order_be = crate::ec::p256::order_be_bytes();
        // SAFETY: every object is created and released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let mut checked = 0usize;
            for scalar in scalars {
                let d = fixed_bn(scalar);
                assert!(!d.is_null());
                let priv_be = d32(scalar);
                for digest in digests {
                    for seed in seeds {
                        let old = BN_new();
                        assert!(!old.is_null());
                        reset_draws();
                        {
                            let _g = arm(seed);
                            assert_eq!(
                                ossl_bn_gen_dsa_nonce_fixed_top(
                                    old,
                                    order,
                                    d,
                                    digest.as_ptr(),
                                    digest.len(),
                                    ctx,
                                ),
                                1,
                                "the BIGNUM KDF must draw"
                            );
                        }
                        let old_draws = draws();
                        let mut old_bytes = [0u8; 32];
                        assert_eq!(BN_bn2binpad(old, old_bytes.as_mut_ptr(), 32), 32);

                        let mut typed = [0u8; 32];
                        reset_draws();
                        {
                            let _g = arm(seed);
                            assert_eq!(
                                ossl_bn_gen_dsa_nonce_fixed_top_be32(
                                    &priv_be,
                                    &order_be,
                                    digest.as_ptr(),
                                    digest.len(),
                                    ctx,
                                    &mut typed,
                                ),
                                1,
                                "the typed KDF must draw"
                            );
                        }
                        assert_eq!(
                            typed, old_bytes,
                            "the typed KDF must equal the BIGNUM KDF byte for byte"
                        );
                        assert_eq!(
                            draws(),
                            old_draws,
                            "the typed KDF must consume the same RNG draws"
                        );
                        checked += 1;
                        BN_free(old);
                    }
                }
                BN_free(d);
            }
            assert_eq!(checked, 16);

            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// Design B step 3 — the typed range draw reproduces the authority's draw,
    /// including its natural `value >= range` rejection and redraws.
    ///
    /// The range is `2^255`, which has the same 256-bit width as the P-256 order,
    /// so both implementations draw 33 bytes and reject about half the candidates.
    /// This exercises the redraw path with the **pre-change implementation** on
    /// the same fixed stream, and requires an identical accepted value and an
    /// identical draw count.
    #[test]
    fn the_typed_nonce_range_draw_matches_the_bignum_draw() {
        use crate::bn::bignum::BN_bn2binpad;
        use crate::bn::rand::ossl_bn_priv_rand_range_fixed_top_be32;
        use crate::rand::rand_lib::deterministic_test_source::{arm, draws, reset_draws};

        let mut range_be = [0u8; 32];
        range_be[0] = 0x80; // 2^255, bit length 256
                            // SAFETY: every object is created and released here.
        unsafe {
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let range = fixed_bn(&range_be);
            assert!(!range.is_null());

            let mut saw_rejection = false;
            for seed in 1u64..=64 {
                let old = BN_new();
                assert!(!old.is_null());
                reset_draws();
                {
                    let _g = arm(seed);
                    assert_eq!(
                        ossl_bn_priv_rand_range_fixed_top(old, range, 0, ctx),
                        1,
                        "seed {seed}: the BIGNUM range draw must succeed"
                    );
                }
                let old_draws = draws();
                let mut old_bytes = [0u8; 32];
                assert_eq!(BN_bn2binpad(old, old_bytes.as_mut_ptr(), 32), 32);

                let mut typed = [0u8; 32];
                reset_draws();
                {
                    let _g = arm(seed);
                    assert_eq!(
                        ossl_bn_priv_rand_range_fixed_top_be32(&range_be, 0, ctx, &mut typed),
                        1,
                        "seed {seed}: the typed range draw must succeed"
                    );
                }
                assert_eq!(
                    typed, old_bytes,
                    "seed {seed}: the typed value must equal the BIGNUM value"
                );
                assert_eq!(
                    draws(),
                    old_draws,
                    "seed {seed}: the redraw count must match"
                );
                if old_draws > 1 {
                    saw_rejection = true;
                }
                BN_free(old);
            }
            assert!(
                saw_rejection,
                "the population must actually exercise a >= range rejection"
            );

            BN_free(range);
            BN_CTX_free(ctx);
        }
    }

    /// Design B step 3 — `P256Scalar::admit_be_bytes`, the signing-entry
    /// admission predicate (which uses `ct_ge`), is exactly
    /// `BN_ucmp(candidate, order) < 0`: `n` and above are refused, `n - 1`, one
    /// and zero are admitted (zero is later redrawn by the caller, as the
    /// authority does).
    ///
    /// The typed nonce *draw* calls a different predicate, `bn::rand::be32_lt`;
    /// that one is tested by `bn::rand::tests::be32_lt_is_the_typed_nonce_draws_range_decision`.
    #[test]
    fn the_typed_nonce_range_check_matches_bn_ucmp() {
        let order_be = crate::ec::p256::order_be_bytes();
        // SAFETY: the created objects are released here.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!group.is_null());
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());

            let mut n_minus_1 = order_be;
            let mut i = 32;
            while i > 0 {
                i -= 1;
                if n_minus_1[i] > 0 {
                    n_minus_1[i] -= 1;
                    break;
                }
                n_minus_1[i] = 0xff;
            }
            let mut n_plus_1 = order_be;
            let mut i = 32;
            while i > 0 {
                i -= 1;
                let (value, carry) = n_plus_1[i].overflowing_add(1);
                n_plus_1[i] = value;
                if !carry {
                    break;
                }
            }
            let mut one = [0u8; 32];
            one[31] = 1;

            let cases: [([u8; 32], bool); 6] = [
                ([0u8; 32], true),
                (one, true),
                (n_minus_1, true),
                (order_be, false),
                (n_plus_1, false),
                ([0xffu8; 32], false),
            ];
            for (bytes, expected) in cases {
                let bn = fixed_bn(&bytes);
                assert!(!bn.is_null());
                // SAFETY: both are live values of the same group.
                let reference = BN_ucmp(bn, order) < 0;
                assert_eq!(reference, expected, "the reference decision is as stated");
                assert_eq!(
                    crate::ec::p256::P256Scalar::admit_be_bytes(&bytes).is_some(),
                    reference,
                    "the typed admission must equal BN_ucmp < order"
                );
                BN_free(bn);
            }

            EC_GROUP_free(group);
        }
    }

    /// Design B step 3 — the typed draws keep the authority's bounds: 64 KDF
    /// candidates and 100 range draws (the last decrement checked before the
    /// comparison, so a zero range fails on the 100th draw and never compares it).
    ///
    /// A zero range is not a production input; it is used only so that every
    /// candidate is rejected and the bound is directly observable.
    #[test]
    fn the_typed_nonce_draws_stop_at_the_authority_bounds() {
        use crate::bn::rand::{
            ossl_bn_gen_dsa_nonce_fixed_top_be32, ossl_bn_priv_rand_range_fixed_top_be32,
        };
        use crate::rand::rand_lib::deterministic_test_source::{arm, draws, reset_draws};

        let zero = [0u8; 32];
        let private = [0x11u8; 32];
        let message = [0x5au8; 32];
        // SAFETY: every object is created and released here.
        unsafe {
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let mut out = [0u8; 32];

            reset_draws();
            let kdf = {
                let _g = arm(7);
                ossl_bn_gen_dsa_nonce_fixed_top_be32(
                    &private,
                    &zero,
                    message.as_ptr(),
                    message.len(),
                    ctx,
                    &mut out,
                )
            };
            assert_eq!(kdf, 0, "every KDF candidate is rejected");
            assert_eq!(draws(), 64, "the KDF bound is 64 candidates");

            reset_draws();
            let draw = {
                let _g = arm(7);
                ossl_bn_priv_rand_range_fixed_top_be32(&zero, 0, ctx, &mut out)
            };
            assert_eq!(draw, 0, "every range candidate is rejected");
            assert_eq!(draws(), 100, "the range bound is 100 draws");

            BN_CTX_free(ctx);
        }
    }

    /// Design B step 3 — a candidate at or above the order is redrawn **inside
    /// the KDF**, exactly as `BN_ucmp(out, range) < 0` selects there, and the next
    /// candidate is the one used. The candidate value is forced by a `cfg(test)`
    /// seam; its RNG/digest work is still performed, so the draw count is the
    /// authority's.
    #[test]
    fn a_forced_out_of_range_nonce_redraws_within_the_kdf() {
        use crate::bn::rand::{ossl_bn_gen_dsa_nonce_fixed_top_be32, typed_nonce_test_force};
        use crate::rand::rand_lib::deterministic_test_source::{arm, draws, reset_draws};

        const SEED: u64 = 0x3c3c_7171_0a0a_bebe;
        let order_be = crate::ec::p256::order_be_bytes();
        let private = [0x11u8; 32];
        let message = [0x5au8; 32];
        // SAFETY: every object is created and released here.
        unsafe {
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let mut out = [0u8; 32];

            // Force the first candidate to exactly `n`.
            typed_nonce_test_force::clear();
            typed_nonce_test_force::push(order_be);
            reset_draws();
            let accepted = {
                let _g = arm(SEED);
                ossl_bn_gen_dsa_nonce_fixed_top_be32(
                    &private,
                    &order_be,
                    message.as_ptr(),
                    message.len(),
                    ctx,
                    &mut out,
                )
            };
            assert_eq!(accepted, 1, "the second candidate is in range");
            assert_eq!(
                draws(),
                2,
                "the >= order candidate must be redrawn within the KDF"
            );
            typed_nonce_test_force::clear();

            // Reference: the same stream with one candidate consumed. Its second
            // draw is the forced run's accepted candidate.
            let mut reference = [0u8; 32];
            {
                let _g = arm(SEED);
                let mut scratch = [0u8; 32];
                assert_eq!(
                    ossl_bn_gen_dsa_nonce_fixed_top_be32(
                        &private,
                        &order_be,
                        message.as_ptr(),
                        message.len(),
                        ctx,
                        &mut scratch,
                    ),
                    1
                );
                assert_eq!(
                    ossl_bn_gen_dsa_nonce_fixed_top_be32(
                        &private,
                        &order_be,
                        message.as_ptr(),
                        message.len(),
                        ctx,
                        &mut reference,
                    ),
                    1
                );
            }
            assert_eq!(
                out, reference,
                "the redraw must use the next candidate, not the rejected one"
            );

            // The forced-reject bound: 64 out-of-range candidates exhaust the KDF.
            typed_nonce_test_force::clear();
            for _ in 0..64 {
                typed_nonce_test_force::push([0xffu8; 32]);
            }
            reset_draws();
            let exhausted = {
                let _g = arm(SEED);
                ossl_bn_gen_dsa_nonce_fixed_top_be32(
                    &private,
                    &order_be,
                    message.as_ptr(),
                    message.len(),
                    ctx,
                    &mut out,
                )
            };
            assert_eq!(exhausted, 0, "64 rejected candidates fail the draw");
            assert_eq!(draws(), 64, "the KDF bound is 64 candidates");
            typed_nonce_test_force::clear();

            BN_CTX_free(ctx);
        }
    }

    /// Design B step 3 — a zero nonce is accepted by the range decision (as the
    /// authority's draws accept it) and the caller's `k == 0` branch redraws the
    /// nonce. The forced zero is a `cfg(test)` seam; the next candidate must be
    /// the one the same stream produces after one draw.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_forced_zero_nonce_redraws_the_typed_draw() {
        use crate::ec::p256::fixed_base::probe::{
            arm_forced_nonce_zero, take_forced_nonce_zero, typed_draw_count, typed_nonce_count,
        };
        use crate::rand::rand_lib::deterministic_test_source::arm;

        const SEED: u64 = 0x5151_2020_9393_0404;
        let dgst = CT_DIGEST_32;
        // SAFETY: every object is created and released here.
        unsafe {
            let ec = ctgrind_key(&CT_D_CANONICAL);
            let _ = take_forced_nonce_zero();
            let draws_before = typed_draw_count();
            let nonces_before = typed_nonce_count();
            arm_forced_nonce_zero();

            let sig = {
                let _g = arm(SEED);
                ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
            };
            assert!(!sig.is_null(), "the redrawn signature must be produced");
            assert_eq!(
                typed_draw_count(),
                draws_before + 2,
                "a zero nonce must redraw exactly once"
            );
            assert_eq!(
                typed_nonce_count(),
                nonces_before + 2,
                "two nonces enter the typed pipeline"
            );
            assert!(
                !take_forced_nonce_zero(),
                "the forced-zero seam is one-shot"
            );
            assert_eq!(
                ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                1,
                "the redrawn signature must verify"
            );

            // Reference: the same stream, advanced by one typed draw, then signed.
            // Its first candidate is the forced run's second candidate.
            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());
            let d_kdf = crate::ec::p256::fixed_base::private_scalar_kdf_input(&*priv_key);
            assert!(d_kdf.is_some(), "the fixed key is an admitted scalar");
            let Some(d_kdf) = d_kdf else {
                return;
            };
            let reference = {
                let _g = arm(SEED);
                let _consumed = crate::ec::p256::fixed_base::draw_typed_nonce(
                    &d_kdf,
                    dgst.as_ptr(),
                    dgst.len(),
                    0,
                    ptr::null_mut(),
                );
                assert!(_consumed.is_some(), "the reference draw must succeed");
                ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
            };
            assert!(
                !reference.is_null(),
                "the reference signature must be produced"
            );
            assert_eq!(
                BN_ucmp((*sig).r, (*reference).r),
                0,
                "the redraw must use the next candidate, not the zero one"
            );

            ECDSA_SIG_free(reference);
            ECDSA_SIG_free(sig);
            EC_KEY_free(ec);
        }
    }

    /// Design B step 3, requirement 3 — the end-to-end signature is unchanged: on
    /// the fixed population and the same deterministic stream, the typed nonce path
    /// and the pre-change generic `BIGNUM` path produce the same `(r, s)`.
    ///
    /// `set_typed_disabled` is a `cfg(test)` control that makes the pre-change
    /// sequence reachable in the same build; the key, digest and nonce stream are
    /// identical on both sides.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_typed_nonce_signature_matches_the_pre_change_path() {
        use crate::ec::p256::fixed_base::probe::{set_typed_disabled, typed_draw_count};
        use crate::rand::rand_lib::deterministic_test_source::arm;

        let seeds = [0x5a5a_1f1f_c3c3_0909u64, 0x0bad_f00d_1357_9bdfu64];
        for (label, scalar, dgst) in CTGRIND_POPULATION {
            // SAFETY: every object is created and released here.
            unsafe {
                let ec = ctgrind_key(scalar);
                for seed in seeds {
                    set_typed_disabled(false);
                    let typed_draws_before = typed_draw_count();
                    let typed = {
                        let _g = arm(seed);
                        ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
                    };
                    assert_eq!(
                        typed_draw_count(),
                        typed_draws_before + 1,
                        "{label}: the typed nonce draw must run, not fall back"
                    );
                    set_typed_disabled(true);
                    let generic_draws_before = typed_draw_count();
                    let generic = {
                        let _g = arm(seed);
                        ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
                    };
                    assert_eq!(
                        typed_draw_count(),
                        generic_draws_before,
                        "{label}: the pre-change path must not take a typed draw"
                    );
                    set_typed_disabled(false);
                    assert!(!typed.is_null(), "{label}: the typed sign must succeed");
                    assert!(!generic.is_null(), "{label}: the generic sign must succeed");
                    assert_eq!(
                        BN_ucmp((*typed).r, (*generic).r),
                        0,
                        "{label}: r must be identical"
                    );
                    assert_eq!(
                        BN_ucmp((*typed).s, (*generic).s),
                        0,
                        "{label}: s must be identical"
                    );
                    ECDSA_SIG_free(typed);
                    ECDSA_SIG_free(generic);
                }
                EC_KEY_free(ec);
            }
        }
    }
    ///
    /// The same fixed operands are evaluated three ways: by the production sign
    /// (typed, mod `n`), by the defining formula modulo `n`, and by the same
    /// formula modulo `p`. The first two must agree and the third must differ, so
    /// this test fails outright if the two moduli were swapped.
    #[test]
    fn the_scalar_arithmetic_reduces_mod_order_not_the_field_prime() {
        let dgst = [0x5au8; 32];
        // SAFETY: every object and buffer is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            assert_eq!(EC_KEY_generate_key(ec), 1);
            let group = EC_KEY_get0_group(ec);
            let order = EC_GROUP_get0_order(group);
            assert!(!order.is_null());
            let prime = (*group).field;
            assert!(!prime.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&[0x2b]);
            let kinv = fixed_bn(&[0x1d]);
            let r = fixed_bn(&[0x07]);
            let one = fixed_bn(&[1]);
            assert!(!d.is_null() && !kinv.is_null() && !r.is_null() && !one.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);

            let before = crate::ec::p256::fixed_base::probe::sign_count();
            let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
            assert!(!sig.is_null());
            assert_eq!(
                crate::ec::p256::fixed_base::probe::sign_count(),
                before + 1,
                "the production sign must take the typed arm"
            );
            let s = (*sig).s;

            // `m` as the sign sequence forms it: the fixed digest reduced mod n.
            let m = fixed_bn(&dgst);
            assert!(!m.is_null());
            assert_eq!(BN_nnmod(m, m, order, ctx), 1);

            let expected_n = BN_new();
            let expected_p = BN_new();
            let t = BN_new();
            let t_swapped = BN_new();
            assert!(!expected_n.is_null() && !expected_p.is_null());
            assert!(!t.is_null() && !t_swapped.is_null());

            assert_eq!(BN_mod_mul(t, r, d, order, ctx), 1);
            assert_eq!(BN_mod_add(t, t, m, order, ctx), 1);
            assert_eq!(BN_mod_mul(expected_n, t, kinv, order, ctx), 1);

            assert_eq!(BN_mod_mul(t_swapped, r, d, prime, ctx), 1);
            assert_eq!(BN_mod_add(t_swapped, t_swapped, m, prime, ctx), 1);
            assert_eq!(BN_mod_mul(expected_p, t_swapped, kinv, prime, ctx), 1);

            assert_eq!(
                BN_ucmp(s, expected_n),
                0,
                "s must be the formula reduced modulo the order n"
            );
            assert_ne!(
                BN_ucmp(s, expected_p),
                0,
                "using the field prime p instead of n must change s"
            );

            ECDSA_SIG_free(sig);
            BN_free(expected_n);
            BN_free(expected_p);
            BN_free(t);
            BN_free(t_swapped);
            BN_free(m);
            BN_free(d);
            BN_free(kinv);
            BN_free(r);
            BN_free(one);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// The production sign entry routes the standard P-256 group through the
    /// typed arm and still answers the generic sequence's value.
    #[test]
    fn the_sign_entry_routes_the_standard_group_through_the_typed_arm() {
        let dgst = [0x5au8; 32];
        // SAFETY: every object and buffer is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            assert_eq!(EC_KEY_generate_key(ec), 1);
            let group = EC_KEY_get0_group(ec);
            let order = EC_GROUP_get0_order(group);
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let d = fixed_bn(&fixed_be(0x11, 32));
            let kinv = fixed_bn(&fixed_be(0x22, 32));
            let r = fixed_bn(&fixed_be(0x33, 32));
            assert!(!d.is_null() && !kinv.is_null() && !r.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);

            let m = fixed_bn(&dgst);
            assert_eq!(BN_nnmod(m, m, order, ctx), 1);
            let old = BN_new();
            assert_eq!(BN_to_montgomery(old, r, (*group).mont_data, ctx), 1);
            assert_eq!(
                BN_mod_mul_montgomery(old, old, d, (*group).mont_data, ctx),
                1
            );
            assert!(mod_add_reduced_ct(old, old, m, order));
            assert_eq!(BN_to_montgomery(old, old, (*group).mont_data, ctx), 1);
            assert_eq!(
                BN_mod_mul_montgomery(old, old, kinv, (*group).mont_data, ctx),
                1
            );

            let before = crate::ec::p256::fixed_base::probe::sign_count();
            let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
            assert!(!sig.is_null());
            assert_eq!(
                crate::ec::p256::fixed_base::probe::sign_count(),
                before + 1,
                "the typed arm must have run"
            );
            assert_eq!(BN_ucmp((*sig).s, old), 0, "the routed value is unchanged");

            ECDSA_SIG_free(sig);
            BN_free(old);
            BN_free(m);
            BN_free(d);
            BN_free(kinv);
            BN_free(r);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// ctgrind case for T12: the ECDSA nonce and the private scalar must not reach a
    /// branch, an address, a loop bound, an allocation size or a distinguishable error
    /// path through one complete sign.
    ///
    /// The input population is fixed by [`CTGRIND_POPULATION`], and the nonce is fixed by
    /// the test-only deterministic `RAND_*_bytes_ex` source: `ossl_bn_gen_dsa_nonce_fixed_top`
    /// derives each candidate as `SHA-512(i || priv_padded || dgst || random)`, so a fixed
    /// scalar, digest and random draw fix the nonce. Tainting the private key's limbs
    /// therefore taints the nonce as well, and the private scalar's second use —
    /// `s = k⁻¹ (m + r·d)` — is covered by the same taint. Digests are public and stay
    /// defined, so this case does not conflate the two axes.
    ///
    /// The signature is declassified before the assertions, so the case measures the
    /// signing interior; `ECDSA_do_verify` on the declassified output is the
    /// correctness half of the same run.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// ec::ecdsa_ossl::tests::ctgrind_ecdsa_sign_taints_nonce_and_key --nocapture`.
    /// `CTGRIND_CONTROL=1` adds a deliberate branch on a marked key limb, which
    /// memcheck must report (negative control).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_ecdsa_sign_taints_nonce_and_key() {
        for (index, &(label, scalar, dgst)) in CTGRIND_POPULATION.iter().enumerate() {
            // SAFETY: every pointer below is this iteration's own object, null-checked,
            // and every length is the buffer's own.
            unsafe {
                let ec = ctgrind_key(scalar);
                let priv_key = EC_KEY_get0_private_key(ec);
                assert!(!priv_key.is_null());
                assert!(
                    BN_get_flags(priv_key, BN_FLG_SECURE) != 0,
                    "the private scalar is secure-flagged storage"
                );

                taint_magnitude(priv_key);
                if index == 0 && std::env::var_os("CTGRIND_CONTROL").is_some() {
                    // Negative control: memcheck must flag a branch on a marked limb.
                    //
                    // Requirement 5: the control itself must survive optimisation. A
                    // bare `if limb & 1 == 1 { acc += 1 }` is if-converted to a
                    // branchless select at `-O`, so the release control was dead and
                    // its counts uncertified. Two `#[inline(never)]` arms consuming
                    // the value through `black_box` keep a real conditional jump on
                    // the undefined limb in both profiles. It runs once, on the first
                    // population entry, so its weight stays the fixed width of that key.
                    #[inline(never)]
                    fn control_odd(x: u64) -> u64 {
                        core::hint::black_box(x.wrapping_add(1))
                    }
                    #[inline(never)]
                    fn control_even(x: u64) -> u64 {
                        core::hint::black_box(x.wrapping_sub(1))
                    }
                    let mut acc = 0u64;
                    for &limb in &(*priv_key).d {
                        acc = if core::hint::black_box(limb & 1) == 1 {
                            control_odd(acc)
                        } else {
                            control_even(acc)
                        };
                    }
                    core::hint::black_box(acc);
                }

                // The armed guard covers the whole sign; the KDF's random draw and the
                // field-blinding draws are therefore the same on every run.
                let sig = {
                    let _source = crate::rand::rand_lib::deterministic_test_source::arm(
                        0x5a5a_1f1f_c3c3_0909,
                    );
                    ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
                };
                assert!(
                    !sig.is_null(),
                    "{label}: the sign over a tainted key must succeed"
                );

                let mut r: *const BigNum = ptr::null();
                let mut s: *const BigNum = ptr::null();
                ECDSA_SIG_get0(sig, &mut r, &mut s);
                assert!(!r.is_null() && !s.is_null());
                // Narrowness proof for the declassification boundary: it marks only the
                // objects the returned signature owns. If either component aliased the
                // private key, the boundary would reach secret storage, so the run would
                // not establish that it is narrow. This is checked before the
                // declassification is applied.
                assert!(
                    !core::ptr::eq(r, priv_key) && !core::ptr::eq(s, priv_key),
                    "the published components must not alias the private key object"
                );
                assert!(
                    !core::ptr::eq(r, s),
                    "the published components are distinct objects"
                );
                {
                    // The guard re-taints exactly the bytes it declassified when it drops;
                    // it is scoped so that happens before the signature is freed.
                    let _public = declare_signature_public(&*sig);
                    assert_eq!(BN_is_zero(r), 0, "{label}: r is non-zero");
                    assert_eq!(BN_is_zero(s), 0, "{label}: s is non-zero");
                    assert_eq!(
                        ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                        1,
                        "{label}: the declassified signature verifies against its key"
                    );
                }

                ECDSA_SIG_free(sig);
                EC_KEY_free(ec);
            }
        }
    }

    /// T29 census: where one P-256 signature's allocations come from.
    ///
    /// The seam sees only requests that go through the fallible helpers, so this
    /// explains part of the per-signature total that `alloc_probe.so` measures; the
    /// ordering is the result, not the total. A fix should target the site that
    /// dominates, and the census is re-run afterwards to show the change moved.
    ///
    /// `cargo test --lib -- --exact ec::ecdsa_ossl::tests::ecdsa_signing_allocation_census
    /// --nocapture` prints the table.
    #[test]
    fn ecdsa_signing_allocation_census() {
        let dgst = [0x3cu8; 32];
        // SAFETY: every pointer below is a fresh object this test owns and null-checks.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            assert_eq!(EC_KEY_generate_key(ec), 1);

            let guard = crate::runtime::alloc::test_fail::tally_start();
            let sig = ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec);
            assert!(!sig.is_null(), "the sign must succeed");
            let census = crate::runtime::alloc::test_fail::tally_take();
            drop(guard);

            let total: usize = census.iter().map(|&(_, n)| n).sum();
            println!(
                "T29 census: {total} seam-visible allocations, {} sites",
                census.len()
            );
            for (site, count) in census.iter().take(12) {
                println!("  {count:>7}  {}", site);
            }
            assert!(
                total > 0,
                "the signature must reach the allocation seam, or the census measures nothing"
            );

            ECDSA_SIG_free(sig);
            EC_KEY_free(ec);
        }
    }

    /// ctgrind case for T12: the *caller-supplied* nonce inverse arm of `sign_sig`.
    ///
    /// `ECDSA_sign_setup` on this profile passes `dgst == NULL`, so its draw is
    /// `ossl_bn_priv_rand_range_fixed_top` and the nonce inverse is independent of the
    /// private key; tainting it explicitly is the only way to cover this arm's nonce.
    /// Both secrets — `kinv` and the private scalar — are marked, and the same
    /// declassify-then-verify pattern closes the case. The key and the `setup` draw come
    /// from [`CTGRIND_POPULATION`] and the test-only deterministic `RAND_*_bytes_ex`
    /// source, so the nonce inverse is fixed rather than sampled.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// ec::ecdsa_ossl::tests::ctgrind_ecdsa_sign_ex_taints_nonce_inverse
    /// --nocapture`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_ecdsa_sign_ex_taints_nonce_inverse() {
        for &(label, scalar, dgst) in CTGRIND_POPULATION {
            // SAFETY: as the complete-sign case above.
            unsafe {
                let ec = ctgrind_key(scalar);

                let mut kinv: *mut BigNum = ptr::null_mut();
                let mut rp: *mut BigNum = ptr::null_mut();
                {
                    let _source = crate::rand::rand_lib::deterministic_test_source::arm(
                        0xa5a5_2e2e_d4d4_0a0a,
                    );
                    assert_eq!(
                        ECDSA_sign_setup(ec, ptr::null_mut(), &mut kinv, &mut rp),
                        1,
                        "{label}: the nonce draw succeeds"
                    );
                }
                assert!(!kinv.is_null() && !rp.is_null());

                let priv_key = EC_KEY_get0_private_key(ec);
                assert!(!priv_key.is_null());
                taint_magnitude(priv_key);
                taint_magnitude(kinv);

                let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, rp, ec);
                assert!(
                    !sig.is_null(),
                    "{label}: the sign over tainted secrets must succeed"
                );
                // Narrowness proof: the declassification marks only the signature's own
                // components. Here both supplied secrets are live, so the assertion can
                // show that neither published component aliases the private key, the
                // nonce inverse, or the supplied `r`.
                let mut sr: *const BigNum = ptr::null();
                let mut ss: *const BigNum = ptr::null();
                ECDSA_SIG_get0(sig, &mut sr, &mut ss);
                assert!(!sr.is_null() && !ss.is_null());
                assert!(
                    !core::ptr::eq(sr, priv_key)
                        && !core::ptr::eq(ss, priv_key)
                        && !core::ptr::eq(sr, kinv as *const BigNum)
                        && !core::ptr::eq(ss, kinv as *const BigNum)
                        && !core::ptr::eq(sr, rp as *const BigNum)
                        && !core::ptr::eq(ss, rp as *const BigNum),
                    "the published components must not alias the private key or nonce objects"
                );
                {
                    // Scoped so the guard's re-taint happens before the free below.
                    let _public = declare_signature_public(&*sig);
                    assert_eq!(
                        ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                        1,
                        "{label}: the declassified signature verifies against its key"
                    );
                }

                ECDSA_SIG_free(sig);
                BN_clear_free(kinv);
                BN_clear_free(rp);
                EC_KEY_free(ec);
            }
        }
    }

    /// `CT-ECDSA-FIXEDTOP`: the caller-supplied-nonce arm of the generic ECDSA
    /// sequence on **P-384**, with `d` and `k⁻¹` tainted.
    ///
    /// P-384 is not adopted by the typed P-256 kernels (`adopts_scalar` refuses a
    /// six-limb scalar), so `ECDSA_do_sign_ex` with a supplied `(kinv, r)` reaches
    /// `sign_sig_impl`'s generic Montgomery arm unchanged. The nonce setup runs
    /// with an untainted key, so the run isolates the `r·d`, `+m`, `·k⁻¹` chain and
    /// does not include the `k·G` ladder.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// ec::ecdsa_ossl::tests::ctgrind_p384_sign_ex_taints_key_and_nonce_inverse
    /// --nocapture`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_p384_sign_ex_taints_key_and_nonce_inverse() {
        let dgst = CT_DIGEST_48;
        let scalar = CT_D384_CANONICAL;
        // SAFETY: every pointer below is this case's own object, null-checked.
        unsafe {
            let ec = ctgrind_key_on(NID_secp384r1, &scalar);
            let mut kinv: *mut BigNum = ptr::null_mut();
            let mut rp: *mut BigNum = ptr::null_mut();
            {
                let _source =
                    crate::rand::rand_lib::deterministic_test_source::arm(0xa5a5_2e2e_d4d4_0a0a);
                assert_eq!(
                    ECDSA_sign_setup(ec, ptr::null_mut(), &mut kinv, &mut rp),
                    1,
                    "the P-384 nonce draw succeeds"
                );
            }
            assert!(!kinv.is_null() && !rp.is_null());

            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());
            taint_magnitude(priv_key);
            taint_magnitude(kinv);

            let sig = ECDSA_do_sign_ex(dgst.as_ptr(), dgst.len() as c_int, kinv, rp, ec);
            assert!(
                !sig.is_null(),
                "the P-384 sign over tainted secrets must succeed"
            );
            {
                let _public = declare_signature_public(&*sig);
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    1,
                    "the declassified signature verifies against its key"
                );
            }

            ECDSA_SIG_free(sig);
            BN_clear_free(kinv);
            BN_clear_free(rp);
            EC_KEY_free(ec);
        }
    }

    /// `CT-ECDSA-FIXEDTOP`: the complete-sign arm on **P-384**, with `d` tainted
    /// and the nonce drawn from it through the deterministic test source, so both
    /// `d` and `k` are undefined on the signing path.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// ec::ecdsa_ossl::tests::ctgrind_p384_sign_taints_key_and_derived_nonce
    /// --nocapture`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_p384_sign_taints_key_and_derived_nonce() {
        let dgst = CT_DIGEST_48;
        let scalar = CT_D384_CANONICAL;
        // SAFETY: every pointer below is this case's own object, null-checked.
        unsafe {
            let ec = ctgrind_key_on(NID_secp384r1, &scalar);
            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());
            taint_magnitude(priv_key);

            let sig = {
                let _source =
                    crate::rand::rand_lib::deterministic_test_source::arm(0x5a5a_1f1f_c3c3_0909);
                ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
            };
            assert!(
                !sig.is_null(),
                "the P-384 sign over a tainted key must succeed"
            );
            {
                let _public = declare_signature_public(&*sig);
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    1,
                    "the declassified signature verifies against its key"
                );
            }

            ECDSA_SIG_free(sig);
            EC_KEY_free(ec);
        }
    }

    /// ctgrind case for the **generic Montgomery ladder**: a P-384 scalar
    /// multiplication with the scalar tainted.
    ///
    /// The named P-384 group selects `EC_GFp_mont_method` (the authority's
    /// `curve_list[]` has no P-384 constructor), so its `a`, `b` and coordinates
    /// are Montgomery-encoded and the plain `ScalarLadderWorkspace` that serves
    /// P-256 cannot serve it. The ladder is therefore
    /// `ossl_ec_GFp_simple_ladder_step`, whose six modular additions per scalar
    /// bit run on coordinates derived from the secret scalar.
    ///
    /// The reference point is computed first with a defined scalar, then the
    /// scalar's magnitude is marked undefined and the multiplication repeated.
    /// Both outputs are declassified before they are compared, so the assertions
    /// cover correctness and do not themselves branch on the taint.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// ec::ecdsa_ossl::tests::ctgrind_p384_scalar_mul_taints_scalar --nocapture`.
    /// `CTGRIND_CONTROL=1` branches on a marked scalar limb (negative control).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_p384_scalar_mul_taints_scalar() {
        // A 48-byte scalar with top byte 0x3f: canonical and well below the
        // P-384 order.
        let mut scalar = [0u8; 48];
        for (i, slot) in scalar.iter_mut().enumerate() {
            *slot = 0x20u8.wrapping_add((i as u8).wrapping_mul(13));
        }
        scalar[0] = 0x3f;

        // SAFETY: every pointer below is this case's own object, null-checked, and
        // every client request names a live range of that object.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_secp384r1);
            assert!(!ec.is_null(), "the P-384 key must allocate");
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let d = fixed_bn(&scalar);
            assert!(!d.is_null(), "the fixed scalar must convert");
            let expected = EC_POINT_new(group);
            let produced = EC_POINT_new(group);
            assert!(!expected.is_null() && !produced.is_null());

            assert_eq!(
                EC_POINT_mul(group, expected, d, ptr::null(), ptr::null(), ctx),
                1,
                "the reference multiplication must succeed"
            );

            taint_magnitude(d);
            if std::env::var_os("CTGRIND_CONTROL").is_some() {
                // Negative control: memcheck must flag this branch on a marked
                // scalar limb.
                let mut acc = 0u64;
                for &limb in &(*d).d {
                    if limb != 0 {
                        acc = acc.wrapping_add(1);
                    }
                }
                assert!(acc > 0);
            }
            assert_eq!(
                EC_POINT_mul(group, produced, d, ptr::null(), ptr::null(), ctx),
                1,
                "the multiplication over a tainted scalar must succeed"
            );

            // Declassify the scalar and the produced point before comparing: both
            // are this case's authorised outputs, and the comparison must not
            // itself branch on the taint.
            untaint_magnitude(d);
            for b in [(*produced).x, (*produced).y, (*produced).z] {
                if !b.is_null() {
                    valgrind_make_mem_defined((*b).d.as_ptr() as *mut u8, (*b).d.len() * 8);
                }
            }
            assert_eq!(
                EC_POINT_cmp(group, produced, expected, ctx),
                0,
                "a tainted-scalar multiplication equals the defined reference"
            );

            EC_POINT_free(produced);
            EC_POINT_free(expected);
            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// ctgrind case for **P-384 ECDH**: the shared x-coordinate is the secret, and it
    /// reaches both `ossl_ec_GFp_simple_ladder_post` and the affine export
    /// (`EC_POINT_get_affine_coordinates`).
    ///
    /// The peer point is `peer_scalar * G`, computed with defined values and held
    /// public; the owner's private scalar is marked undefined and the same peer
    /// multiplication is repeated through `ECDH_compute_key`. The private key's
    /// magnitude is the only tainted input, exactly as in the scalar-mul case, so
    /// the copy contexts this run reports are the ones the shared secret actually
    /// takes.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// ec::ecdsa_ossl::tests::ctgrind_p384_ecdh_taints_private_scalar --nocapture`.
    /// `CTGRIND_CONTROL=1` branches on a marked scalar limb (negative control).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_p384_ecdh_taints_private_scalar() {
        // Two fixed scalars with top byte 0x3f / 0x2a: canonical and well below
        // the P-384 order.
        let mut scalar = [0u8; 48];
        for (i, slot) in scalar.iter_mut().enumerate() {
            *slot = 0x20u8.wrapping_add((i as u8).wrapping_mul(13));
        }
        scalar[0] = 0x3f;
        let mut peer_scalar = [0u8; 48];
        for (i, slot) in peer_scalar.iter_mut().enumerate() {
            *slot = 0x40u8.wrapping_add((i as u8).wrapping_mul(7));
        }
        peer_scalar[0] = 0x2a;

        // SAFETY: every pointer below is this case's own object, null-checked, and
        // every client request names a live range of that object.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_secp384r1);
            assert!(!ec.is_null(), "the P-384 key must allocate");
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let d = fixed_bn(&scalar);
            let peer = fixed_bn(&peer_scalar);
            assert!(!d.is_null() && !peer.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);

            // The owner's public point and the peer point, both computed with
            // defined scalars.
            let public = EC_POINT_new(group);
            let peer_point = EC_POINT_new(group);
            assert!(!public.is_null() && !peer_point.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1,
                "the owner public point must compute"
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            assert_eq!(
                EC_POINT_mul(group, peer_point, peer, ptr::null(), ptr::null(), ctx),
                1,
                "the peer point must compute"
            );

            // Reference secret with the private scalar still defined.
            let mut expected = [0u8; 48];
            assert_eq!(
                ECDH_compute_key(
                    expected.as_mut_ptr().cast::<c_void>(),
                    expected.len(),
                    peer_point,
                    ec,
                    None,
                ),
                48,
                "the reference ECDH must produce a 48-byte secret"
            );

            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());
            taint_magnitude(priv_key);
            if std::env::var_os("CTGRIND_CONTROL").is_some() {
                // Negative control: memcheck must flag this branch on a marked
                // scalar limb.
                let mut acc = 0u64;
                for &limb in &(*priv_key).d {
                    if limb != 0 {
                        acc = acc.wrapping_add(1);
                    }
                }
                assert!(acc > 0);
            }

            let mut produced = [0u8; 48];
            assert_eq!(
                ECDH_compute_key(
                    produced.as_mut_ptr().cast::<c_void>(),
                    produced.len(),
                    peer_point,
                    ec,
                    None,
                ),
                48,
                "ECDH over a tainted private scalar must succeed"
            );

            // Declassify the private scalar and the shared secret before comparing:
            // both are this case's authorised outputs, and the comparison must not
            // branch on the taint.
            untaint_magnitude(priv_key);
            valgrind_make_mem_defined(produced.as_mut_ptr(), produced.len());
            assert_eq!(
                produced, expected,
                "a tainted-private ECDH secret equals the defined reference"
            );

            EC_POINT_free(peer_point);
            EC_POINT_free(public);
            BN_free(peer);
            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// ctgrind case for the generic Montgomery ladder on **P-521**: a scalar
    /// multiplication with the scalar's magnitude and stored-length word tainted,
    /// so the admission read and the setup guard are measured where the nonce arrives.
    ///
    /// Gate: `CTGRIND_TAINT=length valgrind --tool=memcheck --error-exitcode=99
    /// <test-bin> --exact ec::ecdsa_ossl::tests::ctgrind_p521_scalar_mul_taints_scalar
    /// --nocapture`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_p521_scalar_mul_taints_scalar() {
        let scalar = CT_D521_CANONICAL;
        // SAFETY: every pointer below is this case's own object, null-checked.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_secp521r1);
            assert!(!ec.is_null(), "the P-521 key must allocate");
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let d = fixed_bn(&scalar);
            assert!(!d.is_null(), "the fixed scalar must convert");
            let expected = EC_POINT_new(group);
            let produced = EC_POINT_new(group);
            assert!(!expected.is_null() && !produced.is_null());

            assert_eq!(
                EC_POINT_mul(group, expected, d, ptr::null(), ptr::null(), ctx),
                1,
                "the reference multiplication must succeed"
            );

            taint_magnitude(d);
            assert_eq!(
                EC_POINT_mul(group, produced, d, ptr::null(), ptr::null(), ctx),
                1,
                "the multiplication over a tainted scalar must succeed"
            );

            untaint_magnitude(d);
            for b in [(*produced).x, (*produced).y, (*produced).z] {
                if !b.is_null() {
                    valgrind_make_mem_defined((*b).d.as_ptr() as *mut u8, (*b).d.len() * 8);
                }
            }
            assert_eq!(
                EC_POINT_cmp(group, produced, expected, ctx),
                0,
                "a tainted-scalar multiplication equals the defined reference"
            );

            EC_POINT_free(produced);
            EC_POINT_free(expected);
            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// ctgrind case for **P-521 signing**: the nonce is drawn from the tainted private
    /// scalar through the deterministic source, so the KDF's mask store, the ladder
    /// admission and the setup guard are all on a secret-bearing path.
    ///
    /// Gate: `CTGRIND_TAINT=length valgrind --tool=memcheck --error-exitcode=99
    /// <test-bin> --exact
    /// ec::ecdsa_ossl::tests::ctgrind_p521_sign_taints_key_and_derived_nonce --nocapture`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_p521_sign_taints_key_and_derived_nonce() {
        let dgst = CT_DIGEST_48;
        let scalar = CT_D521_CANONICAL;
        // SAFETY: every pointer below is this case's own object, null-checked.
        unsafe {
            let ec = ctgrind_key_on(NID_secp521r1, &scalar);
            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());
            taint_magnitude(priv_key);

            let sig = {
                let _source =
                    crate::rand::rand_lib::deterministic_test_source::arm(0x1212_a1a1_5e5e_f0f0);
                ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec)
            };
            assert!(
                !sig.is_null(),
                "the P-521 sign over a tainted key must succeed"
            );
            {
                let _public = declare_signature_public(&*sig);
                assert_eq!(
                    ECDSA_do_verify(dgst.as_ptr(), dgst.len() as c_int, sig, ec),
                    1,
                    "the declassified signature verifies against its key"
                );
            }

            ECDSA_SIG_free(sig);
            EC_KEY_free(ec);
        }
    }

    /// ctgrind case for **P-521 ECDH**: the private scalar is tainted and the shared
    /// x-coordinate leaves through the ladder and affine export.
    ///
    /// Gate: `CTGRIND_TAINT=length valgrind --tool=memcheck --error-exitcode=99
    /// <test-bin> --exact
    /// ec::ecdsa_ossl::tests::ctgrind_p521_ecdh_taints_private_scalar --nocapture`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_p521_ecdh_taints_private_scalar() {
        let scalar = CT_D521_CANONICAL;
        let peer_scalar = ct_bytes::<66>(0x01, 41);
        // SAFETY: every pointer below is this case's own object, null-checked.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_secp521r1);
            assert!(!ec.is_null(), "the P-521 key must allocate");
            let group = EC_KEY_get0_group(ec);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let d = fixed_bn(&scalar);
            let peer = fixed_bn(&peer_scalar);
            assert!(!d.is_null() && !peer.is_null());
            assert_eq!(EC_KEY_set_private_key(ec, d), 1);

            let public = EC_POINT_new(group);
            let peer_point = EC_POINT_new(group);
            assert!(!public.is_null() && !peer_point.is_null());
            assert_eq!(
                EC_POINT_mul(group, public, d, ptr::null(), ptr::null(), ctx),
                1
            );
            assert_eq!(EC_KEY_set_public_key(ec, public), 1);
            assert_eq!(
                EC_POINT_mul(group, peer_point, peer, ptr::null(), ptr::null(), ctx),
                1
            );

            let mut expected = [0u8; 66];
            assert_eq!(
                ECDH_compute_key(
                    expected.as_mut_ptr().cast::<c_void>(),
                    expected.len(),
                    peer_point,
                    ec,
                    None,
                ),
                66,
                "the reference ECDH must produce a 66-byte secret"
            );

            let priv_key = EC_KEY_get0_private_key(ec);
            assert!(!priv_key.is_null());
            taint_magnitude(priv_key);

            let mut produced = [0u8; 66];
            assert_eq!(
                ECDH_compute_key(
                    produced.as_mut_ptr().cast::<c_void>(),
                    produced.len(),
                    peer_point,
                    ec,
                    None,
                ),
                66,
                "ECDH over a tainted private scalar must succeed"
            );

            untaint_magnitude(priv_key);
            valgrind_make_mem_defined(produced.as_mut_ptr(), produced.len());
            assert_eq!(
                produced, expected,
                "a tainted-private ECDH secret equals the defined reference"
            );

            EC_POINT_free(peer_point);
            EC_POINT_free(public);
            BN_free(peer);
            BN_free(d);
            BN_CTX_free(ctx);
            EC_KEY_free(ec);
        }
    }

    /// Negative control for the instrument's own masking mode.
    ///
    /// The hazard: the declassification marks bytes defined; if that definedness could
    /// outlive the component and be inherited by a later allocation that reuses the
    /// block (for example a secret `k`), a branch on the secret's length word would not
    /// be reported — a false negative in the instrument (REVIEW-detpop §5,
    /// REVIEW-declass §2).
    ///
    /// The control is self-checking and skips unless run under valgrind
    /// (`RUNNING_ON_VALGRIND`), because `VALGRIND_CHECK_MEM_IS_DEFINED` is a no-op
    /// elsewhere. It deliberately produces memcheck observations, so under
    /// `--error-exitcode` the process exits non-zero on a *passing* control, exactly as
    /// the `CTGRIND_CONTROL` canary does; the verdict is the absence of a panic, not the
    /// process exit status.
    ///
    /// What is *not* expressible, and why the block is reused in place: under valgrind
    /// 3.19.0 a freed block is quarantined and is not immediately returned by `malloc`,
    /// and a fresh `malloc` marks its bytes undefined regardless of the previous
    /// occupant. A real free()/malloc() pair therefore cannot deterministically hand the
    /// same bytes to a second object *and* preserve the shadow state the hazard depends
    /// on. Reusing one heap block in place is the closest sound expression: same address,
    /// same bytes, and it exercises per-byte definedness exactly as a non-resetting
    /// allocator reuse would.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_declassification_cannot_mask_a_reused_secret_length_word() {
        // SAFETY: the client requests only read or modify the shadow memory of live
        // ranges, and every data access below is within its allocation.
        unsafe {
            if !running_on_valgrind() {
                eprintln!(
                    "ctgrind_declassification_cannot_mask_a_reused_secret_length_word: \
                     skipped (needs valgrind)"
                );
                return;
            }

            let offset = vec_len_word_offset();
            let word = core::mem::size_of::<usize>();

            // One heap block, used in place for two successive objects at one address.
            // A `Vec<u64>` backing store guarantees the alignment the header writes need.
            let mut backing = vec![0u64; 8];
            let block = backing.as_mut_ptr().cast::<u8>();
            let limbs: [u64; 2] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];

            // 1. A published component: header (ptr, cap, len) with a tainted length word.
            let h = block.cast::<usize>();
            h.write(limbs.as_ptr() as usize);
            h.add(1).write(7);
            h.add(2).write(2);
            valgrind_make_mem_undefined(block.add(offset), word);

            // Negative control for this control. Setting `CTGRIND_CONTAM_BUG=1`
            // suppresses the re-taint, reproducing the defect; the residue assertion
            // below must then fail. A run with the variable set is expected to panic.
            let suppress_repoison = std::env::var_os("CTGRIND_CONTAM_BUG").is_some();

            // 2. Declassify for a scope, then apply the guard's Drop (re-taint).
            {
                valgrind_make_mem_defined(block.add(offset), word);
                assert!(
                    valgrind_range_is_defined(block.add(offset), word),
                    "the declassified length word is defined inside its scope"
                );
                if !suppress_repoison {
                    valgrind_make_mem_undefined(block.add(offset), word);
                }
            }
            assert!(
                !valgrind_range_is_defined(block.add(offset), word),
                "residue: the length word is still defined after the guard's re-taint"
            );

            // 3. Reuse the same address for a secret-bearing value and branch on its
            //    tainted length word. Memcheck must report the branch.
            h.write(limbs.as_ptr() as usize);
            h.add(1).write(7);
            h.add(2).write(2);
            valgrind_make_mem_undefined(block.add(offset), word);
            assert!(
                !valgrind_range_is_defined(block.add(offset), word),
                "the reused secret's length word is tainted, so a branch over it must be reported"
            );
            // A real conditional branch on the tainted word: this is the observation.
            if core::hint::black_box(block.add(offset).cast::<usize>().read()) == 7 {
                core::hint::black_box(1u8);
            }

            // 4. Control of the control: a deliberately residue-leaving declassification
            //    must read as *defined*, proving the check above is not vacuous.
            let buggy = block.add(32);
            valgrind_make_mem_defined(buggy.add(offset), word);
            assert!(
                valgrind_range_is_defined(buggy.add(offset), word),
                "detector failure: a surviving declassification was not seen as defined"
            );

            // 5. The production helper on a real signature: each published component's
            //    length word is defined only while the guard lives.
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            assert_eq!(EC_KEY_generate_key(ec), 1);
            let dgst = [0x3cu8; 32];
            let sig = ECDSA_do_sign(dgst.as_ptr(), dgst.len() as c_int, ec);
            assert!(!sig.is_null());
            let mut r: *const BigNum = ptr::null();
            let mut s: *const BigNum = ptr::null();
            ECDSA_SIG_get0(sig, &mut r, &mut s);
            assert!(!r.is_null() && !s.is_null());
            let r_len = component_len_word(r);
            let s_len = component_len_word(s);
            // Start tainted so the mark is what makes the word defined.
            valgrind_make_mem_undefined(r_len, word);
            valgrind_make_mem_undefined(s_len, word);
            {
                let _public = declare_signature_public(&*sig);
                assert!(
                    valgrind_range_is_defined(r_len, word)
                        && valgrind_range_is_defined(s_len, word),
                    "the declassified components are defined inside the guard's scope"
                );
            }
            assert!(
                !valgrind_range_is_defined(r_len, word) && !valgrind_range_is_defined(s_len, word),
                "residue: a published component is still defined after the guard drops"
            );
            ECDSA_SIG_free(sig);
            EC_KEY_free(ec);
        }
    }

    /// Sweep every seam-visible allocation in ECDSA signing's two halves — the
    /// scalar multiplication and inversion of `ECDSA_sign_setup`, and the scalar
    /// arithmetic of `ossl_ecdsa_sign_sig` — and in a standalone constant-time
    /// `EC_POINT_mul`. Each injected failure must be reported, never abort.
    #[test]
    fn every_allocation_failure_in_ecdsa_operations_returns_an_error() {
        use crate::ec::key::EC_KEY_free;
        use crate::ec::lib::{EC_GROUP_get0_order, EC_POINT_free, EC_POINT_mul, EC_POINT_new};

        let dgst = [0x5au8; 32];
        // SAFETY: every object and buffer is created and released here.
        unsafe {
            let ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!ec.is_null());
            assert_eq!(EC_KEY_generate_key(ec), 1);
            let group = EC_KEY_get0_group(ec);

            // Fixed, consttime-flagged scalar for the standalone multiplication.
            let scalar = EC_KEY_get0_private_key(ec);
            assert!(!scalar.is_null());
            let k = BN_dup(scalar);
            assert!(!k.is_null());
            BN_set_flags(k, BN_FLG_CONSTTIME);
            let point = EC_POINT_new(group);
            assert!(!point.is_null());
            // A NULL context makes each run build and release its own `BN_CTX`, so
            // the pool-growth sites are reached from the same initial state every
            // time rather than only on the recording run.
            let mul_allocations = crate::bn::alloc::test_fail::sweep_sites(|| {
                EC_POINT_mul(
                    group,
                    point,
                    k,
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null_mut(),
                ) == 1
            });
            assert!(mul_allocations > 0, "the seam must see the scalar ladder");

            // Signing, first half: nonce scalar multiplication and inversion.
            let mut kinv: *mut BigNum = core::ptr::null_mut();
            let mut r: *mut BigNum = core::ptr::null_mut();
            let setup_allocations = crate::bn::alloc::test_fail::sweep_sites(|| {
                ossl_ecdsa_sign_setup(ec, core::ptr::null_mut(), &mut kinv, &mut r) == 1
            });
            assert!(setup_allocations > 0, "the seam must see sign setup");
            assert!(!kinv.is_null() && !r.is_null());

            // Signing, second half: the deterministic `(m + r*d)*k^-1` sequence.
            let sign_allocations = crate::bn::alloc::test_fail::sweep_sites(|| {
                let sig = ossl_ecdsa_sign_sig(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
                if sig.is_null() {
                    false
                } else {
                    ECDSA_SIG_free(sig);
                    true
                }
            });
            assert!(
                sign_allocations > 0,
                "the seam must see the signature arithmetic"
            );
            assert_eq!(
                ossl_ecdsa_sign_setup(ec, core::ptr::null_mut(), &mut kinv, &mut r),
                1,
                "the setup succeeds once the seam is disarmed"
            );
            assert!(
                !ossl_ecdsa_sign_sig(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec).is_null()
            );

            // Occurrence counts (not distinct sites) feed T29: each ladder iteration
            // repeats the same field-op sites, so the total is per-bit, and the
            // signature arithmetic repeats them per field operation.
            let count = crate::bn::alloc::test_fail::count_start();
            assert_eq!(
                EC_POINT_mul(
                    group,
                    point,
                    k,
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null_mut()
                ),
                1
            );
            let mul_occurrences = crate::bn::alloc::test_fail::counted();
            drop(count);
            let count = crate::bn::alloc::test_fail::count_start();
            assert_eq!(
                ossl_ecdsa_sign_setup(ec, core::ptr::null_mut(), &mut kinv, &mut r),
                1
            );
            let setup_occurrences = crate::bn::alloc::test_fail::counted();
            drop(count);
            let count = crate::bn::alloc::test_fail::count_start();
            let sig = ossl_ecdsa_sign_sig(dgst.as_ptr(), dgst.len() as c_int, kinv, r, ec);
            let sign_occurrences = crate::bn::alloc::test_fail::counted();
            drop(count);
            assert!(!sig.is_null());
            ECDSA_SIG_free(sig);

            let order_bits = BN_num_bits(EC_GROUP_get0_order(group)) as usize;
            eprintln!(
                "T22 sites: mul={mul_allocations} setup={setup_allocations} sign_sig={sign_allocations}; \
                 occurrences: mul={mul_occurrences} setup={setup_occurrences} sign_sig={sign_occurrences}; \
                 order_bits={order_bits} per_bit={}",
                mul_occurrences / order_bits.max(1)
            );

            BN_free(k);
            EC_POINT_free(point);
            BN_clear_free(kinv);
            BN_clear_free(r);
            EC_KEY_free(ec);
        }
    }
}
