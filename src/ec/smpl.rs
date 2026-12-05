//! `crypto/ec/ecp_smpl.c` — the generic prime-field `EC_METHOD`, Phase 8.7.
//!
//! Thirty-two `ossl_ec_GFp_simple_*` internals and the one export `EC_GFp_simple_method`. The
//! table's non-field columns name `ec_lib.c`'s `ossl_ec_group_simple_order_bits` and the eleven
//! `ec_key.c`/`ecdh_ossl.c`/`ecdsa_ossl.c` columns D335 measured, so this unit lands in the same
//! commit as those; the crate is allowed not to compile between the staging branch's sessions.
//!
//! The `ERR_raise` sites this unit reaches are named `err_sites::ECP_SMPL_<line>` after the
//! generator's stem for `crypto/ec/ecp_smpl.c`. `forensics/tools/gen_err_raise_sites.py`'s
//! `COVERED_FILES` does not list this unit yet, so those constants do not exist in
//! `src/runtime/err_sites.rs`; adding the row and regenerating is owed by the commit that lands
//! this module, and the reference here is the coordinate rather than a value.
//!
//! ## Ownership: the `prod_z` array owns itself
//!
//! `ossl_ec_GFp_simple_points_make_affine`'s `prod_z` array is the unit's only
//! `CRYPTO_malloc_array` block, and it owns itself: [`OwnedBuf`] adopts it at the authority's own
//! size, file and line and its `Drop` is the single release, so the function's tail no longer writes
//! the `CRYPTO_free` by hand. The block stays a `CRYPTO_malloc_array` on the crate's allocator seam,
//! so a caller-installed `CRYPTO_set_mem_functions` hook observes the same allocation and release.
//!
//! **The `BIGNUM`s the array holds stay raw and are the documented boundary.** Each is
//! `bn/bignum.rs`'s object with its own `BN_clear_free` body, released here in the authority's own
//! element loop; adopting them would move another unit's destructor into this one, so only the array
//! block is owned and the elements keep the authority's own release.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_int;
use core::ptr;

use crate::bn::arith::{
    mod_add_reduced_ct_fixed, mod_inverse_fixed_width, mod_lshift1_quick_fixed,
    mod_lshift_quick_fixed, mod_mul_fixed_width, mod_sub_reduced_ct_fixed, BN_add, BN_add_word,
    BN_cmp, BN_lshift, BN_mod_add, BN_mod_add_quick, BN_mod_inverse_consttime,
    BN_mod_lshift1_quick, BN_mod_lshift_quick, BN_mod_mul, BN_mod_sqr, BN_mod_sub_quick,
    BN_mul_word, BN_nnmod, BN_rshift1, BN_ucmp, BN_usub,
};
use crate::bn::barrett::BarrettCtx;
use crate::bn::bignum::{
    as_mut, as_ref, magnitude, store_consttime_fixed, BN_clear_free, BN_copy, BN_free, BN_is_odd,
    BN_is_one, BN_is_zero, BN_new, BN_num_bits, BN_set_negative, BN_set_word, BN_value_one,
    BN_zero_ex, BigNum,
};
use crate::bn::ctx::{
    BN_CTX_end, BN_CTX_free, BN_CTX_get, BN_CTX_new_ex, BN_CTX_secure_new_ex, BN_CTX_start, BnCtx,
};
use crate::bn::limbs;
use crate::bn::mont::{mod_mul_montgomery_fixed_width, to_montgomery_fixed_width, MontCtx};
use crate::bn::rand::BN_priv_rand_range_ex;
use crate::crypto_abi::CRYPTO_malloc_array;
use crate::ec::ecdh_ossl::ossl_ecdh_simple_compute_key;
use crate::ec::ecdsa_ossl::{
    ossl_ecdsa_simple_sign_setup, ossl_ecdsa_simple_sign_sig, ossl_ecdsa_simple_verify_sig,
};
use crate::ec::field::{copy_fixed, LadderSlots, ScalarLadderWorkspace};
use crate::ec::key::{
    ossl_ec_key_simple_check_key, ossl_ec_key_simple_generate_key,
    ossl_ec_key_simple_generate_public_key, ossl_ec_key_simple_oct2priv,
    ossl_ec_key_simple_priv2oct,
};
use crate::ec::lib::{
    ossl_ec_group_simple_order_bits, EC_POINT_copy, EC_POINT_dbl, EC_POINT_get_affine_coordinates,
    EC_POINT_invert, EC_POINT_is_at_infinity, EC_POINT_set_Jprojective_coordinates_GFp,
    EC_POINT_set_affine_coordinates, EC_POINT_set_to_infinity,
};
use crate::ec::p256::{Canonical4, FIELD_MODULUS};
use crate::ec::{
    EcComputeKeyFn, EcFieldMulFn, EcFieldSqrFn, EcGroup, EcGroupCheckDiscriminantFn, EcGroupCopyFn,
    EcGroupFinishFn, EcGroupGetCurveFn, EcGroupInitFn, EcGroupQueryFn, EcGroupSetCurveFn,
    EcKeyCheckFn, EcKeyInitFn, EcKeySignSetupFn, EcKeySignSigFn, EcKeyVerifySigFn, EcLadderFn,
    EcMethod, EcOct2PrivFn, EcPoint, EcPointAddFn, EcPointCmpFn, EcPointCopyFn, EcPointDblFn,
    EcPointFinishFn, EcPointGetAffineFn, EcPointInitFn, EcPointIsAtInfinityFn, EcPointIsOnCurveFn,
    EcPointSetAffineFn, EcPointSetToInfinityFn, EcPointUnaryFn, EcPointsMakeAffineFn, EcPriv2OctFn,
    EC_FLAGS_DEFAULT_OCT,
};
use crate::runtime::err::err_sites;
use crate::runtime::err::raise_site;
use crate::runtime::err::{ERR_pop_to_mark, ERR_set_mark};
use crate::runtime::mem_coords::SeamFile;
use crate::runtime::obj::NID_X9_62_prime_field;
use crate::runtime::owned_buf::OwnedBuf;

// ---------------------------------------------------------------------------------------------
// Ownership of the `prod_z` array block
// ---------------------------------------------------------------------------------------------
//
// The shared [`OwnedBuf`] adopts the `CRYPTO_malloc_array` block the seam answered (NULL is the
// empty block whose release is a no-op); the block's address stays the stable one the function
// walks.

/// The translation-unit coordinate the two `OPENSSL_malloc_array`/`OPENSSL_free` pairs in
/// `ossl_ec_GFp_simple_points_make_affine` are attributed to, as the allocator reports them.
const FILE: &core::ffi::CStr = c"../../src/openssl-3.6.4/crypto/ec/ecp_smpl.c";

/// `static const EC_METHOD` — `crypto/ec/ecp_smpl.c:24-79`.
///
/// The table `EC_GFp_simple_method` hands out. Every pointer is `Some` except the eleven the
/// authority leaves NULL (`mul`, `precompute_mult`, `have_precompute_mult`, `field_div`,
/// `field_encode`, `field_decode`, `field_set_to_one`, `set_private`, `keycopy`, `keyfinish`,
/// `field_inverse_mod_ord`), and the eleven columns it names from other units are the cycle
/// D335 measured rather than a transcription gap.
static EC_GFP_SIMPLE_METHOD: EcMethod = EcMethod {
    flags: EC_FLAGS_DEFAULT_OCT,
    field_type: NID_X9_62_prime_field,
    group_init: Some(ossl_ec_GFp_simple_group_init as EcGroupInitFn),
    group_finish: Some(ossl_ec_GFp_simple_group_finish as EcGroupFinishFn),
    group_clear_finish: Some(ossl_ec_GFp_simple_group_clear_finish as EcGroupFinishFn),
    group_copy: Some(ossl_ec_GFp_simple_group_copy as EcGroupCopyFn),
    group_set_curve: Some(ossl_ec_GFp_simple_group_set_curve as EcGroupSetCurveFn),
    group_get_curve: Some(ossl_ec_GFp_simple_group_get_curve as EcGroupGetCurveFn),
    group_get_degree: Some(ossl_ec_GFp_simple_group_get_degree as EcGroupQueryFn),
    group_order_bits: Some(ossl_ec_group_simple_order_bits as EcGroupQueryFn),
    group_check_discriminant: Some(
        ossl_ec_GFp_simple_group_check_discriminant as EcGroupCheckDiscriminantFn,
    ),
    point_init: Some(ossl_ec_GFp_simple_point_init as EcPointInitFn),
    point_finish: Some(ossl_ec_GFp_simple_point_finish as EcPointFinishFn),
    point_clear_finish: Some(ossl_ec_GFp_simple_point_clear_finish as EcPointFinishFn),
    point_copy: Some(ossl_ec_GFp_simple_point_copy as EcPointCopyFn),
    point_set_to_infinity: Some(ossl_ec_GFp_simple_point_set_to_infinity as EcPointSetToInfinityFn),
    point_set_affine_coordinates: Some(
        ossl_ec_GFp_simple_point_set_affine_coordinates as EcPointSetAffineFn,
    ),
    point_get_affine_coordinates: Some(
        ossl_ec_GFp_simple_point_get_affine_coordinates as EcPointGetAffineFn,
    ),
    point_set_compressed_coordinates: None,
    point2oct: None,
    oct2point: None,
    add: Some(ossl_ec_GFp_simple_add as EcPointAddFn),
    dbl: Some(ossl_ec_GFp_simple_dbl as EcPointDblFn),
    invert: Some(ossl_ec_GFp_simple_invert as EcPointUnaryFn),
    is_at_infinity: Some(ossl_ec_GFp_simple_is_at_infinity as EcPointIsAtInfinityFn),
    is_on_curve: Some(ossl_ec_GFp_simple_is_on_curve as EcPointIsOnCurveFn),
    point_cmp: Some(ossl_ec_GFp_simple_cmp as EcPointCmpFn),
    make_affine: Some(ossl_ec_GFp_simple_make_affine as EcPointUnaryFn),
    points_make_affine: Some(ossl_ec_GFp_simple_points_make_affine as EcPointsMakeAffineFn),
    mul: None,
    precompute_mult: None,
    have_precompute_mult: None,
    field_mul: Some(ossl_ec_GFp_simple_field_mul as EcFieldMulFn),
    field_sqr: Some(ossl_ec_GFp_simple_field_sqr as EcFieldSqrFn),
    field_div: None,
    field_inv: Some(ossl_ec_GFp_simple_field_inv as EcFieldSqrFn),
    field_encode: None,
    field_decode: None,
    field_set_to_one: None,
    priv2oct: Some(ossl_ec_key_simple_priv2oct as EcPriv2OctFn),
    oct2priv: Some(ossl_ec_key_simple_oct2priv as EcOct2PrivFn),
    set_private: None,
    keygen: Some(ossl_ec_key_simple_generate_key as EcKeyInitFn),
    keycheck: Some(ossl_ec_key_simple_check_key as EcKeyCheckFn),
    keygenpub: Some(ossl_ec_key_simple_generate_public_key as EcKeyInitFn),
    keycopy: None,
    keyfinish: None,
    ecdh_compute_key: Some(ossl_ecdh_simple_compute_key as EcComputeKeyFn),
    ecdsa_sign_setup: Some(ossl_ecdsa_simple_sign_setup as EcKeySignSetupFn),
    ecdsa_sign_sig: Some(ossl_ecdsa_simple_sign_sig as EcKeySignSigFn),
    ecdsa_verify_sig: Some(ossl_ecdsa_simple_verify_sig as EcKeyVerifySigFn),
    field_inverse_mod_ord: None,
    blind_coordinates: Some(ossl_ec_GFp_simple_blind_coordinates as EcPointUnaryFn),
    ladder_pre: Some(ossl_ec_GFp_simple_ladder_pre as EcLadderFn),
    ladder_step: Some(ossl_ec_GFp_simple_ladder_step as EcLadderFn),
    ladder_post: Some(ossl_ec_GFp_simple_ladder_post as EcLadderFn),
    group_full_init: None,
};

/// `const EC_METHOD *EC_GFp_simple_method(void)` — `crypto/ec/ecp_smpl.c:22-82`.
///
/// The table's *address* is the answer, so two calls compare equal.
#[no_mangle]
pub extern "C" fn EC_GFp_simple_method() -> *const EcMethod {
    &EC_GFP_SIMPLE_METHOD
}

/// `int ossl_ec_GFp_simple_group_init(EC_GROUP *group)` — `crypto/ec/ecp_smpl.c:98-111`.
///
/// # Safety
///
/// `group` is a live object whose `field`, `a` and `b` are NULL or owned by it.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_group_init(group: *mut EcGroup) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        (*group).field = BN_new();
        (*group).a = BN_new();
        (*group).b = BN_new();
        if (*group).field.is_null() || (*group).a.is_null() || (*group).b.is_null() {
            BN_free((*group).field);
            BN_free((*group).a);
            BN_free((*group).b);
            return 0;
        }
        (*group).a_is_minus3 = 0;
    }
    1
}

/// `void ossl_ec_GFp_simple_group_finish(EC_GROUP *group)` — `crypto/ec/ecp_smpl.c:113-118`.
///
/// # Safety
///
/// `group` is live and its three field elements are NULL or owned by it.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_group_finish(group: *mut EcGroup) {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        BN_free((*group).field);
        BN_free((*group).a);
        BN_free((*group).b);
    }
}

/// `void ossl_ec_GFp_simple_group_clear_finish(EC_GROUP *group)` — `crypto/ec/ecp_smpl.c:120-125`.
///
/// # Safety
///
/// As [`ossl_ec_GFp_simple_group_finish`].
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_group_clear_finish(group: *mut EcGroup) {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        BN_clear_free((*group).field);
        BN_clear_free((*group).a);
        BN_clear_free((*group).b);
    }
}

/// `int ossl_ec_GFp_simple_group_copy(EC_GROUP *dest, const EC_GROUP *src)` —
/// `crypto/ec/ecp_smpl.c:127-139`.
///
/// # Safety
///
/// `dest` and `src` are live groups with their own field elements.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_group_copy(
    dest: *mut EcGroup,
    src: *const EcGroup,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if BN_copy((*dest).field, (*src).field).is_null() {
            return 0;
        }
        if BN_copy((*dest).a, (*src).a).is_null() {
            return 0;
        }
        if BN_copy((*dest).b, (*src).b).is_null() {
            return 0;
        }
        (*dest).a_is_minus3 = (*src).a_is_minus3;
    }
    1
}

/// `int ossl_ec_GFp_simple_group_set_curve(EC_GROUP *group, const BIGNUM *p, const BIGNUM *a,
/// const BIGNUM *b, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:141-198`.
///
/// # Safety
///
/// `group` is live and its `libctx` is the context the temporary context is made in; `p`, `a`,
/// `b` are live; `ctx` is null or a live context.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_group_set_curve(
    group: *mut EcGroup,
    p: *const BigNum,
    a: *const BigNum,
    b: *const BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let tmp_a: *mut BigNum;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        /* p must be a prime > 3 */
        if BN_num_bits(p) <= 2 || BN_is_odd(p) == 0 {
            raise_site(&err_sites::ECP_SMPL_151);
            return 0;
        }

        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return 0;
            }
        }

        BN_CTX_start(ctx);
        tmp_a = BN_CTX_get(ctx);
        if tmp_a.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'err: {
            /* group->field */
            if BN_copy((*group).field, p).is_null() {
                break 'err;
            }
            BN_set_negative((*group).field, 0);

            /* group->a */
            if BN_nnmod(tmp_a, a, p, ctx) == 0 {
                break 'err;
            }
            let meth = (*group).meth;
            if let Some(field_encode) = (*meth).field_encode {
                if field_encode(group, (*group).a, tmp_a, ctx) == 0 {
                    break 'err;
                }
            } else if BN_copy((*group).a, tmp_a).is_null() {
                break 'err;
            }

            /* group->b */
            if BN_nnmod((*group).b, b, p, ctx) == 0 {
                break 'err;
            }
            if let Some(field_encode) = (*meth).field_encode {
                if field_encode(group, (*group).b, (*group).b, ctx) == 0 {
                    break 'err;
                }
            }

            /* group->a_is_minus3 */
            if BN_add_word(tmp_a, 3) == 0 {
                break 'err;
            }
            (*group).a_is_minus3 = c_int::from(BN_cmp(tmp_a, (*group).field) == 0);

            ret = 1;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_group_get_curve(const EC_GROUP *group, BIGNUM *p, BIGNUM *a,
/// BIGNUM *b, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:200-243`.
///
/// # Safety
///
/// `group` is live; `p`, `a`, `b` are null or writable; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_group_get_curve(
    group: *const EcGroup,
    p: *mut BigNum,
    a: *mut BigNum,
    b: *mut BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if !p.is_null() && BN_copy(p, (*group).field).is_null() {
            return 0;
        }

        if !a.is_null() || !b.is_null() {
            let meth = (*group).meth;
            if (*meth).field_decode.is_some() {
                if ctx.is_null() {
                    new_ctx = BN_CTX_new_ex((*group).libctx);
                    ctx = new_ctx;
                    if ctx.is_null() {
                        return 0;
                    }
                }
                'err: {
                    if !a.is_null()
                        && (*meth)
                            .field_decode
                            .map_or(1, |f| f(group, a, (*group).a, ctx))
                            == 0
                    {
                        break 'err;
                    }
                    if !b.is_null()
                        && (*meth)
                            .field_decode
                            .map_or(1, |f| f(group, b, (*group).b, ctx))
                            == 0
                    {
                        break 'err;
                    }
                    ret = 1;
                }
            } else {
                if !a.is_null() && BN_copy(a, (*group).a).is_null() {
                    BN_CTX_free(new_ctx);
                    return ret;
                }
                if !b.is_null() && BN_copy(b, (*group).b).is_null() {
                    BN_CTX_free(new_ctx);
                    return ret;
                }
                ret = 1;
            }
        } else {
            ret = 1;
        }

        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_group_get_degree(const EC_GROUP *group)` —
/// `crypto/ec/ecp_smpl.c:245-248`.
///
/// # Safety
///
/// `group` is live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_group_get_degree(
    group: *const EcGroup,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe { BN_num_bits((*group).field) }
}

/// `int ossl_ec_GFp_simple_group_check_discriminant(const EC_GROUP *group, BN_CTX *ctx)` —
/// `crypto/ec/ecp_smpl.c:250-320`.
///
/// # Safety
///
/// `group` is live; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_group_check_discriminant(
    group: *const EcGroup,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    let p = unsafe { (*group).field };
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                raise_site(&err_sites::ECP_SMPL_261);
                return ret;
            }
        }
        BN_CTX_start(ctx);
        let a = BN_CTX_get(ctx);
        let b = BN_CTX_get(ctx);
        let tmp_1 = BN_CTX_get(ctx);
        let tmp_2 = BN_CTX_get(ctx);
        let order = BN_CTX_get(ctx);
        if order.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'err: {
            let meth = (*group).meth;
            if (*meth).field_decode.is_some() {
                if (*meth)
                    .field_decode
                    .map_or(1, |f| f(group, a, (*group).a, ctx))
                    == 0
                {
                    break 'err;
                }
                if (*meth)
                    .field_decode
                    .map_or(1, |f| f(group, b, (*group).b, ctx))
                    == 0
                {
                    break 'err;
                }
            } else {
                if BN_copy(a, (*group).a).is_null() {
                    break 'err;
                }
                if BN_copy(b, (*group).b).is_null() {
                    break 'err;
                }
            }

            /*-
             * check the discriminant:
             * y^2 = x^3 + a*x + b is an elliptic curve <=> 4*a^3 + 27*b^2 != 0 (mod p)
             * 0 =< a, b < p
             */
            if BN_is_zero(a) != 0 {
                if BN_is_zero(b) != 0 {
                    break 'err;
                }
            } else if BN_is_zero(b) == 0 {
                if BN_mod_sqr(tmp_1, a, p, ctx) == 0 {
                    break 'err;
                }
                if BN_mod_mul(tmp_2, tmp_1, a, p, ctx) == 0 {
                    break 'err;
                }
                if BN_lshift(tmp_1, tmp_2, 2) == 0 {
                    break 'err;
                }
                /* tmp_1 = 4*a^3 */

                if BN_mod_sqr(tmp_2, b, p, ctx) == 0 {
                    break 'err;
                }
                if BN_mul_word(tmp_2, 27) == 0 {
                    break 'err;
                }
                /* tmp_2 = 27*b^2 */

                if BN_mod_add(a, tmp_1, tmp_2, p, ctx) == 0 {
                    break 'err;
                }
                if BN_is_zero(a) != 0 {
                    break 'err;
                }
            }
            ret = 1;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_point_init(EC_POINT *point)` — `crypto/ec/ecp_smpl.c:322-336`.
///
/// # Safety
///
/// `point` is a live object whose `x`, `y` and `z` are NULL or owned by it.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_point_init(point: *mut EcPoint) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        (*point).x = BN_new();
        (*point).y = BN_new();
        (*point).z = BN_new();
        (*point).z_is_one = 0;

        if (*point).x.is_null() || (*point).y.is_null() || (*point).z.is_null() {
            BN_free((*point).x);
            BN_free((*point).y);
            BN_free((*point).z);
            return 0;
        }
    }
    1
}

/// `void ossl_ec_GFp_simple_point_finish(EC_POINT *point)` — `crypto/ec/ecp_smpl.c:338-343`.
///
/// # Safety
///
/// `point` is live and its three coordinates are NULL or owned by it.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_point_finish(point: *mut EcPoint) {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        BN_free((*point).x);
        BN_free((*point).y);
        BN_free((*point).z);
    }
}

/// `void ossl_ec_GFp_simple_point_clear_finish(EC_POINT *point)` —
/// `crypto/ec/ecp_smpl.c:345-351`.
///
/// # Safety
///
/// As [`ossl_ec_GFp_simple_point_finish`].
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_point_clear_finish(point: *mut EcPoint) {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        BN_clear_free((*point).x);
        BN_clear_free((*point).y);
        BN_clear_free((*point).z);
        (*point).z_is_one = 0;
    }
}

/// `int ossl_ec_GFp_simple_point_copy(EC_POINT *dest, const EC_POINT *src)` —
/// `crypto/ec/ecp_smpl.c:353-365`.
///
/// # Safety
///
/// `dest` and `src` are live points with their own coordinates.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_point_copy(
    dest: *mut EcPoint,
    src: *const EcPoint,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if BN_copy((*dest).x, (*src).x).is_null() {
            return 0;
        }
        if BN_copy((*dest).y, (*src).y).is_null() {
            return 0;
        }
        if BN_copy((*dest).z, (*src).z).is_null() {
            return 0;
        }
        (*dest).z_is_one = (*src).z_is_one;
        (*dest).curve_name = (*src).curve_name;
    }
    1
}

/// `int ossl_ec_GFp_simple_point_set_to_infinity(const EC_GROUP *group, EC_POINT *point)` —
/// `crypto/ec/ecp_smpl.c:367-373`.
///
/// # Safety
///
/// `point` is live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_point_set_to_infinity(
    group: *const EcGroup,
    point: *mut EcPoint,
) -> c_int {
    let _ = group;
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        (*point).z_is_one = 0;
        BN_zero_ex((*point).z);
    }
    1
}

/// `int ossl_ec_GFp_simple_set_Jprojective_coordinates_GFp(const EC_GROUP *group, EC_POINT *point,
/// const BIGNUM *x, const BIGNUM *y, const BIGNUM *z, BN_CTX *ctx)` —
/// `crypto/ec/ecp_smpl.c:375-432`.
///
/// # Safety
///
/// `group` is live; `point` is live; `x`, `y`, `z` are null or live; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_set_Jprojective_coordinates_GFp(
    group: *const EcGroup,
    point: *mut EcPoint,
    x: *const BigNum,
    y: *const BigNum,
    z: *const BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret = 0;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return 0;
            }
        }

        'err: {
            let meth = (*group).meth;
            if !x.is_null() {
                if BN_nnmod((*point).x, x, (*group).field, ctx) == 0 {
                    break 'err;
                }
                if let Some(field_encode) = (*meth).field_encode {
                    if field_encode(group, (*point).x, (*point).x, ctx) == 0 {
                        break 'err;
                    }
                }
            }

            if !y.is_null() {
                if BN_nnmod((*point).y, y, (*group).field, ctx) == 0 {
                    break 'err;
                }
                if let Some(field_encode) = (*meth).field_encode {
                    if field_encode(group, (*point).y, (*point).y, ctx) == 0 {
                        break 'err;
                    }
                }
            }

            if !z.is_null() {
                if BN_nnmod((*point).z, z, (*group).field, ctx) == 0 {
                    break 'err;
                }
                let z_is_one = BN_is_one((*point).z);
                if let Some(field_encode) = (*meth).field_encode {
                    if z_is_one != 0 && (*meth).field_set_to_one.is_some() {
                        if (*meth)
                            .field_set_to_one
                            .map_or(1, |f| f(group, (*point).z, ctx))
                            == 0
                        {
                            break 'err;
                        }
                    } else if field_encode(group, (*point).z, (*point).z, ctx) == 0 {
                        break 'err;
                    }
                }
                (*point).z_is_one = z_is_one;
            }

            ret = 1;
        }

        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_get_Jprojective_coordinates_GFp(const EC_GROUP *group,
/// const EC_POINT *point, BIGNUM *x, BIGNUM *y, BIGNUM *z, BN_CTX *ctx)` —
/// `crypto/ec/ecp_smpl.c:434-481`.
///
/// # Safety
///
/// `group` is live; `point` is live; `x`, `y`, `z` are null or writable; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_get_Jprojective_coordinates_GFp(
    group: *const EcGroup,
    point: *const EcPoint,
    x: *mut BigNum,
    y: *mut BigNum,
    z: *mut BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret = 0;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let meth = (*group).meth;
        if (*meth).field_decode.is_some() {
            if ctx.is_null() {
                new_ctx = BN_CTX_new_ex((*group).libctx);
                ctx = new_ctx;
                if ctx.is_null() {
                    return 0;
                }
            }

            'err: {
                if !x.is_null()
                    && (*meth)
                        .field_decode
                        .map_or(1, |f| f(group, x, (*point).x, ctx))
                        == 0
                {
                    break 'err;
                }
                if !y.is_null()
                    && (*meth)
                        .field_decode
                        .map_or(1, |f| f(group, y, (*point).y, ctx))
                        == 0
                {
                    break 'err;
                }
                if !z.is_null()
                    && (*meth)
                        .field_decode
                        .map_or(1, |f| f(group, z, (*point).z, ctx))
                        == 0
                {
                    break 'err;
                }
                ret = 1;
            }
        } else {
            'err: {
                if !x.is_null() && BN_copy(x, (*point).x).is_null() {
                    break 'err;
                }
                if !y.is_null() && BN_copy(y, (*point).y).is_null() {
                    break 'err;
                }
                if !z.is_null() && BN_copy(z, (*point).z).is_null() {
                    break 'err;
                }
                ret = 1;
            }
        }

        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_point_set_affine_coordinates(const EC_GROUP *group, EC_POINT *point,
/// const BIGNUM *x, const BIGNUM *y, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:483-498`.
///
/// # Safety
///
/// As [`EC_POINT_set_Jprojective_coordinates_GFp`]'s own contract.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_point_set_affine_coordinates(
    group: *const EcGroup,
    point: *mut EcPoint,
    x: *const BigNum,
    y: *const BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if x.is_null() || y.is_null() {
            /* unlike for projective coordinates, we do not tolerate this */
            raise_site(&err_sites::ECP_SMPL_492);
            return 0;
        }

        // `BN_value_one` here answers an owned object, not the authority's
        // static: the crate records that identity divergence as
        // `OBL-BN-VALUE-ONE-IDENTITY`. The caller therefore owns this allocation
        // and releases it once `set_Jprojective` has copied it into `point`;
        // `set_Jprojective` only reads `z`, so the release below is sound.
        let one = BN_value_one();
        if one.is_null() {
            // The allocation was refused and the fallible allocator already
            // reported `ERR_R_MALLOC_FAILURE`; answer the call's failure.
            return 0;
        }
        let ret = EC_POINT_set_Jprojective_coordinates_GFp(group, point, x, y, one, ctx);
        // SAFETY: `one` is the object this call allocated, is not retained by the
        // callee, and is released exactly once here.
        BN_free(one.cast_mut());
        ret
    }
}

/// `int ossl_ec_GFp_simple_point_get_affine_coordinates(const EC_GROUP *group,
/// const EC_POINT *point, BIGNUM *x, BIGNUM *y, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:500-610`.
///
/// # Safety
///
/// `group` is live; `point` is live; `x`, `y` are null or writable; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_point_get_affine_coordinates(
    group: *const EcGroup,
    point: *const EcPoint,
    x: *mut BigNum,
    y: *mut BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret = 0;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if EC_POINT_is_at_infinity(group, point) != 0 {
            raise_site(&err_sites::ECP_SMPL_511);
            return 0;
        }

        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return 0;
            }
        }

        BN_CTX_start(ctx);
        let z = BN_CTX_get(ctx);
        let z_1 = BN_CTX_get(ctx);
        let z_2 = BN_CTX_get(ctx);
        let z_3 = BN_CTX_get(ctx);
        // The authority rejects a NULL from any of the four temporaries
        // (`ecp_smpl.c`'s `z == NULL || z_1 == NULL || z_2 == NULL ||
        // z_3 == NULL`). Checking only `z_3` would let a refused get for an
        // unused intermediate look like success; the refused `BN_new` has
        // already reported `ERR_R_MALLOC_FAILURE`.
        if z.is_null() || z_1.is_null() || z_2.is_null() || z_3.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'err: {
            let meth = (*group).meth;
            /* transform  (X, Y, Z)  into  (x, y) := (X/Z^2, Y/Z^3) */

            let z_: *const BigNum = if (*meth).field_decode.is_some() {
                if (*meth)
                    .field_decode
                    .map_or(1, |f| f(group, z, (*point).z, ctx))
                    == 0
                {
                    break 'err;
                }
                z
            } else {
                (*point).z
            };

            if BN_is_one(z_) != 0 {
                if (*meth).field_decode.is_some() {
                    if !x.is_null() && !decode_affine_coordinate(group, x, (*point).x, ctx) {
                        break 'err;
                    }
                    if !y.is_null() && !decode_affine_coordinate(group, y, (*point).y, ctx) {
                        break 'err;
                    }
                } else {
                    if !x.is_null() && BN_copy(x, (*point).x).is_null() {
                        break 'err;
                    }
                    if !y.is_null() && BN_copy(y, (*point).y).is_null() {
                        break 'err;
                    }
                }
            } else {
                let field_inv = match (*meth).field_inv {
                    Some(f) => f,
                    None => break 'err,
                };
                let field_sqr = match (*meth).field_sqr {
                    Some(f) => f,
                    None => break 'err,
                };
                let field_mul = match (*meth).field_mul {
                    Some(f) => f,
                    None => break 'err,
                };

                if field_inv(group, z_1, z_, ctx) == 0 {
                    raise_site(&err_sites::ECP_SMPL_561);
                    break 'err;
                }

                if (*meth).field_encode.is_none() {
                    /* field_sqr works on standard representation */
                    if field_sqr(group, z_2, z_1, ctx) == 0 {
                        break 'err;
                    }
                } else if BN_mod_sqr(z_2, z_1, (*group).field, ctx) == 0 {
                    break 'err;
                }

                if !x.is_null() {
                    /*
                     * in the Montgomery case, field_mul will cancel out Montgomery
                     * factor in X:
                     */
                    if field_mul(group, x, (*point).x, z_2, ctx) == 0 {
                        break 'err;
                    }
                }

                if !y.is_null() {
                    if (*meth).field_encode.is_none() {
                        /* field_mul works on standard representation */
                        if field_mul(group, z_3, z_2, z_1, ctx) == 0 {
                            break 'err;
                        }
                    } else if BN_mod_mul(z_3, z_2, z_1, (*group).field, ctx) == 0 {
                        break 'err;
                    }

                    /*
                     * in the Montgomery case, field_mul will cancel out Montgomery
                     * factor in Y:
                     */
                    if field_mul(group, y, (*point).y, z_3, ctx) == 0 {
                        break 'err;
                    }
                }
            }

            ret = 1;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_add(const EC_GROUP *group, EC_POINT *r, const EC_POINT *a,
/// const EC_POINT *b, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:612-795`.
///
/// # Safety
///
/// `group` is live; `r`, `a`, `b` are live points that may alias; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_add(
    group: *const EcGroup,
    r: *mut EcPoint,
    a: *const EcPoint,
    b: *const EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret = 0;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if a == b {
            return EC_POINT_dbl(group, r, a, ctx);
        }
        if EC_POINT_is_at_infinity(group, a) != 0 {
            return EC_POINT_copy(r, b);
        }
        if EC_POINT_is_at_infinity(group, b) != 0 {
            return EC_POINT_copy(r, a);
        }

        let meth = (*group).meth;
        let field_mul = (*meth).field_mul;
        let field_sqr = (*meth).field_sqr;
        let p = (*group).field;

        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return 0;
            }
        }

        BN_CTX_start(ctx);
        let n0 = BN_CTX_get(ctx);
        let n1 = BN_CTX_get(ctx);
        let n2 = BN_CTX_get(ctx);
        let n3 = BN_CTX_get(ctx);
        let n4 = BN_CTX_get(ctx);
        let n5 = BN_CTX_get(ctx);
        let n6 = BN_CTX_get(ctx);
        if n6.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'end: {
            let (field_mul, field_sqr) = match (field_mul, field_sqr) {
                (Some(m), Some(s)) => (m, s),
                _ => break 'end,
            };
            let _ = (field_mul, field_sqr);

            /*
             * Note that in this function we must not read components of 'a' or 'b'
             * once we have written the corresponding components of 'r'. ('r' might
             * be one of 'a' or 'b'.)
             */

            /* n1, n2 */
            if (*b).z_is_one != 0 {
                if BN_copy(n1, (*a).x).is_null() {
                    break 'end;
                }
                if BN_copy(n2, (*a).y).is_null() {
                    break 'end;
                }
                /* n1 = X_a */
                /* n2 = Y_a */
            } else {
                if field_sqr(group, n0, (*b).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, n1, (*a).x, n0, ctx) == 0 {
                    break 'end;
                }
                /* n1 = X_a * Z_b^2 */

                if field_mul(group, n0, n0, (*b).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, n2, (*a).y, n0, ctx) == 0 {
                    break 'end;
                }
                /* n2 = Y_a * Z_b^3 */
            }

            /* n3, n4 */
            if (*a).z_is_one != 0 {
                if BN_copy(n3, (*b).x).is_null() {
                    break 'end;
                }
                if BN_copy(n4, (*b).y).is_null() {
                    break 'end;
                }
                /* n3 = X_b */
                /* n4 = Y_b */
            } else {
                if field_sqr(group, n0, (*a).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, n3, (*b).x, n0, ctx) == 0 {
                    break 'end;
                }
                /* n3 = X_b * Z_a^2 */

                if field_mul(group, n0, n0, (*a).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, n4, (*b).y, n0, ctx) == 0 {
                    break 'end;
                }
                /* n4 = Y_b * Z_a^3 */
            }

            /* n5, n6 */
            if BN_mod_sub_quick(n5, n1, n3, p) == 0 {
                break 'end;
            }
            if BN_mod_sub_quick(n6, n2, n4, p) == 0 {
                break 'end;
            }
            /* n5 = n1 - n3 */
            /* n6 = n2 - n4 */

            if BN_is_zero(n5) != 0 {
                if BN_is_zero(n6) != 0 {
                    /* a is the same point as b */
                    BN_CTX_end(ctx);
                    ret = EC_POINT_dbl(group, r, a, ctx);
                    ctx = ptr::null_mut();
                    break 'end;
                } else {
                    /* a is the inverse of b */
                    BN_zero_ex((*r).z);
                    (*r).z_is_one = 0;
                    ret = 1;
                    break 'end;
                }
            }

            /* 'n7', 'n8' */
            if BN_mod_add_quick(n1, n1, n3, p) == 0 {
                break 'end;
            }
            if BN_mod_add_quick(n2, n2, n4, p) == 0 {
                break 'end;
            }
            /* 'n7' = n1 + n3 */
            /* 'n8' = n2 + n4 */

            /* Z_r */
            if (*a).z_is_one != 0 && (*b).z_is_one != 0 {
                if BN_copy((*r).z, n5).is_null() {
                    break 'end;
                }
            } else {
                if (*a).z_is_one != 0 {
                    if BN_copy(n0, (*b).z).is_null() {
                        break 'end;
                    }
                } else if (*b).z_is_one != 0 {
                    if BN_copy(n0, (*a).z).is_null() {
                        break 'end;
                    }
                } else if field_mul(group, n0, (*a).z, (*b).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, (*r).z, n0, n5, ctx) == 0 {
                    break 'end;
                }
            }
            (*r).z_is_one = 0;
            /* Z_r = Z_a * Z_b * n5 */

            /* X_r */
            if field_sqr(group, n0, n6, ctx) == 0 {
                break 'end;
            }
            if field_sqr(group, n4, n5, ctx) == 0 {
                break 'end;
            }
            if field_mul(group, n3, n1, n4, ctx) == 0 {
                break 'end;
            }
            if BN_mod_sub_quick((*r).x, n0, n3, p) == 0 {
                break 'end;
            }
            /* X_r = n6^2 - n5^2 * 'n7' */

            /* 'n9' */
            if BN_mod_lshift1_quick(n0, (*r).x, p) == 0 {
                break 'end;
            }
            if BN_mod_sub_quick(n0, n3, n0, p) == 0 {
                break 'end;
            }
            /* n9 = n5^2 * 'n7' - 2 * X_r */

            /* Y_r */
            if field_mul(group, n0, n0, n6, ctx) == 0 {
                break 'end;
            }
            if field_mul(group, n5, n4, n5, ctx) == 0 {
                break 'end; /* now n5 is n5^3 */
            }
            if field_mul(group, n1, n2, n5, ctx) == 0 {
                break 'end;
            }
            if BN_mod_sub_quick(n0, n0, n1, p) == 0 {
                break 'end;
            }
            if BN_is_odd(n0) != 0 && BN_add(n0, n0, p) == 0 {
                break 'end;
            }
            /* now  0 <= n0 < 2*p,  and n0 is even */
            if BN_rshift1((*r).y, n0) == 0 {
                break 'end;
            }
            /* Y_r = (n6 * 'n9' - 'n8' * 'n5^3') / 2 */

            ret = 1;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_dbl(const EC_GROUP *group, EC_POINT *r, const EC_POINT *a,
/// BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:797-937`.
///
/// # Safety
///
/// `group` is live; `r` and `a` are live points that may alias; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_dbl(
    group: *const EcGroup,
    r: *mut EcPoint,
    a: *const EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret = 0;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if EC_POINT_is_at_infinity(group, a) != 0 {
            BN_zero_ex((*r).z);
            (*r).z_is_one = 0;
            return 1;
        }

        let meth = (*group).meth;
        let field_mul = (*meth).field_mul;
        let field_sqr = (*meth).field_sqr;
        let p = (*group).field;

        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return 0;
            }
        }

        BN_CTX_start(ctx);
        let n0 = BN_CTX_get(ctx);
        let n1 = BN_CTX_get(ctx);
        let n2 = BN_CTX_get(ctx);
        let n3 = BN_CTX_get(ctx);
        if n3.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'err: {
            let (field_mul, field_sqr) = match (field_mul, field_sqr) {
                (Some(m), Some(s)) => (m, s),
                _ => break 'err,
            };

            /*
             * Note that in this function we must not read components of 'a' once we
             * have written the corresponding components of 'r'. ('r' might the same
             * as 'a'.)
             */

            /* n1 */
            if (*a).z_is_one != 0 {
                if field_sqr(group, n0, (*a).x, ctx) == 0 {
                    break 'err;
                }
                if BN_mod_lshift1_quick(n1, n0, p) == 0 {
                    break 'err;
                }
                if BN_mod_add_quick(n0, n0, n1, p) == 0 {
                    break 'err;
                }
                if BN_mod_add_quick(n1, n0, (*group).a, p) == 0 {
                    break 'err;
                }
                /* n1 = 3 * X_a^2 + a_curve */
            } else if (*group).a_is_minus3 != 0 {
                if field_sqr(group, n1, (*a).z, ctx) == 0 {
                    break 'err;
                }
                if BN_mod_add_quick(n0, (*a).x, n1, p) == 0 {
                    break 'err;
                }
                if BN_mod_sub_quick(n2, (*a).x, n1, p) == 0 {
                    break 'err;
                }
                if field_mul(group, n1, n0, n2, ctx) == 0 {
                    break 'err;
                }
                if BN_mod_lshift1_quick(n0, n1, p) == 0 {
                    break 'err;
                }
                if BN_mod_add_quick(n1, n0, n1, p) == 0 {
                    break 'err;
                }
                /*-
                 * n1 = 3 * (X_a + Z_a^2) * (X_a - Z_a^2)
                 *    = 3 * X_a^2 - 3 * Z_a^4
                 */
            } else {
                if field_sqr(group, n0, (*a).x, ctx) == 0 {
                    break 'err;
                }
                if BN_mod_lshift1_quick(n1, n0, p) == 0 {
                    break 'err;
                }
                if BN_mod_add_quick(n0, n0, n1, p) == 0 {
                    break 'err;
                }
                if field_sqr(group, n1, (*a).z, ctx) == 0 {
                    break 'err;
                }
                if field_sqr(group, n1, n1, ctx) == 0 {
                    break 'err;
                }
                if field_mul(group, n1, n1, (*group).a, ctx) == 0 {
                    break 'err;
                }
                if BN_mod_add_quick(n1, n1, n0, p) == 0 {
                    break 'err;
                }
                /* n1 = 3 * X_a^2 + a_curve * Z_a^4 */
            }

            /* Z_r */
            if (*a).z_is_one != 0 {
                if BN_copy(n0, (*a).y).is_null() {
                    break 'err;
                }
            } else if field_mul(group, n0, (*a).y, (*a).z, ctx) == 0 {
                break 'err;
            }
            if BN_mod_lshift1_quick((*r).z, n0, p) == 0 {
                break 'err;
            }
            (*r).z_is_one = 0;
            /* Z_r = 2 * Y_a * Z_a */

            /* n2 */
            if field_sqr(group, n3, (*a).y, ctx) == 0 {
                break 'err;
            }
            if field_mul(group, n2, (*a).x, n3, ctx) == 0 {
                break 'err;
            }
            if BN_mod_lshift_quick(n2, n2, 2, p) == 0 {
                break 'err;
            }
            /* n2 = 4 * X_a * Y_a^2 */

            /* X_r */
            if BN_mod_lshift1_quick(n0, n2, p) == 0 {
                break 'err;
            }
            if field_sqr(group, (*r).x, n1, ctx) == 0 {
                break 'err;
            }
            if BN_mod_sub_quick((*r).x, (*r).x, n0, p) == 0 {
                break 'err;
            }
            /* X_r = n1^2 - 2 * n2 */

            /* n3 */
            if field_sqr(group, n0, n3, ctx) == 0 {
                break 'err;
            }
            if BN_mod_lshift_quick(n3, n0, 3, p) == 0 {
                break 'err;
            }
            /* n3 = 8 * Y_a^4 */

            /* Y_r */
            if BN_mod_sub_quick(n0, n2, (*r).x, p) == 0 {
                break 'err;
            }
            if field_mul(group, n0, n1, n0, ctx) == 0 {
                break 'err;
            }
            if BN_mod_sub_quick((*r).y, n0, n3, p) == 0 {
                break 'err;
            }
            /* Y_r = n1 * (n2 - X_r) - n3 */

            ret = 1;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_invert(const EC_GROUP *group, EC_POINT *point, BN_CTX *ctx)` —
/// `crypto/ec/ecp_smpl.c:939-947`.
///
/// # Safety
///
/// `group` is live; `point` is live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_invert(
    group: *const EcGroup,
    point: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if EC_POINT_is_at_infinity(group, point) != 0 || BN_is_zero((*point).y) != 0 {
            /* point is its own inverse */
            return 1;
        }

        let _ = ctx;
        BN_usub((*point).y, (*group).field, (*point).y)
    }
}

/// `int ossl_ec_GFp_simple_is_at_infinity(const EC_GROUP *group, const EC_POINT *point)` —
/// `crypto/ec/ecp_smpl.c:949-953`.
///
/// # Safety
///
/// `point` is live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_is_at_infinity(
    group: *const EcGroup,
    point: *const EcPoint,
) -> c_int {
    let _ = group;
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe { BN_is_zero((*point).z) }
}

/// `int ossl_ec_GFp_simple_is_on_curve(const EC_GROUP *group, const EC_POINT *point,
/// BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:955-1056`.
///
/// # Safety
///
/// `group` is live; `point` is live; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_is_on_curve(
    group: *const EcGroup,
    point: *const EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret: c_int = -1;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if EC_POINT_is_at_infinity(group, point) != 0 {
            return 1;
        }

        let meth = (*group).meth;
        let field_mul = (*meth).field_mul;
        let field_sqr = (*meth).field_sqr;
        let p = (*group).field;

        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return -1;
            }
        }

        BN_CTX_start(ctx);
        let rh = BN_CTX_get(ctx);
        let tmp = BN_CTX_get(ctx);
        let z4 = BN_CTX_get(ctx);
        let z6 = BN_CTX_get(ctx);
        if z6.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'err: {
            let (field_mul, field_sqr) = match (field_mul, field_sqr) {
                (Some(m), Some(s)) => (m, s),
                _ => break 'err,
            };

            /*-
             * We have a curve defined by a Weierstrass equation
             *      y^2 = x^3 + a*x + b.
             * The point to consider is given in Jacobian projective coordinates
             * where  (X, Y, Z)  represents  (x, y) = (X/Z^2, Y/Z^3).
             * Substituting this and multiplying by  Z^6  transforms the above equation into
             *      Y^2 = X^3 + a*X*Z^4 + b*Z^6.
             * To test this, we add up the right-hand side in 'rh'.
             */

            /* rh := X^2 */
            if field_sqr(group, rh, (*point).x, ctx) == 0 {
                break 'err;
            }

            if (*point).z_is_one == 0 {
                if field_sqr(group, tmp, (*point).z, ctx) == 0 {
                    break 'err;
                }
                if field_sqr(group, z4, tmp, ctx) == 0 {
                    break 'err;
                }
                if field_mul(group, z6, z4, tmp, ctx) == 0 {
                    break 'err;
                }

                /* rh := (rh + a*Z^4)*X */
                if (*group).a_is_minus3 != 0 {
                    if BN_mod_lshift1_quick(tmp, z4, p) == 0 {
                        break 'err;
                    }
                    if BN_mod_add_quick(tmp, tmp, z4, p) == 0 {
                        break 'err;
                    }
                    if BN_mod_sub_quick(rh, rh, tmp, p) == 0 {
                        break 'err;
                    }
                    if field_mul(group, rh, rh, (*point).x, ctx) == 0 {
                        break 'err;
                    }
                } else {
                    if field_mul(group, tmp, z4, (*group).a, ctx) == 0 {
                        break 'err;
                    }
                    if BN_mod_add_quick(rh, rh, tmp, p) == 0 {
                        break 'err;
                    }
                    if field_mul(group, rh, rh, (*point).x, ctx) == 0 {
                        break 'err;
                    }
                }

                /* rh := rh + b*Z^6 */
                if field_mul(group, tmp, (*group).b, z6, ctx) == 0 {
                    break 'err;
                }
                if BN_mod_add_quick(rh, rh, tmp, p) == 0 {
                    break 'err;
                }
            } else {
                /* point->Z_is_one */

                /* rh := (rh + a)*X */
                if BN_mod_add_quick(rh, rh, (*group).a, p) == 0 {
                    break 'err;
                }
                if field_mul(group, rh, rh, (*point).x, ctx) == 0 {
                    break 'err;
                }
                /* rh := rh + b */
                if BN_mod_add_quick(rh, rh, (*group).b, p) == 0 {
                    break 'err;
                }
            }

            /* 'lh' := Y^2 */
            if field_sqr(group, tmp, (*point).y, ctx) == 0 {
                break 'err;
            }

            ret = c_int::from(BN_ucmp(tmp, rh) == 0);
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_cmp(const EC_GROUP *group, const EC_POINT *a, const EC_POINT *b,
/// BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:1058-1164`.
///
/// # Safety
///
/// `group` is live; `a` and `b` are live points; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_cmp(
    group: *const EcGroup,
    a: *const EcPoint,
    b: *const EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    /*-
     * return values:
     *  -1   error
     *   0   equal (in affine coordinates)
     *   1   not equal
     */
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret: c_int = -1;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if EC_POINT_is_at_infinity(group, a) != 0 {
            return if EC_POINT_is_at_infinity(group, b) != 0 {
                0
            } else {
                1
            };
        }

        if EC_POINT_is_at_infinity(group, b) != 0 {
            return 1;
        }

        if (*a).z_is_one != 0 && (*b).z_is_one != 0 {
            return if BN_cmp((*a).x, (*b).x) == 0 && BN_cmp((*a).y, (*b).y) == 0 {
                0
            } else {
                1
            };
        }

        let meth = (*group).meth;
        let field_mul = (*meth).field_mul;
        let field_sqr = (*meth).field_sqr;

        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return -1;
            }
        }

        BN_CTX_start(ctx);
        let tmp1 = BN_CTX_get(ctx);
        let tmp2 = BN_CTX_get(ctx);
        let za23 = BN_CTX_get(ctx);
        let zb23 = BN_CTX_get(ctx);
        if zb23.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'end: {
            let (field_mul, field_sqr) = match (field_mul, field_sqr) {
                (Some(m), Some(s)) => (m, s),
                _ => break 'end,
            };

            /*-
             * We have to decide whether
             *     (X_a/Z_a^2, Y_a/Z_a^3) = (X_b/Z_b^2, Y_b/Z_b^3),
             * or equivalently, whether
             *     (X_a*Z_b^2, Y_a*Z_b^3) = (X_b*Z_a^2, Y_b*Z_a^3).
             */

            let mut tmp1_: *const BigNum;
            let mut tmp2_: *const BigNum;
            if (*b).z_is_one == 0 {
                if field_sqr(group, zb23, (*b).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, tmp1, (*a).x, zb23, ctx) == 0 {
                    break 'end;
                }
                tmp1_ = tmp1;
            } else {
                tmp1_ = (*a).x;
            }
            if (*a).z_is_one == 0 {
                if field_sqr(group, za23, (*a).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, tmp2, (*b).x, za23, ctx) == 0 {
                    break 'end;
                }
                tmp2_ = tmp2;
            } else {
                tmp2_ = (*b).x;
            }

            /* compare  X_a*Z_b^2  with  X_b*Z_a^2 */
            if BN_cmp(tmp1_, tmp2_) != 0 {
                ret = 1; /* points differ */
                break 'end;
            }

            if (*b).z_is_one == 0 {
                if field_mul(group, zb23, zb23, (*b).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, tmp1, (*a).y, zb23, ctx) == 0 {
                    break 'end;
                }
                /* tmp1_ = tmp1 */
            } else {
                tmp1_ = (*a).y;
            }
            if (*a).z_is_one == 0 {
                if field_mul(group, za23, za23, (*a).z, ctx) == 0 {
                    break 'end;
                }
                if field_mul(group, tmp2, (*b).y, za23, ctx) == 0 {
                    break 'end;
                }
                /* tmp2_ = tmp2 */
            } else {
                tmp2_ = (*b).y;
            }

            /* compare  Y_a*Z_b^3  with  Y_b*Z_a^3 */
            if BN_cmp(tmp1_, tmp2_) != 0 {
                ret = 1; /* points differ */
                break 'end;
            }

            /* points are equal */
            ret = 0;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_make_affine(const EC_GROUP *group, EC_POINT *point, BN_CTX *ctx)` —
/// `crypto/ec/ecp_smpl.c:1166-1203`.
///
/// # Safety
///
/// `group` is live; `point` is live; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_make_affine(
    group: *const EcGroup,
    point: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret = 0;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if (*point).z_is_one != 0 || EC_POINT_is_at_infinity(group, point) != 0 {
            return 1;
        }

        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return 0;
            }
        }

        BN_CTX_start(ctx);
        let x = BN_CTX_get(ctx);
        let y = BN_CTX_get(ctx);
        if y.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'err: {
            if EC_POINT_get_affine_coordinates(group, point, x, y, ctx) == 0 {
                break 'err;
            }
            if EC_POINT_set_affine_coordinates(group, point, x, y, ctx) == 0 {
                break 'err;
            }
            if (*point).z_is_one == 0 {
                raise_site(&err_sites::ECP_SMPL_1193);
                break 'err;
            }

            ret = 1;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_points_make_affine(const EC_GROUP *group, size_t num,
/// EC_POINT *points[], BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:1205-1360`.
///
/// # Safety
///
/// `group` is live; `points` is an array of `num` live points; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_points_make_affine(
    group: *const EcGroup,
    num: usize,
    points: *mut *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let prod_z: *mut *mut BigNum;
    let mut ret = 0;
    let mut ctx = ctx;
    let mut i: usize;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if num == 0 {
            return 1;
        }

        let meth = (*group).meth;

        if ctx.is_null() {
            new_ctx = BN_CTX_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return 0;
            }
        }

        BN_CTX_start(ctx);
        let tmp = BN_CTX_get(ctx);
        let tmp_z = BN_CTX_get(ctx);
        if tmp_z.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        // The `prod_z` array block this call owns; its `Drop` is the single release, at the
        // authority's own line 1357.
        let prod_z_owner;
        'err: {
            prod_z = CRYPTO_malloc_array(
                num,
                core::mem::size_of::<*mut BigNum>(),
                FILE.as_ptr(),
                1229,
            )
            .cast::<*mut BigNum>();
            prod_z_owner = OwnedBuf::adopt_plain_nullable(prod_z.cast(), SeamFile::new(FILE), 1357);
            if prod_z.is_null() {
                break 'err;
            }
            i = 0;
            while i < num {
                *prod_z.add(i) = BN_new();
                if (*prod_z.add(i)).is_null() {
                    break 'err;
                }
                i += 1;
            }

            /*
             * Set each prod_Z[i] to the product of points[0]->Z .. points[i]->Z,
             * skipping any zero-valued inputs (pretend that they're 1).
             */

            if BN_is_zero((**points).z) == 0 {
                if BN_copy(*prod_z, (**points).z).is_null() {
                    break 'err;
                }
            } else if (*meth).field_set_to_one.is_some() {
                if (*meth)
                    .field_set_to_one
                    .map_or(1, |f| f(group, *prod_z, ctx))
                    == 0
                {
                    break 'err;
                }
            } else if BN_set_word(*prod_z, 1) == 0 {
                break 'err;
            }

            i = 1;
            while i < num {
                if BN_is_zero((**points.add(i)).z) == 0 {
                    let field_mul = match (*meth).field_mul {
                        Some(f) => f,
                        None => break 'err,
                    };
                    if field_mul(
                        group,
                        *prod_z.add(i),
                        *prod_z.add(i - 1),
                        (**points.add(i)).z,
                        ctx,
                    ) == 0
                    {
                        break 'err;
                    }
                } else if BN_copy(*prod_z.add(i), *prod_z.add(i - 1)).is_null() {
                    break 'err;
                }
                i += 1;
            }

            /*
             * Now use a single explicit inversion to replace every non-zero
             * points[i]->Z by its inverse.
             */

            let field_inv = match (*meth).field_inv {
                Some(f) => f,
                None => break 'err,
            };
            if field_inv(group, tmp, *prod_z.add(num - 1), ctx) == 0 {
                raise_site(&err_sites::ECP_SMPL_1273);
                break 'err;
            }
            if (*meth).field_encode.is_some() {
                /*
                 * In the Montgomery case, we just turned R*H (representing H) into
                 * 1/(R*H), but we need R*(1/H) (representing 1/H); i.e. we need to
                 * multiply by the Montgomery factor twice.
                 */
                let Some(field_encode) = (*meth).field_encode else {
                    break 'err;
                };
                if field_encode(group, tmp, tmp, ctx) == 0 {
                    break 'err;
                }
                if field_encode(group, tmp, tmp, ctx) == 0 {
                    break 'err;
                }
            }

            i = num - 1;
            while i > 0 {
                /*
                 * Loop invariant: tmp is the product of the inverses of points[0]->Z
                 * .. points[i]->Z (zero-valued inputs skipped).
                 */
                if BN_is_zero((**points.add(i)).z) == 0 {
                    let field_mul = match (*meth).field_mul {
                        Some(f) => f,
                        None => break 'err,
                    };
                    /*
                     * Set tmp_Z to the inverse of points[i]->Z (as product of Z
                     * inverses 0 .. i, Z values 0 .. i - 1).
                     */
                    if field_mul(group, tmp_z, *prod_z.add(i - 1), tmp, ctx) == 0 {
                        break 'err;
                    }
                    /*
                     * Update tmp to satisfy the loop invariant for i - 1.
                     */
                    if field_mul(group, tmp, tmp, (**points.add(i)).z, ctx) == 0 {
                        break 'err;
                    }
                    /* Replace points[i]->Z by its inverse. */
                    if BN_copy((**points.add(i)).z, tmp_z).is_null() {
                        break 'err;
                    }
                }
                i -= 1;
            }

            if BN_is_zero((**points).z) == 0 {
                /* Replace points[0]->Z by its inverse. */
                if BN_copy((**points).z, tmp).is_null() {
                    break 'err;
                }
            }

            /* Finally, fix up the X and Y coordinates for all points. */

            i = 0;
            while i < num {
                let p = *points.add(i);

                if BN_is_zero((*p).z) == 0 {
                    let field_mul = match (*meth).field_mul {
                        Some(f) => f,
                        None => break 'err,
                    };
                    let field_sqr = match (*meth).field_sqr {
                        Some(f) => f,
                        None => break 'err,
                    };
                    /* turn  (X, Y, 1/Z)  into  (X/Z^2, Y/Z^3, 1) */

                    if field_sqr(group, tmp, (*p).z, ctx) == 0 {
                        break 'err;
                    }
                    if field_mul(group, (*p).x, (*p).x, tmp, ctx) == 0 {
                        break 'err;
                    }

                    if field_mul(group, tmp, tmp, (*p).z, ctx) == 0 {
                        break 'err;
                    }
                    if field_mul(group, (*p).y, (*p).y, tmp, ctx) == 0 {
                        break 'err;
                    }

                    if (*meth).field_set_to_one.is_some() {
                        if (*meth)
                            .field_set_to_one
                            .map_or(1, |f| f(group, (*p).z, ctx))
                            == 0
                        {
                            break 'err;
                        }
                    } else if BN_set_word((*p).z, 1) == 0 {
                        break 'err;
                    }
                    (*p).z_is_one = 1;
                }
                i += 1;
            }

            ret = 1;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
        if !prod_z.is_null() {
            i = 0;
            while i < num {
                if (*prod_z.add(i)).is_null() {
                    break;
                }
                BN_clear_free(*prod_z.add(i));
                i += 1;
            }
            // The array block is released by `prod_z_owner`'s `Drop`, at the authority's own line
            // 1357, as this frame returns.
            drop(prod_z_owner);
        }
    }
    ret
}

/// `int ossl_ec_GFp_simple_field_mul(const EC_GROUP *group, BIGNUM *r, const BIGNUM *a,
/// const BIGNUM *b, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:1362-1366`.
///
/// # Safety
///
/// `group` is live; `r`, `a`, `b` are live `BIGNUM`s; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_field_mul(
    group: *const EcGroup,
    r: *mut BigNum,
    a: *const BigNum,
    b: *const BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe { BN_mod_mul(r, a, b, (*group).field, ctx) }
}

/// `int ossl_ec_GFp_simple_field_sqr(const EC_GROUP *group, BIGNUM *r, const BIGNUM *a,
/// BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:1368-1372`.
///
/// # Safety
///
/// `group` is live; `r`, `a` are live; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_field_sqr(
    group: *const EcGroup,
    r: *mut BigNum,
    a: *const BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe { BN_mod_sqr(r, a, (*group).field, ctx) }
}

/// `int ossl_ec_GFp_simple_field_inv(const EC_GROUP *group, BIGNUM *r, const BIGNUM *a,
/// BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:1380-1418`.
///
/// # Safety
///
/// `group` is live with a secure context's `libctx`; `r` and `a` are live; `ctx` is null or live.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_field_inv(
    group: *const EcGroup,
    r: *mut BigNum,
    a: *const BigNum,
    ctx: *mut BnCtx,
) -> c_int {
    let mut new_ctx: *mut BnCtx = ptr::null_mut();
    let mut ret = 0;
    let mut ctx = ctx;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if ctx.is_null() {
            new_ctx = BN_CTX_secure_new_ex((*group).libctx);
            ctx = new_ctx;
            if ctx.is_null() {
                return 0;
            }
        }

        BN_CTX_start(ctx);
        let e = BN_CTX_get(ctx);
        if e.is_null() {
            BN_CTX_end(ctx);
            BN_CTX_free(new_ctx);
            return ret;
        }

        'err: {
            loop {
                if BN_priv_rand_range_ex(e, (*group).field, 0, ctx) == 0 {
                    break 'err;
                }
                if BN_is_zero(e) == 0 {
                    break;
                }
            }

            let meth = (*group).meth;
            // The P-256 prime field has a fixed-width product and inverse; every
            // other method keeps the authority's normalising field operations. The
            // modulus identity is public geometry, so this selection is not a branch
            // on a secret value.
            let fixed = if ec_method_field_is_plain(&*meth)
                && (*(*group).field).d.as_slice() == FIELD_MODULUS.as_slice()
            {
                BarrettCtx::new(&(*(*group).field).d)
            } else {
                None
            };
            let field_mul = match (*meth).field_mul {
                Some(f) => f,
                None => break 'err,
            };

            /* r := a * e */
            let blinded = match fixed.as_ref() {
                // SAFETY: `r`, `a` and `e` are live per the enclosing contract, and
                // `bar` is the prepared public modulus.
                Some(bar) => mod_mul_fixed_width(bar, r, a, e),
                // SAFETY: the method's own field multiplication, live per the chain above.
                None => field_mul(group, r, a, e, ctx) != 0,
            };
            if !blinded {
                break 'err;
            }
            /* r := 1/(a * e) */
            // `r` is `a * e`, with `a` the (secret on signing) field element and
            // `e` the authority's random blinding factor; `group->field` is the
            // public prime modulus and is odd. The authority's structure — blind,
            // invert, unblind — is preserved. The fixed-width path computes the same
            // `(a*e)^(p-2) = (a*e)^-1` by a public-exponent window, so neither the
            // schedule nor the stored width follows the field element's value.
            let inverted = match fixed.as_ref() {
                // SAFETY: `r` is live; the prepared modulus is prime (an EC field).
                Some(bar) => mod_inverse_fixed_width(bar, r, r),
                // SAFETY: the pointers are live per the enclosing contract; `r` and
                // `(*group).field` are inside the constant-time EEA's domain.
                None => !BN_mod_inverse_consttime(r, r, (*group).field).is_null(),
            };
            if !inverted {
                raise_site(&err_sites::ECP_SMPL_1405);
                break 'err;
            }
            /* r := e/(a * e) = 1/a */
            let unblinded = match fixed.as_ref() {
                // SAFETY: as for the blinded product above.
                Some(bar) => mod_mul_fixed_width(bar, r, r, e),
                // SAFETY: the method's own field multiplication, live per the chain above.
                None => field_mul(group, r, r, e, ctx) != 0,
            };
            if !unblinded {
                break 'err;
            }

            ret = 1;
        }

        BN_CTX_end(ctx);
        BN_CTX_free(new_ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_blind_coordinates(const EC_GROUP *group, EC_POINT *p, BN_CTX *ctx)` —
/// `crypto/ec/ecp_smpl.c:1427-1473`.
///
/// # Safety
///
/// `group` is live; `p` is live; `ctx` is a live context (the authority dereferences it).
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_blind_coordinates(
    group: *const EcGroup,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        BN_CTX_start(ctx);
        let lambda = BN_CTX_get(ctx);
        let temp = BN_CTX_get(ctx);
        if temp.is_null() {
            raise_site(&err_sites::ECP_SMPL_1438);
            BN_CTX_end(ctx);
            return ret;
        }

        'end: {
            /*-
             * Make sure lambda is not zero.
             * If the RNG fails, we cannot blind but nevertheless want
             * code to continue smoothly and not clobber the error stack.
             */
            loop {
                ERR_set_mark();
                ret = BN_priv_rand_range_ex(lambda, (*group).field, 0, ctx);
                ERR_pop_to_mark();
                if ret == 0 {
                    ret = 1;
                    break 'end;
                }
                if BN_is_zero(lambda) == 0 {
                    break;
                }
            }

            let _meth = (*group).meth;
            let meth = (*group).meth;
            let field_mul = match (*meth).field_mul {
                Some(f) => f,
                None => break 'end,
            };
            let field_sqr = match (*meth).field_sqr {
                Some(f) => f,
                None => break 'end,
            };

            /* if field_encode defined convert between representations */
            if let Some(field_encode) = (*meth).field_encode {
                if field_encode(group, lambda, lambda, ctx) == 0
                    || field_mul(group, (*p).z, (*p).z, lambda, ctx) == 0
                    || field_sqr(group, temp, lambda, ctx) == 0
                    || field_mul(group, (*p).x, (*p).x, temp, ctx) == 0
                    || field_mul(group, temp, temp, lambda, ctx) == 0
                    || field_mul(group, (*p).y, (*p).y, temp, ctx) == 0
                {
                    break 'end;
                }
            } else if field_mul(group, (*p).z, (*p).z, lambda, ctx) == 0
                || field_sqr(group, temp, lambda, ctx) == 0
                || field_mul(group, (*p).x, (*p).x, temp, ctx) == 0
                || field_mul(group, temp, temp, lambda, ctx) == 0
                || field_mul(group, (*p).y, (*p).y, temp, ctx) == 0
            {
                break 'end;
            }

            (*p).z_is_one = 0;
            ret = 1;
        }

        BN_CTX_end(ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_ladder_pre(const EC_GROUP *group, EC_POINT *r, EC_POINT *s,
/// EC_POINT *p, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:1490-1545`.
///
/// # Safety
///
/// `group` is live; `r`, `s`, `p` are live points; `ctx` is a live context.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_ladder_pre(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let t1 = (*s).z;
        let t2 = (*r).z;
        let t3 = (*s).x;
        let t4 = (*r).x;
        let t5 = (*s).y;

        let meth = (*group).meth;
        // The P-256 prime field takes the fixed-width product, so the coordinates
        // this step writes keep the modulus' public limb width. The selection is on
        // the public modulus identity, not on any value.
        let fixed = if ec_method_field_is_plain(&*meth)
            && (*(*group).field).d.as_slice() == FIELD_MODULUS.as_slice()
        {
            BarrettCtx::new(&(*(*group).field).d)
        } else {
            None
        };
        let field_mul = |g: *const EcGroup,
                         dst: *mut BigNum,
                         a: *const BigNum,
                         b: *const BigNum,
                         c: *mut BnCtx|
         -> c_int {
            match fixed.as_ref() {
                // SAFETY: every pointer is live per the enclosing contract, and the
                // prepared modulus is the group's own public field.
                Some(bar) => c_int::from(mod_mul_fixed_width(bar, dst, a, b)),
                // SAFETY: the method's own field multiplication, live per the enclosing contract.
                None => match (*meth).field_mul {
                    Some(f) => f(g, dst, a, b, c),
                    None => 0,
                },
            }
        };
        let field_sqr =
            |g: *const EcGroup, dst: *mut BigNum, a: *const BigNum, c: *mut BnCtx| -> c_int {
                match fixed.as_ref() {
                    // SAFETY: as in `field_mul` above.
                    Some(bar) => c_int::from(mod_mul_fixed_width(bar, dst, a, a)),
                    // SAFETY: the method's own field squaring, live per the enclosing contract.
                    None => match (*meth).field_sqr {
                        Some(f) => f(g, dst, a, c),
                        None => 0,
                    },
                }
            };

        let ok = {
            (*p).z_is_one != 0 /* r := 2p */
                && field_sqr(group, t3, (*p).x, ctx) != 0
                && BN_mod_sub_quick(t4, t3, (*group).a, (*group).field) != 0
                && field_sqr(group, t4, t4, ctx) != 0
                && field_mul(group, t5, (*p).x, (*group).b, ctx) != 0
                && BN_mod_lshift_quick(t5, t5, 3, (*group).field) != 0
                /* r->X coord output */
                && BN_mod_sub_quick((*r).x, t4, t5, (*group).field) != 0
                && BN_mod_add_quick(t1, t3, (*group).a, (*group).field) != 0
                && field_mul(group, t2, (*p).x, t1, ctx) != 0
                && BN_mod_add_quick(t2, (*group).b, t2, (*group).field) != 0
                /* r->Z coord output */
                && BN_mod_lshift_quick((*r).z, t2, 2, (*group).field) != 0
        };
        if !ok {
            return 0;
        }

        /* make sure lambda (r->Y here for storage) is not zero */
        loop {
            if BN_priv_rand_range_ex((*r).y, (*group).field, 0, ctx) == 0 {
                return 0;
            }
            if BN_is_zero((*r).y) == 0 {
                break;
            }
        }

        /* make sure lambda (s->Z here for storage) is not zero */
        loop {
            if BN_priv_rand_range_ex((*s).z, (*group).field, 0, ctx) == 0 {
                return 0;
            }
            if BN_is_zero((*s).z) == 0 {
                break;
            }
        }

        /* if field_encode defined convert between representations */
        if let Some(field_encode) = (*meth).field_encode {
            if field_encode(group, (*r).y, (*r).y, ctx) == 0
                || field_encode(group, (*s).z, (*s).z, ctx) == 0
            {
                return 0;
            }
        }

        /* blind r and s independently */
        if field_mul(group, (*r).z, (*r).z, (*r).y, ctx) == 0
            || field_mul(group, (*r).x, (*r).x, (*r).y, ctx) == 0
            || field_mul(group, (*s).x, (*p).x, (*s).z, ctx) == 0
        /* s := p */
        {
            return 0;
        }

        (*r).z_is_one = 0;
        (*s).z_is_one = 0;

        1
    }
}

/// `int ossl_ec_GFp_simple_ladder_step(const EC_GROUP *group, EC_POINT *r, EC_POINT *s,
/// EC_POINT *p, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:1560-1623`.
///
/// The six modular additions are the authority's fixed-top
/// `bn_mod_add_fixed_top`, modelled by [`mod_add_reduced_ct`]. The crate's
/// `BN_mod_add_quick` is the general `BN_uadd` + `limbs::cmp` + conditional
/// `BN_usub` sequence instead, so using it here would branch on the magnitude of
/// a sum derived from the scalar six times per bit (measured: ctgrind on a
/// tainted P-384 scalar reports `BN_mod_add_quick`/`limbs::cmp`/`BN_usub`
/// contexts). Every addend is already reduced, which is the fixed helper's
/// arithmetic precondition. The other `_quick` operations are the authority's
/// own value-dependent forms and are preserved.
///
/// # Safety
///
/// `group` is live; `r`, `s`, `p` are live points; `ctx` is a live context.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_ladder_step(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        BN_CTX_start(ctx);
        let t0 = BN_CTX_get(ctx);
        let t1 = BN_CTX_get(ctx);
        let t2 = BN_CTX_get(ctx);
        let t3 = BN_CTX_get(ctx);
        let t4 = BN_CTX_get(ctx);
        let t5 = BN_CTX_get(ctx);
        let t6 = BN_CTX_get(ctx);

        let meth = (*group).meth;
        let field_mul = (*meth).field_mul;
        let field_sqr = (*meth).field_sqr;

        'err: {
            let (field_mul, field_sqr) = match (field_mul, field_sqr) {
                (Some(m), Some(s)) => (m, s),
                _ => break 'err,
            };

            // The authority's ladder step calls `BN_mod_add_quick`, whose
            // fixed-top body masks the conditional subtraction at the modulus'
            // public width. The crate's `BN_mod_add_quick` is the general
            // `BN_uadd` + `limbs::cmp` + conditional `BN_usub` sequence, which
            // branches on the magnitude of a sum derived from the scalar. These
            // six adds run six times per scalar bit, so they take the fixed
            // masked form directly: every addend is already reduced in
            // `[0, group->field)` (a field-product or a prior ladder output),
            // which is `mod_add_reduced_ct`'s precondition. The plain-field
            // P-256 path does not reach this step; P-384/P-521 and the
            // Montgomery method (all non-P-256 named curves here) do.
            if t6.is_null()
                || field_mul(group, t6, (*r).x, (*s).x, ctx) == 0
                || field_mul(group, t0, (*r).z, (*s).z, ctx) == 0
                || field_mul(group, t4, (*r).x, (*s).z, ctx) == 0
                || field_mul(group, t3, (*r).z, (*s).x, ctx) == 0
                || field_mul(group, t5, (*group).a, t0, ctx) == 0
                || !mod_add_reduced_ct_fixed(t5, t6, t5, (*group).field)
                || !mod_add_reduced_ct_fixed(t6, t3, t4, (*group).field)
                || field_mul(group, t5, t6, t5, ctx) == 0
                || field_sqr(group, t0, t0, ctx) == 0
                || !mod_lshift_quick_fixed(t2, (*group).b, 2, (*group).field)
                || field_mul(group, t0, t2, t0, ctx) == 0
                || !mod_lshift1_quick_fixed(t5, t5, (*group).field)
                || !mod_sub_reduced_ct_fixed(t3, t4, t3, (*group).field)
                /* s->Z coord output */
                || field_sqr(group, (*s).z, t3, ctx) == 0
                || field_mul(group, t4, (*s).z, (*p).x, ctx) == 0
                || !mod_add_reduced_ct_fixed(t0, t0, t5, (*group).field)
                /* s->X coord output */
                || !mod_sub_reduced_ct_fixed((*s).x, t0, t4, (*group).field)
                || field_sqr(group, t4, (*r).x, ctx) == 0
                || field_sqr(group, t5, (*r).z, ctx) == 0
                || field_mul(group, t6, t5, (*group).a, ctx) == 0
                || !mod_add_reduced_ct_fixed(t1, (*r).x, (*r).z, (*group).field)
                || field_sqr(group, t1, t1, ctx) == 0
                || !mod_sub_reduced_ct_fixed(t1, t1, t4, (*group).field)
                || !mod_sub_reduced_ct_fixed(t1, t1, t5, (*group).field)
                || !mod_sub_reduced_ct_fixed(t3, t4, t6, (*group).field)
                || field_sqr(group, t3, t3, ctx) == 0
                || field_mul(group, t0, t5, t1, ctx) == 0
                || field_mul(group, t0, t2, t0, ctx) == 0
                /* r->X coord output */
                || !mod_sub_reduced_ct_fixed((*r).x, t3, t0, (*group).field)
                || !mod_add_reduced_ct_fixed(t3, t4, t6, (*group).field)
                || field_sqr(group, t4, t5, ctx) == 0
                || field_mul(group, t4, t4, t2, ctx) == 0
                || field_mul(group, t1, t1, t3, ctx) == 0
                || !mod_lshift1_quick_fixed(t1, t1, (*group).field)
                /* r->Z coord output */
                || !mod_add_reduced_ct_fixed((*r).z, t4, t1, (*group).field)
            {
                break 'err;
            }

            ret = 1;
        }

        BN_CTX_end(ctx);
    }
    ret
}

/// `dst = a * b mod group->field` in the Montgomery domain, stored at the
/// modulus' public width.
///
/// The product is [`mod_mul_montgomery_fixed_width`], which reads the operands'
/// limb counts; the ladder's operands are always exactly `width` limbs, so the
/// only length the helper observes is public geometry. `a` and `b` may alias
/// `out` (the step squares in place): both shared reads end before the store.
///
/// # Safety
///
/// `mont` is a live, immutable Montgomery context for `group->field`; `out`, `a`
/// and `b` are live `BIGNUM`s; `a` and `b` hold residues in `[0, group->field)`.
unsafe fn mont_mul_fixed_store(
    mont: *const MontCtx,
    out: *mut BigNum,
    a: *const BigNum,
    b: *const BigNum,
    width: usize,
) -> bool {
    // SAFETY: the caller's contract makes every pointer live and the contexts
    // distinct; the shared views end before `out` is borrowed.
    let product = unsafe {
        let ad = magnitude(as_ref(a));
        let bd = magnitude(as_ref(b));
        match mod_mul_montgomery_fixed_width(mont, ad, bd) {
            Some(v) => v,
            None => return false,
        }
    };
    // SAFETY: `out` is live per this function's `# Safety` section.
    store_consttime_fixed(unsafe { as_mut(out) }, product, false, width)
}

/// Zero-extend a point coordinate to the modulus' public width in place.
///
/// This is the one staging step between the authority's normalised
/// coordinates and the ladder's fixed-width state. It reads `src.get(i)` for
/// `i in 0..width`; a coordinate's trimmed `d.len()` is the residual length read
/// the plain workspace also records (`stage_fixed_width_exponent`). The write is
/// [`store_consttime_fixed`] at the public width, so every later read sees a
/// limb count that is geometry.
///
/// # Safety
///
/// `bn` is a live, uniquely-owned `BIGNUM` whose value is in `[0, group->field)`;
/// `width` is that modulus' limb count.
pub(crate) unsafe fn stage_coordinate_fixed(bn: *mut BigNum, width: usize) -> bool {
    // SAFETY: `bn` is live and uniquely owned per this function's contract; the
    // shared view ends before the store borrows it mutably.
    let fixed = unsafe {
        let src = magnitude(as_ref(bn));
        if src.len() > width {
            return false;
        }
        let Some(mut v) = crate::runtime::alloc::try_zeroed(width, 0u64) else {
            return false;
        };
        for (i, slot) in v.iter_mut().enumerate() {
            *slot = src.get(i).copied().unwrap_or(0);
        }
        v
    };
    // SAFETY: `bn` is live per this function's `# Safety` section.
    store_consttime_fixed(unsafe { as_mut(bn) }, fixed, false, width)
}

/// Stage the X and Z coordinates of a ladder point at the modulus' public width.
///
/// The ladder step reads and writes only X and Z; `Y` is not part of the
/// Montgomery ladder's state (`ladder_post` recomputes `r->Y`), so it is left
/// alone here and in [`crate::ec::mult`]'s fixed conditional swap.
///
/// # Safety
///
/// `p` is a live point whose X/Z coordinates are live in `[0, group->field)`.
pub(crate) unsafe fn stage_point_xz_fixed(p: *mut EcPoint, width: usize) -> bool {
    // SAFETY: the enclosing function's `# Safety` section covers the two slots.
    unsafe { stage_coordinate_fixed((*p).x, width) && stage_coordinate_fixed((*p).z, width) }
}

/// `int ossl_ec_GFp_simple_ladder_step` for a Montgomery-encoded field, run over
/// fixed-width state.
///
/// The authority's dataflow at `crypto/ec/ecp_smpl.c:1560-1623` is reproduced
/// step for step: the same thirteen multiplications, seven squarings, six modular
/// additions, six modular subtractions and three shifts over the same operand
/// pairs. The difference is storage and reduction: the products go through
/// [`mod_mul_montgomery_fixed_width`] (the same Montgomery domain
/// `ossl_ec_GFp_mont_field_mul` uses, including the admitted Solinas/Mersenne
/// kernels), the additions and subtractions through
/// [`mod_add_reduced_ct_fixed`]/[`mod_sub_reduced_ct_fixed`], and the shifts
/// through [`mod_lshift_quick_fixed`]/[`mod_lshift1_quick_fixed`]. Every result
/// is stored with [`store_consttime_fixed`] at `group->field.d.len()` limbs, so
/// no operand the next operation reads has a secret-derived length.
///
/// `r` and `s` must already have been staged by [`stage_point_xz_fixed`]; the
/// output coordinates remain at that width and are normalised at `ladder_post`.
///
/// # Safety
///
/// `group` is live with a live `field`, `a`, `b` and a `MontCtx` in
/// `field_data1`; `r` and `s` are distinct live points whose X/Z magnitudes are
/// exactly `group->field.d.len()` limbs and in `[0, group->field)`; `p` is a live
/// point whose X is in `[0, group->field)`; `ctx` is a live context.
#[allow(non_snake_case)] // named after the authority's step it mirrors
pub(crate) unsafe extern "C" fn ossl_ec_GFp_mont_ladder_step(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let field = (*group).field;
        let n = (*field).d.len();
        if n == 0 {
            return 0;
        }
        let Some(mont) = crate::ec::mont::mont_field_data(&*group) else {
            return 0;
        };
        let mont = mont.cast_const();

        BN_CTX_start(ctx);
        let t0 = BN_CTX_get(ctx);
        let t1 = BN_CTX_get(ctx);
        let t2 = BN_CTX_get(ctx);
        let t3 = BN_CTX_get(ctx);
        let t4 = BN_CTX_get(ctx);
        let t5 = BN_CTX_get(ctx);
        let t6 = BN_CTX_get(ctx);

        'err: {
            if t6.is_null()
                || !mont_mul_fixed_store(mont, t6, (*r).x, (*s).x, n)
                || !mont_mul_fixed_store(mont, t0, (*r).z, (*s).z, n)
                || !mont_mul_fixed_store(mont, t4, (*r).x, (*s).z, n)
                || !mont_mul_fixed_store(mont, t3, (*r).z, (*s).x, n)
                || !mont_mul_fixed_store(mont, t5, (*group).a, t0, n)
                || !mod_add_reduced_ct_fixed(t5, t6, t5, field)
                || !mod_add_reduced_ct_fixed(t6, t3, t4, field)
                || !mont_mul_fixed_store(mont, t5, t6, t5, n)
                || !mont_mul_fixed_store(mont, t0, t0, t0, n)
                || !mod_lshift_quick_fixed(t2, (*group).b, 2, field)
                || !mont_mul_fixed_store(mont, t0, t2, t0, n)
                || !mod_lshift1_quick_fixed(t5, t5, field)
                || !mod_sub_reduced_ct_fixed(t3, t4, t3, field)
                /* s->Z coord output */
                || !mont_mul_fixed_store(mont, (*s).z, t3, t3, n)
                || !mont_mul_fixed_store(mont, t4, (*s).z, (*p).x, n)
                || !mod_add_reduced_ct_fixed(t0, t0, t5, field)
                /* s->X coord output */
                || !mod_sub_reduced_ct_fixed((*s).x, t0, t4, field)
                || !mont_mul_fixed_store(mont, t4, (*r).x, (*r).x, n)
                || !mont_mul_fixed_store(mont, t5, (*r).z, (*r).z, n)
                || !mont_mul_fixed_store(mont, t6, t5, (*group).a, n)
                || !mod_add_reduced_ct_fixed(t1, (*r).x, (*r).z, field)
                || !mont_mul_fixed_store(mont, t1, t1, t1, n)
                || !mod_sub_reduced_ct_fixed(t1, t1, t4, field)
                || !mod_sub_reduced_ct_fixed(t1, t1, t5, field)
                || !mod_sub_reduced_ct_fixed(t3, t4, t6, field)
                || !mont_mul_fixed_store(mont, t3, t3, t3, n)
                || !mont_mul_fixed_store(mont, t0, t5, t1, n)
                || !mont_mul_fixed_store(mont, t0, t2, t0, n)
                /* r->X coord output */
                || !mod_sub_reduced_ct_fixed((*r).x, t3, t0, field)
                || !mod_add_reduced_ct_fixed(t3, t4, t6, field)
                || !mont_mul_fixed_store(mont, t4, t5, t5, n)
                || !mont_mul_fixed_store(mont, t4, t4, t2, n)
                || !mont_mul_fixed_store(mont, t1, t1, t3, n)
                || !mod_lshift1_quick_fixed(t1, t1, field)
                /* r->Z coord output */
                || !mod_add_reduced_ct_fixed((*r).z, t4, t1, field)
            {
                break 'err;
            }

            ret = 1;
        }

        BN_CTX_end(ctx);
    }
    ret
}

/// Whether this method's field columns operate on **plain** residues.
///
/// The fixed-width workspace in [`crate::ec::field`] performs plain modular
/// arithmetic, so it may serve a ladder step only when the method's field
/// multiplication and squaring are the plain `EC_GFp_simple` pair and the method
/// has no field encoding. The Montgomery method (`ecp_mont.c`) also installs
/// `ossl_ec_GFp_simple_ladder_step`, but its coordinates and its `group->a`/`b`
/// are Montgomery-encoded; serving that method from the plain workspace would
/// compute over the wrong domain. The encoding columns are therefore part of the
/// predicate, not an afterthought.
///
/// `meth` is a live method table, borrowed for the call.
pub(crate) fn ec_method_field_is_plain(meth: &EcMethod) -> bool {
    let plain_mul = meth
        .field_mul
        .is_some_and(|f| core::ptr::fn_addr_eq(f, ossl_ec_GFp_simple_field_mul as EcFieldMulFn));
    let plain_sqr = meth
        .field_sqr
        .is_some_and(|f| core::ptr::fn_addr_eq(f, ossl_ec_GFp_simple_field_sqr as EcFieldSqrFn));
    plain_mul
        && plain_sqr
        && meth.field_encode.is_none()
        && meth.field_decode.is_none()
        && meth.field_set_to_one.is_none()
}

/// Whether `group` is one of the admitted P-384/P-521 Montgomery groups whose
/// coordinates the fixed-width ladder keeps at the field's public limb count.
///
/// This is the single predicate shared by the fixed-width `ladder_post`, its
/// affine export and the ECDH staging path; keying on the method's `field_mul`
/// function address plus the curve admission prevents a foreign method or a
/// modified generator from selecting the fixed-width dataflow.
pub(crate) fn group_is_admitted_mont(group: &EcGroup) -> bool {
    if group.meth.is_null() {
        return false;
    }
    // SAFETY: `group.meth` is the live method table the group borrows.
    let mont_mul = unsafe {
        (*group.meth).field_mul.is_some_and(|f| {
            core::ptr::fn_addr_eq(
                f,
                crate::ec::mont::ossl_ec_GFp_mont_field_mul as EcFieldMulFn,
            )
        })
    };
    mont_mul
        && (crate::ec::p384::admits(group)
            || crate::ec::p521::admits(group)
            || crate::ec::sm2::admits(group))
}

/// The same ladder step as [`ossl_ec_GFp_simple_ladder_step`], with every field
/// operation served from one fixed-width workspace instead of allocating a
/// `BIGNUM` magnitude per call (T29).
///
/// The authority's dataflow at `crypto/ec/ecp_smpl.c:1560-1623` is reproduced
/// step for step: the same thirteen multiplications, seven squarings, six modular
/// additions, six modular subtractions and three shifts, over the same operand
/// pairs. Only the storage differs — `t0`..`t6` and the four coordinates the step
/// reads and writes are `n`-limb slots of [`ScalarLadderWorkspace`], and the four
/// coordinate outputs are written back into the point objects at the end.
///
/// `p` is not a parameter here: its `X` is loop invariant and was staged into the
/// workspace when the scalar multiplication created it.
///
/// # Safety
///
/// `group` is live with a live `field`, `a` and `b`; `r` and `s` are distinct
/// live points whose coordinates are live `BIGNUM`s. `ws` was built from this
/// same group's modulus and must still have that width. Each coordinate value is
/// in `[0, group->field)` and therefore at most `ws.width()` limbs.
#[allow(non_snake_case)] // named after the authority's step it mirrors
pub(crate) unsafe fn ossl_ec_GFp_simple_ladder_step_workspace(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    ws: &mut ScalarLadderWorkspace,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for the
    // group and point dereferences; `r` and `s` are distinct objects, so their
    // coordinate borrows cannot overlap.
    unsafe {
        let md: &[limbs::Limb] = &(*(*group).field).d;
        let n = ws.width();
        // Public geometry: the workspace was built at this modulus' width.
        if md.len() != n {
            return 0;
        }

        let ScalarLadderWorkspace { scratch, slots } = ws;
        let LadderSlots {
            rx,
            rz,
            sx,
            sz,
            px,
            ca,
            cb,
            t0,
            t1,
            t2,
            t3,
            t4,
            t5,
            t6,
        } = slots;

        // Each staged coordinate must fit the public width; a wider one is outside
        // the plain-field contract and is refused rather than truncated.
        if (*(*r).x).d.len() > n
            || (*(*r).z).d.len() > n
            || (*(*s).x).d.len() > n
            || (*(*s).z).d.len() > n
        {
            return 0;
        }
        copy_fixed(rx, &(*(*r).x).d);
        copy_fixed(rz, &(*(*r).z).d);
        copy_fixed(sx, &(*(*s).x).d);
        copy_fixed(sz, &(*(*s).z).d);

        scratch.mul(t6, rx, sx, md);
        scratch.mul(t0, rz, sz, md);
        scratch.mul(t4, rx, sz, md);
        scratch.mul(t3, rz, sx, md);
        scratch.mul(t5, ca, t0, md);
        scratch.add_assign(t5, t6, md);
        scratch.add(t6, t3, t4, md);
        scratch.mul_assign(t5, t6, md);
        scratch.sqr_assign(t0, md);
        scratch.shift_left(t2, cb, 2, md);
        scratch.mul_assign(t0, t2, md);
        scratch.double(t5, md);
        scratch.sub_rev_assign(t3, t4, md);
        scratch.sqr(sz, t3, md);
        scratch.mul(t4, sz, px, md);
        scratch.add_assign(t0, t5, md);
        scratch.sub(sx, t0, t4, md);
        scratch.sqr(t4, rx, md);
        scratch.sqr(t5, rz, md);
        scratch.mul(t6, t5, ca, md);
        scratch.add(t1, rx, rz, md);
        scratch.sqr_assign(t1, md);
        scratch.sub_assign(t1, t4, md);
        scratch.sub_assign(t1, t5, md);
        scratch.sub(t3, t4, t6, md);
        scratch.sqr_assign(t3, md);
        scratch.mul(t0, t5, t1, md);
        scratch.mul_assign(t0, t2, md);
        scratch.sub(rx, t3, t0, md);
        scratch.add(t3, t4, t6, md);
        scratch.sqr(t4, t5, md);
        scratch.mul_assign(t4, t2, md);
        scratch.mul_assign(t1, t3, md);
        scratch.double(t1, md);
        scratch.add(rz, t4, t1, md);

        if !store_coordinate(&mut *(*r).x, rx)
            || !store_coordinate(&mut *(*r).z, rz)
            || !store_coordinate(&mut *(*s).x, sx)
            || !store_coordinate(&mut *(*s).z, sz)
        {
            return 0;
        }

        1
    }
}

/// **Declassification boundary:** write a fixed-width slot's value into a
/// coordinate's magnitude, producing the exported `BIGNUM` representation.
///
/// This is the one place `ossl_ec_GFp_simple` converts a field value from the
/// fixed-width representation the arithmetic holds — the engine's
/// [`Canonical4`]/`SecretLimbs4`, or the generic workspace's `n`-limb slot — into
/// a `BIGNUM`, whose magnitude is a `Vec<Limb>` with **no trailing zero limbs**.
/// That representation carries the value's limb count in `d.len()`, so the
/// conversion necessarily *encodes* the highest-nonzero-limb position: this is
/// the declassification, and the trim below is where it happens.
///
/// The trim is [`limbs::normalise_branchless`], not the loop, so the encoded
/// length involves **no conditional jump on a limb** (PFP-20). The only thing
/// the conversion reveals is the represented length, and its distribution for a
/// value uniform in `[0, p)` is negligible:
///
/// * `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`, so `2^192 <= p < 2^256`.
/// * `P(top limb zero)   = P(v < 2^192) = 2^192 / p ~= 2^-64(1 + 2^-32)`
///   `~= 5.42e-20`.
/// * `P(top two zero)    = 2^128 / p ~= 2^-128 ~= 2.94e-39`.
/// * `P(top three zero)  = 2^64 / p  ~= 2^-192 ~= 1.59e-58`.
/// * `P(all four zero)   = 1 / p     ~= 2^-256`.
///
/// The length `L` is a deterministic function of the value, so the information
/// it reveals is `H(L)`. With `q = P(L != 4) = 2^192/p ~= 5.42e-20`,
/// `H(L) = -q log2(q) - (1-q) log2(1-q) ~= q(64 + log2 1/(1+2^-32)) + q/ln 2
/// ~= 5.42e-20 * 64.69 ~= 3.5e-18 bits ~= 2^-58 bits`: an observer of the length
/// learns essentially nothing except in the `2^-64` event that the value fell
/// below `2^192`. For the final affine `x` that ECDSA exports, `r = x mod q` is
/// public output, so its length is legitimately public; the intermediate
/// projective coordinates never leave the process, and with the branch removed
/// there is no timing channel from the length either.
///
/// The value is written into `[0, src.len())` — the whole public width — before
/// the trim, so no limb of the previous value survives in the live region. A
/// coordinate whose capacity is still too small takes `reserve_cleansed`'s
/// separate fallible allocation, which cleanses the old block before releasing
/// it; a refusal leaves the coordinate unchanged and answers `false`.
///
/// The destination is an exclusive borrow, so no raw adoption happens here.
pub(crate) fn store_coordinate(dst: &mut BigNum, src: &[limbs::Limb]) -> bool {
    store_coordinate_owned(dst, src)
}

/// The body of [`store_coordinate`] over an exclusive borrow.
///
/// The write expressed as a safe operation on a `&mut BigNum`; an internal
/// caller that already owns the destination does not need an `unsafe` block. The
/// value-derived length and the branchless trim are identical.
#[cfg_attr(test, track_caller)]
pub(crate) fn store_coordinate_owned(bn: &mut BigNum, src: &[limbs::Limb]) -> bool {
    if bn.d.capacity() < src.len() && !limbs::reserve_cleansed(&mut bn.d, src.len()) {
        return false;
    }
    bn.d.clear();
    bn.d.extend_from_slice(src);
    // PFP-20: branchless, so the highest-nonzero-limb position never reaches a
    // conditional jump; the result is byte-identical to the loop trim.
    limbs::normalise_branchless(&mut bn.d);
    bn.neg = 0;
    // A ladder coordinate carries `BN_FLG_CONSTTIME`; its own write-back is a
    // normalising store, so name the caller for the implicit-flow tripwire.
    #[cfg(test)]
    if bn.flags & (crate::bn::bignum::BN_FLG_SECURE | crate::bn::bignum::BN_FLG_CONSTTIME) != 0 {
        crate::bn::implicit_flow::probe::record(
            core::panic::Location::caller(),
            bn.d.len() != src.len(),
        );
    }
    true
}

/// The P-256 engine's typed entry to the declassification boundary.
///
/// Takes the engine's own fixed-width [`Canonical4`] rather than a raw slice, so
/// a still-secret engine value cannot be normalised anywhere but at the boundary
/// documented on [`store_coordinate`]. The engine computes every coordinate at a
/// fixed four-limb width and cleanses that storage on drop; only here does the
/// value acquire the exported `BIGNUM` representation, with its observer-visible
/// length.
///
/// The destination is an exclusive borrow; the source is a live engine value read only.
pub(crate) fn declassify_coordinate(dst: &mut BigNum, src: &Canonical4) -> bool {
    store_coordinate_owned(dst, src.as_limbs())
}

/// Store `src` at its own (public) width **without** trimming leading zero
/// limbs, and without installing a value-derived `Vec::len`.
///
/// This is the fixed-width publication used for the signature components `r`
/// and `s`. The engine produces each at a fixed four-limb width; writing all
/// four limbs makes the installed length the public constant `4` rather than the
/// position of the value's highest non-zero limb. A caller therefore cannot
/// observe the pending output's top-limb position between this write and the
/// ABI return, which is the MECH-01 length this was introduced to remove.
///
/// The value is still written into `[0, src.len())` first, so no limb of a
/// previous value survives in the live region, and `bn.neg` is cleared. A value
/// with leading zero limbs is the same magnitude the normalised form has; since
/// the public arithmetic and encoders compare the value (see
/// `AGENTS.md` §17 and `LEAKAGE-MODEL.md` §5.4), the representation is
/// observationally invisible through them.
///
/// The destination is an exclusive borrow, so no raw adoption happens here.
pub(crate) fn store_coordinate_fixed(dst: &mut BigNum, src: &[limbs::Limb]) -> bool {
    store_coordinate_fixed_owned(dst, src)
}

/// The body of [`store_coordinate_fixed`] over an exclusive borrow.
///
/// The installed length is the public `src.len()` and no limb is inspected, so
/// this keeps the fixed-width publication while letting an internal owner write
/// without re-adopting a raw pointer.
pub(crate) fn store_coordinate_fixed_owned(bn: &mut BigNum, src: &[limbs::Limb]) -> bool {
    if bn.d.capacity() < src.len() && !limbs::reserve_cleansed(&mut bn.d, src.len()) {
        return false;
    }
    bn.d.clear();
    // Capacity is at least `src.len()` here, so this cannot allocate. No limb is
    // inspected: the installed length is the public `src.len()`.
    bn.d.extend_from_slice(src);
    bn.neg = 0;
    true
}

/// The fixed-width counterpart of [`declassify_coordinate`]: keep the engine's
/// four-limb width on the published value instead of trimming it.
///
/// The destination is an exclusive borrow; the source is a live engine value read only.
pub(crate) fn declassify_coordinate_fixed(dst: &mut BigNum, src: &Canonical4) -> bool {
    store_coordinate_fixed(dst, src.as_limbs())
}

/// The fixed-width declassification over an exclusive borrow.
///
/// Same boundary as [`declassify_coordinate_fixed`], but the destination is an
/// owner the caller already holds, so no raw pointer is adopted here.
pub(crate) fn declassify_coordinate_fixed_owned(dst: &mut BigNum, src: &Canonical4) -> bool {
    store_coordinate_fixed_owned(dst, src.as_limbs())
}

/// Decode a fixed-width Montgomery coordinate to its plain value, keeping the
/// modulus' public limb count.
///
/// `mont_mul(a, 1)` is `a * R^-1`, the same conversion [`BN_from_montgomery`]
/// performs, but [`mod_mul_montgomery_fixed_width`] leaves the result at the
/// public width. Both operands have public lengths here: `a` is the ladder's
/// fixed-width state and the one is a single limb.
///
/// # Safety
///
/// `mont` is a live, immutable Montgomery context for `group->field`; `out` and
/// `a` are live `BIGNUM`s; `a` holds a residue in `[0, group->field)`.
unsafe fn mont_decode_fixed_store(
    mont: *const MontCtx,
    out: *mut BigNum,
    a: *const BigNum,
    width: usize,
) -> bool {
    // SAFETY: the caller's contract makes every pointer live; the shared read
    // ends before `out` is borrowed.
    let plain = unsafe {
        let ad = magnitude(as_ref(a));
        match mod_mul_montgomery_fixed_width(mont, ad, &[1u64]) {
            Some(v) => v,
            None => return false,
        }
    };
    // SAFETY: `out` is live per this function's `# Safety` section.
    store_consttime_fixed(unsafe { as_mut(out) }, plain, false, width)
}

/// Decode an affine coordinate into the caller's `BIGNUM`, keeping the field's
/// public limb width for an admitted fixed-width group.
///
/// The authority's `field_decode` normalises its output, encoding the position
/// of the value's highest non-zero limb in `d.len()`. For the ECDH shared `x`
/// that length is secret, so an admitted group keeps the value at the public
/// width until the fixed-width export consumes it; the ECDSA component `r` is
/// canonicalised at `BN_nnmod` instead. Every other group keeps the authority's
/// normalising decode. The decoded value is identical either way.
///
/// # Safety
///
/// `group` is live with a live `field`; `dst` and `src` are live `BIGNUM`s; `src`
/// holds a residue in `[0, group->field)`; `ctx` is null or live.
unsafe fn decode_affine_coordinate(
    group: *const EcGroup,
    dst: *mut BigNum,
    src: *const BigNum,
    ctx: *mut BnCtx,
) -> bool {
    // SAFETY: the caller's contract makes `group` live.
    if group_is_admitted_mont(unsafe { &*group }) {
        // SAFETY: as above, plus the group's live `field`.
        let width = unsafe { (*(*group).field).d.len() };
        if width == 0 {
            return false;
        }
        // SAFETY: as above.
        let Some(mont) = crate::ec::mont::mont_field_data(unsafe { &*group }) else {
            return false;
        };
        // SAFETY: the caller's contract makes `mont`, `dst` and `src` live.
        return unsafe { mont_decode_fixed_store(mont.cast_const(), dst, src, width) };
    }
    // SAFETY: the caller's contract makes every pointer live.
    let meth = unsafe { (*group).meth };
    // SAFETY: as above; `field_decode` is the live method column.
    unsafe { (*meth).field_decode }.is_some_and(|f| unsafe { f(group, dst, src, ctx) } != 0)
}

/// Encode a fixed-width plain coordinate into the Montgomery domain, keeping the
/// modulus' public limb count.
///
/// The input is already at the public width, so the zero-extension inside
/// [`to_montgomery_fixed_width`] never reads a secret-derived length.
///
/// # Safety
///
/// `mont` is a live, immutable Montgomery context for `group->field`; `out` and
/// `a` are live `BIGNUM`s; `a` holds a residue in `[0, group->field)`.
unsafe fn mont_encode_fixed_store(
    mont: *const MontCtx,
    out: *mut BigNum,
    a: *const BigNum,
    width: usize,
) -> bool {
    // SAFETY: the caller's contract makes every pointer live; the shared read
    // ends before `out` is borrowed.
    let encoded = unsafe {
        let ad = magnitude(as_ref(a));
        match to_montgomery_fixed_width(mont, ad) {
            Some(v) => v,
            None => return false,
        }
    };
    // SAFETY: `out` is live per this function's `# Safety` section.
    store_consttime_fixed(unsafe { as_mut(out) }, encoded, false, width)
}

/// The final affine-coordinate multiply, published at the modulus' public limb
/// width rather than in the normalised form.
///
/// Every operand is at the modulus' public width, so no copy length is
/// secret-derived, and [`store_consttime_fixed`] installs all `width` limbs
/// without inspecting the value. The published `EC_POINT` coordinate is the same
/// magnitude as the authority's normalised form; only the padding differs, and
/// the public encoders and the affine export read the value, not the padding.
/// Canonicalising the public ECDSA component `r = x mod n` happens at `BN_nnmod`
/// in the signing path; the ECDH shared `x` stays at field width until the
/// fixed-width export consumes it. This removes the last value-dependent trim
/// from `ladder_post`.
///
/// # Safety
///
/// `mont` is a live, immutable Montgomery context for `group->field`; `out`, `a`
/// and `b` are live `BIGNUM`s; `a` and `b` hold residues in `[0, group->field)`.
unsafe fn mont_mul_publish(
    mont: *const MontCtx,
    out: *mut BigNum,
    a: *const BigNum,
    b: *const BigNum,
    width: usize,
) -> bool {
    // SAFETY: the caller's contract makes every pointer live; the shared reads
    // end before `out` is borrowed.
    let product = unsafe {
        let ad = magnitude(as_ref(a));
        let bd = magnitude(as_ref(b));
        match mod_mul_montgomery_fixed_width(mont, ad, bd) {
            Some(v) => v,
            None => return false,
        }
    };
    // SAFETY: `out` is live per this function's `# Safety` section.
    store_consttime_fixed(unsafe { as_mut(out) }, product, false, width)
}

/// `int ossl_ec_GFp_simple_ladder_post` for an admitted Montgomery field, run
/// over fixed-width state.
///
/// The authority's dataflow at `crypto/ec/ecp_smpl.c:1648-1720` is reproduced
/// step for step, including the inverse's `decode`/`invert`/`encode` sequence.
/// The difference is storage: every multiply and square goes through
/// [`mod_mul_montgomery_fixed_width`], every add/sub through
/// [`mod_add_reduced_ct_fixed`]/[`mod_sub_reduced_ct_fixed`], the two shifts
/// through [`mod_lshift1_quick_fixed`], and the inverse is published by
/// [`ossl_ec_GFp_mont_field_inv_fixed`] at the public width. The two final
/// products are normalised in [`mont_mul_publish`], which is this function's
/// only value-dependent trim and the point where `EC_POINT`'s canonical
/// representation is restored.
///
/// Only the admitted P-384/P-521 Montgomery groups reach here; every other
/// method keeps the authority's normalising body.
///
/// # Safety
///
/// `group` is a live admitted group; `r`, `s`, `p` are live points whose X/Z
/// magnitudes are at `group->field.d.len()` limbs and in `[0, group->field)`;
/// `p`'s X is at that width; `ctx` is a live context.
#[allow(non_snake_case)] // named after the authority's post it mirrors
pub(crate) unsafe extern "C" fn ossl_ec_GFp_mont_ladder_post(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        if BN_is_zero((*r).z) != 0 {
            return EC_POINT_set_to_infinity(group, r);
        }

        if BN_is_zero((*s).z) != 0 {
            if EC_POINT_copy(r, p) == 0 || EC_POINT_invert(group, r, ctx) == 0 {
                return 0;
            }
            return 1;
        }

        let field = (*group).field;
        let n = (*field).d.len();
        if n == 0 {
            return 0;
        }
        let Some(mont) = crate::ec::mont::mont_field_data(&*group) else {
            return 0;
        };
        let mont = mont.cast_const();

        BN_CTX_start(ctx);
        let t0 = BN_CTX_get(ctx);
        let t1 = BN_CTX_get(ctx);
        let t2 = BN_CTX_get(ctx);
        let t3 = BN_CTX_get(ctx);
        let t4 = BN_CTX_get(ctx);
        let t5 = BN_CTX_get(ctx);
        let t6 = BN_CTX_get(ctx);

        'err: {
            if t6.is_null()
                || !mod_lshift1_quick_fixed(t4, (*p).y, field)
                || !mont_mul_fixed_store(mont, t6, (*r).x, t4, n)
                || !mont_mul_fixed_store(mont, t6, (*s).z, t6, n)
                || !mont_mul_fixed_store(mont, t5, (*r).z, t6, n)
                || !mod_lshift1_quick_fixed(t1, (*group).b, field)
                || !mont_mul_fixed_store(mont, t1, (*s).z, t1, n)
                || !mont_mul_fixed_store(mont, t3, (*r).z, (*r).z, n)
                || !mont_mul_fixed_store(mont, t2, t3, t1, n)
                || !mont_mul_fixed_store(mont, t6, (*r).z, (*group).a, n)
                || !mont_mul_fixed_store(mont, t1, (*p).x, (*r).x, n)
                || !mod_add_reduced_ct_fixed(t1, t1, t6, field)
                || !mont_mul_fixed_store(mont, t1, (*s).z, t1, n)
                || !mont_mul_fixed_store(mont, t0, (*p).x, (*r).z, n)
                || !mod_add_reduced_ct_fixed(t6, (*r).x, t0, field)
                || !mont_mul_fixed_store(mont, t6, t6, t1, n)
                || !mod_add_reduced_ct_fixed(t6, t6, t2, field)
                || !mod_sub_reduced_ct_fixed(t0, t0, (*r).x, field)
                || !mont_mul_fixed_store(mont, t0, t0, t0, n)
                || !mont_mul_fixed_store(mont, t0, t0, (*s).x, n)
                || !mod_sub_reduced_ct_fixed(t0, t6, t0, field)
                || !mont_mul_fixed_store(mont, t1, (*s).z, t4, n)
                || !mont_mul_fixed_store(mont, t1, t3, t1, n)
                || !mont_decode_fixed_store(mont, t1, t1, n)
                || crate::ec::mont::ossl_ec_GFp_mont_field_inv_fixed(group, t1, t1, ctx) == 0
                || !mont_encode_fixed_store(mont, t1, t1, n)
                || !mont_mul_publish(mont, (*r).x, t5, t1, n)
                || !mont_mul_publish(mont, (*r).y, t0, t1, n)
            {
                break 'err;
            }

            let meth = (*group).meth;
            if (*meth).field_set_to_one.is_some() {
                if (*meth)
                    .field_set_to_one
                    .map_or(1, |f| f(group, (*r).z, ctx))
                    == 0
                {
                    break 'err;
                }
            } else if BN_set_word((*r).z, 1) == 0 {
                break 'err;
            }

            (*r).z_is_one = 1;
            ret = 1;
        }

        BN_CTX_end(ctx);
    }
    ret
}

/// `int ossl_ec_GFp_simple_ladder_post(const EC_GROUP *group, EC_POINT *r, EC_POINT *s,
/// EC_POINT *p, BN_CTX *ctx)` — `crypto/ec/ecp_smpl.c:1648-1720`.
///
/// The authority's three `BN_mod_add_quick` calls fold the ladder's secret
/// coordinates into the affine result. They take `mod_add_reduced_ct` here for
/// the reason given on the step: each addend is a field-product residue in
/// `[0, group->field)`, and the general quick add's magnitude compare and
/// conditional subtraction would follow the secret. The remaining `_quick`
/// shift/subtract calls are the authority's own value-dependent forms and are
/// left as such.
///
/// # Safety
///
/// `group` is live; `r`, `s`, `p` are live points; `ctx` is a live context.
#[allow(non_snake_case)] // the authority's own symbol name; ABI-PROTOTYPE resolves it by this exact spelling
pub(crate) unsafe extern "C" fn ossl_ec_GFp_simple_ladder_post(
    group: *const EcGroup,
    r: *mut EcPoint,
    s: *mut EcPoint,
    p: *mut EcPoint,
    ctx: *mut BnCtx,
) -> c_int {
    let mut ret = 0;

    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        // The admitted P-384/P-521 Montgomery groups keep the ladder's coordinates
        // at the field's public limb count, and this post is where that state ends.
        // Its normalising body would trim every intermediate and let the next
        // multiply read a secret-derived length, so those groups take the
        // fixed-width dataflow instead; every other method keeps this body.
        if group_is_admitted_mont(&*group) {
            return ossl_ec_GFp_mont_ladder_post(group, r, s, p, ctx);
        }

        if BN_is_zero((*r).z) != 0 {
            return EC_POINT_set_to_infinity(group, r);
        }

        if BN_is_zero((*s).z) != 0 {
            if EC_POINT_copy(r, p) == 0 || EC_POINT_invert(group, r, ctx) == 0 {
                return 0;
            }
            return 1;
        }

        BN_CTX_start(ctx);
        let t0 = BN_CTX_get(ctx);
        let t1 = BN_CTX_get(ctx);
        let t2 = BN_CTX_get(ctx);
        let t3 = BN_CTX_get(ctx);
        let t4 = BN_CTX_get(ctx);
        let t5 = BN_CTX_get(ctx);
        let t6 = BN_CTX_get(ctx);

        let meth = (*group).meth;
        // The P-256 prime field takes the fixed-width product so the coordinates
        // this final step writes keep the modulus' public limb width. The field
        // inversion it calls is fixed internally for the same group (see
        // `ossl_ec_GFp_simple_field_inv`). Selection is on public geometry.
        let fixed = if ec_method_field_is_plain(&*meth)
            && (*(*group).field).d.as_slice() == FIELD_MODULUS.as_slice()
        {
            BarrettCtx::new(&(*(*group).field).d)
        } else {
            None
        };

        'err: {
            let field_inv = match (*meth).field_inv {
                Some(f) => f,
                None => break 'err,
            };
            let field_mul = |g: *const EcGroup,
                             dst: *mut BigNum,
                             a: *const BigNum,
                             b: *const BigNum,
                             c: *mut BnCtx|
             -> c_int {
                match fixed.as_ref() {
                    // SAFETY: every pointer is live per the enclosing contract, and
                    // the prepared modulus is the group's own public field.
                    Some(bar) => c_int::from(mod_mul_fixed_width(bar, dst, a, b)),
                    // SAFETY: the method's own field multiplication, live per the contract.
                    None => match (*meth).field_mul {
                        Some(f) => f(g, dst, a, b, c),
                        None => 0,
                    },
                }
            };
            let field_sqr =
                |g: *const EcGroup, dst: *mut BigNum, a: *const BigNum, c: *mut BnCtx| -> c_int {
                    match fixed.as_ref() {
                        // SAFETY: as in `field_mul` above.
                        Some(bar) => c_int::from(mod_mul_fixed_width(bar, dst, a, a)),
                        // SAFETY: the method's own field squaring, live per the contract.
                        None => match (*meth).field_sqr {
                            Some(f) => f(g, dst, a, c),
                            None => 0,
                        },
                    }
                };

            if t6.is_null()
                || !mod_lshift1_quick_fixed(t4, (*p).y, (*group).field)
                || field_mul(group, t6, (*r).x, t4, ctx) == 0
                || field_mul(group, t6, (*s).z, t6, ctx) == 0
                || field_mul(group, t5, (*r).z, t6, ctx) == 0
                || !mod_lshift1_quick_fixed(t1, (*group).b, (*group).field)
                || field_mul(group, t1, (*s).z, t1, ctx) == 0
                || field_sqr(group, t3, (*r).z, ctx) == 0
                || field_mul(group, t2, t3, t1, ctx) == 0
                || field_mul(group, t6, (*r).z, (*group).a, ctx) == 0
                || field_mul(group, t1, (*p).x, (*r).x, ctx) == 0
                || !mod_add_reduced_ct_fixed(t1, t1, t6, (*group).field)
                || field_mul(group, t1, (*s).z, t1, ctx) == 0
                || field_mul(group, t0, (*p).x, (*r).z, ctx) == 0
                || !mod_add_reduced_ct_fixed(t6, (*r).x, t0, (*group).field)
                || field_mul(group, t6, t6, t1, ctx) == 0
                || !mod_add_reduced_ct_fixed(t6, t6, t2, (*group).field)
                || !mod_sub_reduced_ct_fixed(t0, t0, (*r).x, (*group).field)
                || field_sqr(group, t0, t0, ctx) == 0
                || field_mul(group, t0, t0, (*s).x, ctx) == 0
                || !mod_sub_reduced_ct_fixed(t0, t6, t0, (*group).field)
                || field_mul(group, t1, (*s).z, t4, ctx) == 0
                || field_mul(group, t1, t3, t1, ctx) == 0
                || ((*meth).field_decode.is_some()
                    && (*meth).field_decode.map_or(1, |f| f(group, t1, t1, ctx)) == 0)
                || field_inv(group, t1, t1, ctx) == 0
                || ((*meth).field_encode.is_some()
                    && (*meth).field_encode.map_or(1, |f| f(group, t1, t1, ctx)) == 0)
                || field_mul(group, (*r).x, t5, t1, ctx) == 0
                || field_mul(group, (*r).y, t0, t1, ctx) == 0
            {
                break 'err;
            }

            if (*meth).field_set_to_one.is_some() {
                if (*meth)
                    .field_set_to_one
                    .map_or(1, |f| f(group, (*r).z, ctx))
                    == 0
                {
                    break 'err;
                }
            } else if BN_set_word((*r).z, 1) == 0 {
                break 'err;
            }

            (*r).z_is_one = 1;
            ret = 1;
        }

        BN_CTX_end(ctx);
    }
    ret
}

#[cfg(test)]
#[allow(clippy::expect_used)] // test-only failure assertions
mod tests {
    use super::*;
    use crate::bn::arith::BN_cmp;
    use crate::bn::bignum::{BN_free, BN_new, BN_set_word};
    use crate::bn::ctx::{BN_CTX_free, BN_CTX_new_ex};
    use crate::ec::curve::EC_GROUP_new_by_curve_name;
    use crate::ec::lib::{EC_GROUP_free, EC_POINT_free, EC_POINT_new};
    use crate::runtime::obj::{NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1};

    /// `ossl_ec_GFp_simple_point_set_affine_coordinates` passes an owned
    /// `BN_value_one` into `set_Jprojective`; that call must release it. Mutation:
    /// remove the `BN_free(one)` in that function; one live `BIGNUM` remains per
    /// key and the delta check below fails.
    #[test]
    fn setting_affine_coordinates_releases_the_owned_value_one() {
        use crate::ec::key::{EC_KEY_free, EC_KEY_new_by_curve_name};

        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object is created, used and released in this test.
        unsafe {
            // Warm up process-lifetime state so the measured delta is one key's
            // own objects.
            let warm = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!warm.is_null());
            EC_KEY_free(warm);

            let before = crate::bn::bignum::live_probe::count();
            let key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
            assert!(!key.is_null());
            EC_KEY_free(key);
            assert_eq!(
                crate::bn::bignum::live_probe::count(),
                before,
                "the owned BN_value_one must be released with the key's point"
            );
        }
    }

    /// The fixed-width publication installs the source's **public** width, not
    /// the position of its highest non-zero limb, and the value is unchanged.
    ///
    /// Mutation guarded: replacing `store_coordinate_fixed` with the trimming
    /// `store_coordinate` on the same four-limb source stores length 1 for the
    /// value 1 — exactly the MECH-01 pre-publication length this boundary exists
    /// to remove.
    #[test]
    fn fixed_width_publication_keeps_the_width_and_the_value() {
        use crate::bn::bignum::{BN_bn2binpad, BN_is_one, BN_is_zero, BN_num_bits};

        // SAFETY: `dst` is created and released here.
        unsafe {
            let dst = BN_new();
            assert!(!dst.is_null());
            assert!(store_coordinate_fixed_owned(&mut *dst, &[1, 0, 0, 0]));
            assert_eq!((*dst).d.len(), 4, "the public four-limb width is stored");
            assert_eq!(BN_is_one(dst), 1, "the value is still one");
            assert_eq!(BN_num_bits(dst), 1, "the bit length is still one");
            let mut buf = [0u8; 4];
            assert_eq!(BN_bn2binpad(dst, buf.as_mut_ptr(), 4), 4);
            assert_eq!(buf, [0, 0, 0, 1], "the encoded value is still one");
            BN_free(dst);

            let zero = BN_new();
            assert!(!zero.is_null());
            assert!(store_coordinate_fixed_owned(&mut *zero, &[0, 0, 0, 0]));
            assert_eq!((*zero).d.len(), 4);
            assert_eq!(BN_is_zero(zero), 1);
            BN_free(zero);
        }
    }

    /// Set a point's Jacobian coordinates from three small values.
    ///
    /// # Safety
    ///
    /// `group`, `point`, `ctx` are live; `x`, `y`, `z` are live `BIGNUM`s.
    unsafe fn set_point(
        group: *const EcGroup,
        point: *mut EcPoint,
        x: *const BigNum,
        y: *const BigNum,
        z: *const BigNum,
        ctx: *mut BnCtx,
    ) {
        // SAFETY: the caller supplies live objects.
        unsafe {
            assert_eq!(
                EC_POINT_set_Jprojective_coordinates_GFp(group, point, x, y, z, ctx),
                1
            );
        }
    }

    /// The workspace step must produce exactly the coordinates the authority's
    /// `ossl_ec_GFp_simple_ladder_step` produces from the same input points.
    ///
    /// Three curves cover the workspace widths and both reduction shapes: P-256
    /// and P-384 have `shift == 0`, P-521 has `shift == 55`.
    ///
    /// # Safety
    ///
    /// Every object is created and released here.
    unsafe fn compare_steps(nid: c_int) {
        // SAFETY: every pointer below is a fresh object this test owns and
        // null-checks, and every pointer handed to a callee is live.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(nid);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());

            let r_old = EC_POINT_new(group);
            let s_old = EC_POINT_new(group);
            let r_new = EC_POINT_new(group);
            let s_new = EC_POINT_new(group);
            let p = EC_POINT_new(group);
            assert!(!r_old.is_null() && !s_old.is_null());
            assert!(!r_new.is_null() && !s_new.is_null() && !p.is_null());

            let mut digits: [*mut BigNum; 9] = [ptr::null_mut(); 9];
            for (i, slot) in digits.iter_mut().enumerate() {
                let bn = BN_new();
                assert!(!bn.is_null());
                assert_eq!(BN_set_word(bn, i as core::ffi::c_ulong + 3), 1);
                *slot = bn;
            }

            set_point(group, r_old, digits[0], digits[1], digits[2], ctx);
            set_point(group, r_new, digits[0], digits[1], digits[2], ctx);
            set_point(group, s_old, digits[3], digits[4], digits[5], ctx);
            set_point(group, s_new, digits[3], digits[4], digits[5], ctx);
            set_point(group, p, digits[6], digits[7], digits[8], ctx);

            assert_eq!(
                ossl_ec_GFp_simple_ladder_step(group, r_old, s_old, p, ctx),
                1
            );

            let mut ws = ScalarLadderWorkspace::new(
                &(*(*group).field).d,
                &(*(*group).a).d,
                &(*(*group).b).d,
                &(*(*p).x).d,
            )
            .expect("workspace allocation");
            assert_eq!(
                ossl_ec_GFp_simple_ladder_step_workspace(group, r_new, s_new, &mut ws),
                1
            );

            for (old, new, what) in [
                ((*r_old).x, (*r_new).x, "r->X"),
                ((*r_old).y, (*r_new).y, "r->Y"),
                ((*r_old).z, (*r_new).z, "r->Z"),
                ((*s_old).x, (*s_new).x, "s->X"),
                ((*s_old).y, (*s_new).y, "s->Y"),
                ((*s_old).z, (*s_new).z, "s->Z"),
            ] {
                assert_eq!(BN_cmp(old, new), 0, "{what} differs (nid {nid})");
            }

            for bn in digits {
                BN_free(bn);
            }
            EC_POINT_free(r_old);
            EC_POINT_free(s_old);
            EC_POINT_free(r_new);
            EC_POINT_free(s_new);
            EC_POINT_free(p);
            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// Deterministic xorshift64, so the differential's random half is reproducible.
    fn next_limb(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    /// One differential input in `[0, group->field)`: seven edge shapes (zero,
    /// one, `p-1`, the modulus' top limb alone, a full-width pattern, a pattern
    /// whose top limb is zero, and a random value) by `shape`.
    ///
    /// # Safety
    ///
    /// `field` is a live `BIGNUM`; `ctx` is live; the result is released by the caller.
    unsafe fn mont_case_value(
        state: &mut u64,
        field: *const BigNum,
        ctx: *mut BnCtx,
        width: usize,
        shape: usize,
    ) -> *mut BigNum {
        // SAFETY: every object below is created and released by the caller.
        unsafe {
            let mut v: Vec<u64> = match shape {
                0 => Vec::new(),
                1 => vec![1],
                2 => {
                    let d = &(*field).d;
                    let mut v = d.clone();
                    v[0] -= 1;
                    v
                }
                3 => {
                    let d = &(*field).d;
                    let mut v = vec![0u64; width];
                    v[width - 1] = d[width - 1];
                    v
                }
                4 => (0..width)
                    .map(|i| 0x0123_4567_89ab_cdefu64.wrapping_mul(i as u64 + 1) | 1)
                    .collect(),
                5 => (0..width - 1)
                    .map(|i| 0x0fed_cba9_8765_4321u64.wrapping_mul(i as u64 + 3) | 1)
                    .collect(),
                _ => (0..width).map(|_| next_limb(state)).collect(),
            };
            limbs::normalise(&mut v);
            let bn = BN_new();
            assert!(!bn.is_null());
            (*bn).d = v;
            (*bn).neg = 0;
            assert_eq!(BN_nnmod(bn, bn, field, ctx), 1);
            bn
        }
    }

    /// The fixed-width Montgomery step must produce exactly the values the
    /// authority's normalising step produces, and its X/Z outputs must be the
    /// zero-extension of those values at the modulus' public width.
    ///
    /// # Safety
    ///
    /// Every object is created and released here.
    unsafe fn compare_mont_steps(nid: c_int) {
        // SAFETY: every pointer below is a fresh object this test owns and
        // null-checks, and every pointer handed to a callee is live.
        unsafe {
            let group = EC_GROUP_new_by_curve_name(nid);
            assert!(!group.is_null());
            let ctx = BN_CTX_new_ex(ptr::null_mut());
            assert!(!ctx.is_null());
            let field = (*group).field;
            let width = (*field).d.len();

            let r_old = EC_POINT_new(group);
            let s_old = EC_POINT_new(group);
            let p_old = EC_POINT_new(group);
            let r_new = EC_POINT_new(group);
            let s_new = EC_POINT_new(group);
            let p_new = EC_POINT_new(group);
            assert!(!r_old.is_null() && !s_old.is_null() && !p_old.is_null());
            assert!(!r_new.is_null() && !s_new.is_null() && !p_new.is_null());

            let zero = BN_new();
            let one = BN_new();
            assert!(!zero.is_null() && !one.is_null());
            assert_eq!(BN_set_word(zero, 0), 1);
            assert_eq!(BN_set_word(one, 1), 1);

            let mut state = 0x9e37_79b9_7f4a_7c15u64;
            for case in 0..48usize {
                let shape = |j: usize| if case < 7 { (case + j) % 7 } else { 6 };
                let values: [*mut BigNum; 5] = [
                    mont_case_value(&mut state, field, ctx, width, shape(0)),
                    mont_case_value(&mut state, field, ctx, width, shape(1)),
                    mont_case_value(&mut state, field, ctx, width, shape(2)),
                    mont_case_value(&mut state, field, ctx, width, shape(3)),
                    mont_case_value(&mut state, field, ctx, width, shape(4)),
                ];

                set_point(group, r_old, values[0], zero, values[1], ctx);
                set_point(group, s_old, values[2], zero, values[3], ctx);
                set_point(group, p_old, values[4], zero, one, ctx);
                set_point(group, r_new, values[0], zero, values[1], ctx);
                set_point(group, s_new, values[2], zero, values[3], ctx);
                set_point(group, p_new, values[4], zero, one, ctx);

                assert_eq!(
                    ossl_ec_GFp_simple_ladder_step(group, r_old, s_old, p_old, ctx),
                    1
                );
                assert!(stage_point_xz_fixed(r_new, width));
                assert!(stage_point_xz_fixed(s_new, width));
                assert!(stage_coordinate_fixed((*p_new).x, width));
                assert_eq!(
                    ossl_ec_GFp_mont_ladder_step(group, r_new, s_new, p_new, ctx),
                    1,
                    "fixed step refused nid {nid} case {case}"
                );

                for (old, new, what, fixed) in [
                    ((*r_old).x, (*r_new).x, "r->X", true),
                    ((*r_old).y, (*r_new).y, "r->Y", false),
                    ((*r_old).z, (*r_new).z, "r->Z", true),
                    ((*s_old).x, (*s_new).x, "s->X", true),
                    ((*s_old).y, (*s_new).y, "s->Y", false),
                    ((*s_old).z, (*s_new).z, "s->Z", true),
                ] {
                    assert_eq!(
                        BN_cmp(old, new),
                        0,
                        "{what} value differs (nid {nid} case {case})"
                    );
                    if fixed {
                        let old_d = &(*old).d;
                        let new_d = &(*new).d;
                        assert_eq!(
                            new_d.len(),
                            width,
                            "{what} is not at the public width (nid {nid} case {case})"
                        );
                        for (i, &limb) in new_d.iter().enumerate() {
                            assert_eq!(
                                limb,
                                old_d.get(i).copied().unwrap_or(0),
                                "{what} limb {i} is not the zero-extension (nid {nid} case {case})"
                            );
                        }
                    }
                }

                for bn in values {
                    BN_free(bn);
                }
            }

            BN_free(zero);
            BN_free(one);
            EC_POINT_free(r_old);
            EC_POINT_free(s_old);
            EC_POINT_free(p_old);
            EC_POINT_free(r_new);
            EC_POINT_free(s_new);
            EC_POINT_free(p_new);
            BN_CTX_free(ctx);
            EC_GROUP_free(group);
        }
    }

    /// Step-for-step differential for the two curves the fixed-width Montgomery
    /// ladder serves: the authority's normalising step and the fixed-width step
    /// must agree on every coordinate over the seven edge shapes and 41 random
    /// inputs.
    #[test]
    fn the_mont_ladder_step_is_bit_identical_to_the_authoritys_step() {
        // SAFETY: each case creates and releases its own objects.
        unsafe {
            compare_mont_steps(NID_secp384r1);
            compare_mont_steps(NID_secp521r1);
        }
    }

    /// The fixed-width Montgomery product must take the admitted specialised
    /// reduction kernel on both curves, not the generic SOS fallback.
    ///
    /// Mutation guarded: if `fixed_mont_mul`'s dispatch were removed, the probe
    /// counter would not move and this test would fail. The dispatch is what keeps
    /// the ladder's timing in the same class as `BN_mod_mul_montgomery`.
    #[test]
    fn the_fixed_width_mont_mul_uses_the_admitted_kernel() {
        use crate::bn::mont::{fixed_kernel_shape, mod_mul_montgomery_fixed_width};
        // SAFETY: every object is created and released here.
        unsafe {
            for (nid, limbs, shape, probe) in [
                (
                    NID_secp384r1,
                    crate::bn::solinas::P384_LIMBS,
                    (false, true, crate::bn::solinas::P384_N0, true, false),
                    crate::bn::solinas::probe::count as fn() -> u64,
                ),
                (
                    NID_secp521r1,
                    crate::bn::mersenne::P521_LIMBS,
                    (true, false, crate::bn::mersenne::P521_N0, false, true),
                    crate::bn::mersenne::probe::count as fn() -> u64,
                ),
            ] {
                let group = EC_GROUP_new_by_curve_name(nid);
                assert!(!group.is_null());
                let mont = crate::ec::mont::mont_field_data(&*group);
                assert!(mont.is_some(), "nid {nid}");
                assert_eq!(
                    fixed_kernel_shape(mont.expect("mont field data").cast_const()),
                    Some(shape),
                    "nid {nid} admission shape"
                );
                let one = vec![1u64; limbs];
                let before = probe();
                let out = mod_mul_montgomery_fixed_width(
                    mont.expect("mont field data").cast_const(),
                    &one,
                    &one,
                )
                .expect("fixed product");
                assert_eq!(out.len(), limbs, "nid {nid}");
                assert_eq!(
                    probe(),
                    before + 1,
                    "nid {nid} did not take the admitted kernel"
                );
                EC_GROUP_free(group);
            }
        }
    }

    #[test]
    fn the_workspace_ladder_step_is_bit_identical_to_the_authoritys_step() {
        // Only P-256 resolves to the plain `EC_GFp_simple` method in this crate;
        // P-384 and P-521 resolve to the Montgomery method, whose coordinates are
        // encoded, so the plain workspace must not serve them.
        // SAFETY: each case creates and releases its own objects.
        unsafe {
            compare_steps(NID_X9_62_prime256v1);
        }
    }

    /// The predicate that gates the workspace must accept exactly the plain-field
    /// method and reject the encoded (Montgomery) ones, including the Montgomery
    /// method's use of the same ladder-step pointer.
    #[test]
    fn the_workspace_predicate_accepts_only_the_plain_field_method() {
        // SAFETY: `EC_GROUP_new_by_curve_name` returns an owned group this test
        // releases; each method pointer is borrowed from the live group.
        unsafe {
            for (nid, expected) in [
                (NID_X9_62_prime256v1, true),
                (NID_secp384r1, false),
                (NID_secp521r1, false),
            ] {
                let group = EC_GROUP_new_by_curve_name(nid);
                assert!(!group.is_null());
                assert!(!(*group).meth.is_null());
                assert_eq!(
                    ec_method_field_is_plain(&*(*group).meth),
                    expected,
                    "nid {nid}"
                );
                EC_GROUP_free(group);
            }
        }
    }
}
