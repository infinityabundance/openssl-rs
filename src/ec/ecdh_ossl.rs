//! `crypto/ec/ecdh_ossl.c` — the `ossl_ecdh_*` shared-secret entry points, Phase 8.7.
//!
//! One hundred and forty-seven lines: two internals, `ossl_ecdh_compute_key` and
//! `ossl_ecdh_simple_compute_key`. The first is the `ecdh_compute_key` column of the five landed
//! `EC_METHOD` tables and dispatches to the table's own callback; the second is the **group
//! method's** `ecdh_compute_key` that every one of those tables names, so it is the implementation
//! the four prime tables and the binary table actually run.
//!
//! ## The two steps, and the cofactor arm
//!
//! The body is IEEE 1363's ECKAS-DH1/ECSVDP-DH, which is SP800-56A r3's §5.7.1.2 cofactor CDH:
//! step (1) computes `tmp = cofactor * owners_private_key * peer_public_key`, multiplying the
//! private scalar by the cofactor first when [`crate::ec::key::EC_FLAG_COFACTOR_ECDH`] is set, and
//! step (3b) converts `tmp.x` to a fixed-width byte string with the field-element-to-byte-string
//! routine of Appendix C.2. The "point at infinity" case is not a branch: it is
//! `EC_POINT_get_affine_coordinates` answering 0, exactly as the authority's own comment says.
//!
//! The secret is written into a fresh `OPENSSL_malloc` buffer and handed to the caller, who owns
//! it. `BN_clear(x)` is the authority's step (4) and clears only the context temporary; the caller's
//! buffer is deliberately not cleared here.
//!
//! ## The error-path buffer is cleansed, and that is a recorded deviation
//!
//! On every failure after the output block is allocated, the authority releases it with a plain
//! `OPENSSL_free(buf)` at its `err:` label (`ecdh_ossl.c:145`). That block may already hold the
//! shared secret's leading bytes (the export writes them before the length check that can fail),
//! so this transcription cleanses it on release. The allocator seam keeps the authority's exact
//! `file`/`line` and extent; the release is `OPENSSL_clear_free` rather than `OPENSSL_free`, and
//! the divergence is deliberate per AGENTS.md §5.1/§17. The success path still transfers the
//! uncleansed block to the caller, who owns and clears it.
//!
//! ## The secret x-coordinate is exported at fixed width
//!
//! The authority's `BN_num_bits` / `memset` / `BN_bn2bin` triple derives `buflen`, a leading-zero
//! count and a write length from the secret x-coordinate's byte length (the ECDH leading-zero
//! arm). This transcription first publishes `x` at the modulus' public limb width with
//! [`stage_coordinate_fixed`] and then writes exactly `buflen` bytes with
//! [`to_bytes_fixed`](crate::bn::bignum::to_bytes_fixed); both loop bounds are geometry and no
//! branch reads a secret limb. The bytes are identical to the authority's for every canonical
//! field element, including the leading-zero case.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use crate::bn::arith::BN_mul;
use crate::bn::bignum::{to_bytes_fixed, BN_clear, BigNum};
use crate::bn::ctx::{BN_CTX_end, BN_CTX_free, BN_CTX_get, BN_CTX_new_ex, BN_CTX_start, BnCtx};
use crate::ec::key::{
    EC_KEY_get0_group, EC_KEY_get0_private_key, EC_KEY_get_flags, EC_FLAG_COFACTOR_ECDH,
};
use crate::ec::lib::{
    EC_GROUP_get_cofactor, EC_GROUP_get_degree, EC_POINT_clear_free,
    EC_POINT_get_affine_coordinates, EC_POINT_mul, EC_POINT_new,
};
use crate::ec::smpl::stage_coordinate_fixed;
use crate::ec::{EcKey, EcPoint};
use crate::runtime::err::err_sites;
use crate::runtime::err::raise_site;
use crate::runtime::mem::{CRYPTO_clear_free, CRYPTO_malloc};

/// The translation-unit coordinate the one allocation/release pair in this unit is attributed to,
/// as the allocator reports it.
const FILE: *const c_char = c"../../src/openssl-3.6.4/crypto/ec/ecdh_ossl.c".as_ptr();

/// The shared-secret buffer, owned by this call until it is handed to the caller.
///
/// It is allocated at the authority's own `CRYPTO_malloc(buflen, FILE, 124)`; until the transfer
/// edge its `Drop` performs the authority's `err:` release (`:145`). The success edge transfers
/// the block uncleansed, exactly as the authority does (the caller owns and clears it); every
/// failure edge cleanses it before release (the module's recorded deviation).
struct OwnedSecretBuf {
    ptr: *mut core::ffi::c_uchar,
    /// The allocated extent, which the cleansing release needs.
    len: usize,
}

impl OwnedSecretBuf {
    /// `OPENSSL_malloc(buflen)`, `ecdh_ossl.c:124`, or `None` on refusal.
    fn malloc(len: usize) -> Option<OwnedSecretBuf> {
        // `CRYPTO_malloc` is a safe function: it answers NULL or a fresh, writable block of `len`
        // bytes.
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_malloc(len, FILE, 124)
        }
        .cast::<core::ffi::c_uchar>();
        if raw.is_null() {
            None
        } else {
            Some(OwnedSecretBuf { ptr: raw, len })
        }
    }

    /// The writable start of the buffer.
    fn as_ptr(&self) -> *mut core::ffi::c_uchar {
        self.ptr
    }

    /// The transfer edge: give the block to the caller, whose contract is to own it.
    fn into_raw(self) -> *mut core::ffi::c_uchar {
        let p = self.ptr;
        core::mem::forget(self);
        p
    }
}

impl Drop for OwnedSecretBuf {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is the block `malloc` allocated for `self.len` bytes and has not been
        // handed out; this is its single release. The authority frees it plainly at `err:`
        // (`ecdh_ossl.c:145`); the block is secret-bearing on this path, so the release is the
        // cleansing one (the module's recorded deviation).
        unsafe { CRYPTO_clear_free(self.ptr.cast::<c_void>(), self.len, FILE, 145) };
    }
}

/// `int ossl_ecdh_compute_key(unsigned char **psec, size_t *pseclen, const EC_POINT *pub_key,
/// const EC_KEY *ecdh)` — `crypto/ec/ecdh_ossl.c:28-37`. Internal.
///
/// The `ecdh_compute_key` column of every landed `EC_METHOD`: a table without one raises
/// `EC_R_CURVE_DOES_NOT_SUPPORT_ECDH` rather than answering, and otherwise the table's own callback
/// decides the answer with its arguments passed through unchanged.
///
/// # Safety
///
/// `psec` and `pseclen` are writable; `pub_key` is a live point compatible with `ecdh`; `ecdh` is a
/// live key with a group behind a table that has an `ecdh_compute_key`.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdh_compute_key(
    psec: *mut *mut core::ffi::c_uchar,
    pseclen: *mut usize,
    pub_key: *const EcPoint,
    ecdh: *const EcKey,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        match (*(*ecdh).group)
            .meth
            .as_ref()
            .and_then(|m| m.ecdh_compute_key)
        {
            // SAFETY: the table's own callback, handed the caller's four arguments unchanged.
            Some(compute_key) => compute_key(psec, pseclen, pub_key, ecdh),
            None => {
                // SAFETY: a compile-time-constant site (`ecdh_ossl.c:32`,
                // EC_R_CURVE_DOES_NOT_SUPPORT_ECDH).
                raise_site(&err_sites::ECDH_OSSL_32);
                0
            }
        }
    }
}

/// `int ossl_ecdh_simple_compute_key(unsigned char **pout, size_t *poutlen,
/// const EC_POINT *pub_key, const EC_KEY *ecdh)` — `crypto/ec/ecdh_ossl.c:49-147`. Internal.
///
/// IEEE 1363's ECSVDP-DH, which is SP800-56A r3's §5.7.1.2. The private scalar is the owner's; the
/// public point is the peer's. With `EC_FLAG_COFACTOR_ECDH` the scalar becomes `cofactor *
/// priv_key`, computed in the context temporary `x`, before the multiplication.
///
/// The output is `(EC_GROUP_get_degree(group) + 7) / 8` bytes wide — the field's element width —
/// left-zero-padded when `x` is narrower, which is what the `memset` before `BN_bn2bin` does. A
/// wider `x` raises `ERR_R_INTERNAL_ERROR` and the buffer is never allocated.
///
/// # Safety
///
/// `pout` and `poutlen` are writable; `pub_key` is a live point; `ecdh` is a live key with a group
/// and a private scalar.
#[no_mangle]
pub unsafe extern "C" fn ossl_ecdh_simple_compute_key(
    pout: *mut *mut core::ffi::c_uchar,
    poutlen: *mut usize,
    pub_key: *const EcPoint,
    ecdh: *const EcKey,
) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        let mut tmp: *mut EcPoint = ptr::null_mut();
        let mut ret: c_int = 0;

        let ctx = BN_CTX_new_ex((*ecdh).libctx);
        if ctx.is_null() {
            return ret;
        }
        BN_CTX_start(ctx);
        let x: *mut BigNum = BN_CTX_get(ctx);
        if x.is_null() {
            // SAFETY: a compile-time-constant site (`ecdh_ossl.c:66`, ERR_R_BN_LIB).
            raise_site(&err_sites::ECDH_OSSL_66);
            return err_simple(tmp, x, ctx, ret);
        }

        let mut priv_key = EC_KEY_get0_private_key(ecdh);
        if priv_key.is_null() {
            // SAFETY: a compile-time-constant site (`ecdh_ossl.c:72`, EC_R_MISSING_PRIVATE_KEY).
            raise_site(&err_sites::ECDH_OSSL_72);
            return err_simple(tmp, x, ctx, ret);
        }

        let group = EC_KEY_get0_group(ecdh);

        /*
         * Step(1) - Compute the point tmp = cofactor * owners_private_key
         *                                   * peer_public_key.
         */
        if (EC_KEY_get_flags(ecdh) & EC_FLAG_COFACTOR_ECDH) != 0 {
            if EC_GROUP_get_cofactor(group, x, ptr::null_mut()) == 0 {
                // SAFETY: a compile-time-constant site (`ecdh_ossl.c:84`, ERR_R_EC_LIB).
                raise_site(&err_sites::ECDH_OSSL_84);
                return err_simple(tmp, x, ctx, ret);
            }
            if BN_mul(x, x, priv_key, ctx) == 0 {
                // SAFETY: a compile-time-constant site (`ecdh_ossl.c:88`, ERR_R_BN_LIB).
                raise_site(&err_sites::ECDH_OSSL_88);
                return err_simple(tmp, x, ctx, ret);
            }
            priv_key = x;
        }

        tmp = EC_POINT_new(group);
        if tmp.is_null() {
            // SAFETY: a compile-time-constant site (`ecdh_ossl.c:95`, ERR_R_EC_LIB).
            raise_site(&err_sites::ECDH_OSSL_95);
            return err_simple(tmp, x, ctx, ret);
        }

        if EC_POINT_mul(group, tmp, ptr::null(), pub_key, priv_key, ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdh_ossl.c:100`,
            // EC_R_POINT_ARITHMETIC_FAILURE).
            raise_site(&err_sites::ECDH_OSSL_100);
            return err_simple(tmp, x, ctx, ret);
        }

        /*
         * Step(2) : If point tmp is at infinity then clear intermediate values and exit. Note:
         * getting affine coordinates returns 0 if point is at infinity.
         * Step(3a) : Get x-coordinate of point x = tmp.x
         */
        if EC_POINT_get_affine_coordinates(group, tmp, x, ptr::null_mut(), ctx) == 0 {
            // SAFETY: a compile-time-constant site (`ecdh_ossl.c:110`,
            // EC_R_POINT_ARITHMETIC_FAILURE).
            raise_site(&err_sites::ECDH_OSSL_110);
            return err_simple(tmp, x, ctx, ret);
        }

        /*
         * Step(3b) : convert x to a byte string, using the field-element-to-byte string conversion
         * routine defined in Appendix C.2.
         *
         * The authority computes `(BN_num_bits(x) + 7) / 8`, then `memset`s the
         * leading `buflen - len` bytes and `BN_bn2bin`s the rest. For ECDH the x
         * coordinate is the secret, so all three steps read or schedule on its
         * value-dependent byte length: the "leading-zero arm". Publish the element
         * at the modulus' public limb width first and export exactly `buflen`
         * bytes from that fixed-width view. The width is geometry, so neither the
         * copy nor the export branches on, or loops over, a secret-derived length.
         */
        let buflen = ((EC_GROUP_get_degree(group) + 7) / 8) as usize;
        let width = (*(*group).field).d.len();
        if !stage_coordinate_fixed(x, width) {
            // SAFETY: a compile-time-constant site (`ecdh_ossl.c:121`, ERR_R_INTERNAL_ERROR).
            raise_site(&err_sites::ECDH_OSSL_121);
            return err_simple(tmp, x, ctx, ret);
        }
        let Some(owner) = OwnedSecretBuf::malloc(buflen) else {
            return err_simple(tmp, x, ctx, ret);
        };
        let buf = owner.as_ptr();
        // The owner lives until the success transfer edge. On an error return, `err_simple`'s
        // explicit cleanup runs first and this `Drop` then performs the authority's last `err:`
        // release in the same order.
        let mut buf_owner = Some(owner);

        // SAFETY: the owner holds exactly `buflen` writable, uniquely-owned bytes;
        // `x` is live, and after the staging above its magnitude is exactly `width`
        // limbs (`width * 8 >= buflen * 8`) with every bit at or above `buflen * 8`
        // zero because `x < group->field < 2^degree`. Hence `to_bytes_fixed` maps
        // the whole element, zero-padded on the left, exactly as the authority's
        // `memset` + `BN_bn2bin` pair does.
        let out = core::slice::from_raw_parts_mut(buf, buflen);
        to_bytes_fixed(&(*x).d, out, false);

        // The buffer is handed to the caller; the `err:` path below must not release it. This is
        // the ownership transfer edge the authority expresses by nulling its local `buf`.
        match buf_owner.take() {
            Some(owner) => *pout = owner.into_raw(),
            // Unreachable: the owner was installed immediately after the allocation above.
            None => return err_simple(tmp, x, ctx, ret),
        }
        *poutlen = buflen;

        ret = 1;
        err_simple(tmp, x, ctx, ret)
    }
}

/// The authority's `err:` label of [`ossl_ecdh_simple_compute_key`] (`ecdh_ossl.c:139-145`).
///
/// Step (4): the context temporary is cleared, the point cleared and freed, and the context
/// released. The output buffer is no longer a parameter: [`OwnedSecretBuf`]'s `Drop` performs the
/// authority's `OPENSSL_free(buf)` at `:145` **after** this cleanup, in the authority's order,
/// whenever the call did not hand the buffer to its caller.
///
/// # Safety
///
/// Each pointer is NULL or is the object [`ossl_ecdh_simple_compute_key`] holds.
unsafe fn err_simple(tmp: *mut EcPoint, x: *mut BigNum, ctx: *mut BnCtx, ret: c_int) -> c_int {
    // SAFETY: the enclosing function's `# Safety` section is the contract for every pointer used here.
    unsafe {
        BN_clear(x);
        EC_POINT_clear_free(tmp);
        BN_CTX_end(ctx);
        BN_CTX_free(ctx);
        ret
    }
}
