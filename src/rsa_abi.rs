//! Handle-typed exported definitions of the legacy-RSA ABI.
//!
//! `crypto_abi` declares `d2i_RSAPrivateKey_bio`, `RSA_free`, `RSA_up_ref`,
//! `d2i_RSAPrivateKey` and `PEM_read_bio_RSAPrivateKey` with the opaque
//! [`RsaHandle`] pointer from `evp_leaf`. The definitions here are the exported
//! symbols those declarations bind to: each names the same handle type, so the
//! declaration and the definition agree under
//! `forensics/tools/abi_signature_manifest.py`, and casts to the concrete
//! `crate::rsa::Rsa` only inside the boundary. A pointer-to-pointer cast carries no
//! pointee layout obligation, so crossing the boundary asserts nothing about `Rsa`
//! layout, which stays private to the gated `rsa` tree.
//!
//! The typed implementations remain in `rsa::object`, `rsa::asn1`, `x509::x_all`
//! and `pem::key_legacy` (no longer `#[no_mangle]` themselves); each wrapper below
//! calls the matching typed interior unchanged, preserving the `RSA_free` /
//! `RSA_up_ref` reference-count protocol and every cleansing path in the
//! private-key decoders.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_int, c_long, c_uchar, c_void};

use crate::evp_leaf::{Bio, PemPasswordCb, RsaHandle};
use crate::rsa::Rsa;

/// `RSA *d2i_RSAPrivateKey_bio(BIO *bp, RSA **rsa)` — `crypto/x509/x_all.c:370-373`.
///
/// # Safety
///
/// `bp` must be a live BIO; `rsa` NULL or a writable slot holding NULL or a live
/// `RSA`.
#[no_mangle]
pub(crate) unsafe extern "C" fn d2i_RSAPrivateKey_bio(
    bp: *mut Bio,
    rsa: *mut *mut RsaHandle,
) -> *mut RsaHandle {
    // SAFETY: the caller's contract; a pointer-to-pointer cast asserts no pointee
    // layout.
    unsafe {
        crate::x509::x_all::d2i_RSAPrivateKey_bio(bp, rsa.cast::<*mut Rsa>()).cast::<RsaHandle>()
    }
}

/// `void RSA_free(RSA *r)`.
///
/// # Safety
///
/// `r` must be NULL or a live `RSA` this library allocated and has not freed.
#[no_mangle]
pub(crate) unsafe extern "C" fn RSA_free(r: *mut RsaHandle) {
    // SAFETY: the handle names the same `RSA` the typed interior releases; a
    // pointer-to-pointer cast asserts no pointee layout.
    unsafe { crate::rsa::object::RSA_free(r.cast::<Rsa>()) }
}

/// `int RSA_up_ref(RSA *r)` — `rsa_lib.c:193-203`.
///
/// # Safety
///
/// `r` must be a live `RSA` object.
#[no_mangle]
pub(crate) unsafe extern "C" fn RSA_up_ref(r: *mut RsaHandle) -> c_int {
    // SAFETY: the handle names the same `RSA` the typed interior up-references; a
    // pointer-to-pointer cast asserts no pointee layout.
    unsafe { crate::rsa::object::RSA_up_ref(r.cast::<Rsa>()) }
}

/// `RSA *d2i_RSAPrivateKey(RSA **a, const unsigned char **in, long len)` —
/// `rsa_asn1.c` (`PKCS1_PRINTABLE` decoder).
///
/// # Safety
///
/// `a` must be NULL or a writable slot holding NULL or a live `RSA`; `in_` must
/// point to a readable pointer to at least `len` bytes when `len` is positive.
#[no_mangle]
pub(crate) unsafe extern "C" fn d2i_RSAPrivateKey(
    a: *mut *mut RsaHandle,
    in_: *mut *const c_uchar,
    len: c_long,
) -> *mut RsaHandle {
    // SAFETY: the caller's contract; a pointer-to-pointer cast asserts no pointee
    // layout.
    unsafe {
        crate::rsa::asn1::d2i_RSAPrivateKey(a.cast::<*mut Rsa>(), in_, len).cast::<RsaHandle>()
    }
}

/// `RSA *PEM_read_bio_RSAPrivateKey(BIO *bp, RSA **rsa, pem_password_cb *cb, void *u)`.
///
/// # Safety
///
/// `bp` a live readable BIO; `rsa` NULL or a writable slot; `cb`/`u` the
/// pass-phrase pair.
#[no_mangle]
pub(crate) unsafe extern "C" fn PEM_read_bio_RSAPrivateKey(
    bp: *mut Bio,
    rsa: *mut *mut RsaHandle,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> *mut RsaHandle {
    // SAFETY: the caller's contract; a pointer-to-pointer cast asserts no pointee
    // layout.
    unsafe {
        crate::pem::key_legacy::PEM_read_bio_RSAPrivateKey(bp, rsa.cast::<*mut Rsa>(), cb, u)
            .cast::<RsaHandle>()
    }
}
