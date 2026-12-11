//! `crypto/pem/pem_pk8.c` — the PKCS#8 private-key readers and writers. Phase 10.6 landed the
//! six `i2d_`/`d2i_` spellings; Phase 13.7 lands the four `PEM_write[_bio]_PKCS8PrivateKey[_nid]`
//! wrappers over the same [`do_pk8pkey`].
//!
//! The four writers are the surface `crypto/pem/pem_pkey.c`'s `PEM_write_cb_*` `legacy:`
//! fall-through reaches, so they are the dependency 13.7 owed `pem_pkey.rs`; they land here with
//! it. Each is one call to `do_pk8pkey`/`do_pk8pkey_fp` with `isder = 0` and either `nid = -1` or
//! the PBE `nid`, exactly as the authority's `pem_pk8.c:41-53`, `:221-233`.
//!
//! All six of the unit's exports land here: `i2d_PKCS8PrivateKey_bio`/`_fp` (the DER writers),
//! `d2i_PKCS8PrivateKey_bio`/`_fp` (the readers) and the two `_nid_` writers,
//! `i2d_PKCS8PrivateKey_nid_bio`/`_fp`. Every arm of the `_nid_` pair passes a PKCS#5 PBE `nid`,
//! which forces `do_pk8pkey`'s legacy path to `PKCS8_encrypt`; that pair (`crypto/pkcs12/p12_p8e.c`)
//! and its `PKCS5_pbe2_set_iv_ex`/`PKCS5_pbe_set_ex`/`PKCS8_set0_pbe_ex` closure landed with
//! Phase 10's pull-forward, so the **encrypted** arm of `do_pk8pkey` below is whole too.
//!
//! ## `do_pk8pkey` tries the encoder first, and for a legacy key that is always zero encoders
//!
//! `OSSL_ENCODER_CTX_get_num_encoders` is non-zero only for a **provided** key whose encoder rows
//! have landed — `encode_key2any.c`, still blocked. For a legacy key (`EVP_PKEY_set1_*`) the
//! context carries none, so both the authority and this crate take the legacy arm, which is what
//! makes the unencrypted bytes comparable. A provided key diverges for the documented reason.
//!
//! ## What replaces a Phase 11 export
//!
//! `d2i_PKCS8_bio`, `i2d_PKCS8_PRIV_KEY_INFO_bio`, `i2d_PKCS8_bio` and the two
//! `PEM_write_bio_PKCS8*` writers are `IMPLEMENT_PEM_{d2i,i2d}_bio`/`IMPLEMENT_PEM_write_*`
//! expansions declared in `pem.h`/`x509.h` and owned by Phase 11. This module builds the same
//! `ASN1_i2d_bio`/`ASN1_d2i_bio`/`PEM_ASN1_write_bio` calls the macros expand to, internally, so
//! the unit is whole without claiming Phase 11's symbols.
//!
//! SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_arguments)] // every signature mirrors the authority's

use core::ffi::{c_char, c_int, c_long, c_uchar, c_void};
use core::ptr;

use crate::asn1::a_d2i_fp::ASN1_d2i_bio;
use crate::asn1::a_i2d_fp::ASN1_i2d_bio;
use crate::asn1::layout::{D2iOfVoid, I2dOfVoid};
use crate::asn1::p8_pkey::{
    d2i_PKCS8_PRIV_KEY_INFO, i2d_PKCS8_PRIV_KEY_INFO, PKCS8_PRIV_KEY_INFO_free, Pkcs8PrivKeyInfo,
};
use crate::asn1::x_sig::{d2i_X509_SIG, i2d_X509_SIG, X509Sig, X509_SIG_free, X509_SIG_new};
use crate::crypto_abi::OPENSSL_cleanse;
use crate::encoder_lib::{OSSL_ENCODER_CTX_get_num_encoders, OSSL_ENCODER_to_bio};
use crate::encoder_meth::OSSL_ENCODER_CTX_free;
use crate::encoder_pkey::{
    OSSL_ENCODER_CTX_new_for_pkey, OSSL_ENCODER_CTX_set_cipher, OSSL_ENCODER_CTX_set_passphrase,
    OSSL_ENCODER_CTX_set_pem_password_cb,
};
use crate::evp::cipher::{EVP_CIPHER_get0_name, EvpCipher};
use crate::evp::evp_pkey::{ossl_evp_pkcs82pkey_ex, ossl_evp_pkey2pkcs8};
use crate::evp::pem_bridge::PemPasswordCb;
use crate::evp::pkey::{EVP_PKEY_free, OSSL_KEYMGMT_SELECT_ALL};
use crate::pem::pem_lib::{
    PEM_ASN1_read, PEM_ASN1_write, PEM_ASN1_write_bio, PEM_def_callback, PEM_BUFSIZE,
    PEM_STRING_PKCS8, PEM_STRING_PKCS8INF,
};
use crate::pem::pem_oth::PEM_ASN1_read_bio;
use crate::pkcs12::p12_p8d::PKCS8_decrypt;
use crate::pkcs12::p12_p8e::PKCS8_encrypt;
use crate::runtime::bio::{BIO_free, BIO_new_fp, Bio, BIO_NOCLOSE};
use crate::runtime::err::{err_sites, raise_site};

// SAFETY: `strlen` is libc's `size_t strlen(const char *)`. Its argument is a non-NULL pointer to
// a NUL-terminated string readable for the call; the result is a value and nothing is written or
// freed through this declaration. The single call site uses it only on the caller-supplied `u`
// password string, which `do_pk8pkey`'s contract requires to be NUL-terminated.
unsafe extern "C" {
    /// The C library's `strlen`, which the authority's `u`-as-password fallback calls.
    fn strlen(s: *const c_char) -> usize;
}

/// `static int do_pk8pkey(BIO *bp, const EVP_PKEY *x, int isder, int nid, const EVP_CIPHER *enc,
/// const char *kstr, int klen, pem_password_cb *cb, void *u, const char *propq)` —
/// `pem_pk8.c:69-166`.
///
/// The encoder arm and both halves of the legacy arm are transcribed whole: the **unencrypted**
/// half the four base writers reach, and the **encrypted** half (`PKCS8_encrypt`) the two `_nid_`
/// writers reach.
///
/// # Safety
/// `bp` a live BIO; `x` a live `EVP_PKEY`; `enc` NULL or a live cipher; the string and callback
/// arguments as `PEM_ASN1_write_bio`'s contract.
unsafe fn do_pk8pkey(
    bp: *mut Bio,
    x: *const crate::evp::pkey::EvpPkey,
    isder: c_int,
    nid: c_int,
    enc: *const EvpCipher,
    mut kstr: *const c_char,
    mut klen: c_int,
    mut cb: Option<PemPasswordCb>,
    u: *mut c_void,
    propq: *const c_char,
) -> c_int {
    let mut ret: c_int = 0;
    let outtype = if isder != 0 {
        c"DER".as_ptr()
    } else {
        c"PEM".as_ptr()
    };
    // SAFETY: `x` is live and the three strings are this frame's or literals.
    let ctx = unsafe {
        OSSL_ENCODER_CTX_new_for_pkey(
            x,
            OSSL_KEYMGMT_SELECT_ALL,
            outtype,
            c"PrivateKeyInfo".as_ptr(),
            propq,
        )
    };
    if ctx.is_null() {
        return 0;
    }

    /* If no keystring or callback is set, the user's `u` is the password string, or `cb` falls
     * back to `PEM_def_callback`. */
    if kstr.is_null() && cb.is_none() {
        if !u.is_null() {
            kstr = u.cast::<c_char>();
            // SAFETY: `u` is a NUL-terminated string per this arm's contract.
            klen = unsafe { strlen(kstr) } as c_int;
        } else {
            cb = Some(PEM_def_callback);
        }
    }

    if nid == -1
        // SAFETY: `ctx` is live.
        && unsafe { OSSL_ENCODER_CTX_get_num_encoders(ctx) } != 0
    {
        ret = 1;
        if !enc.is_null() {
            ret = 0;
            // SAFETY: `ctx` and `enc` are live; the property argument is NULL.
            if unsafe { OSSL_ENCODER_CTX_set_cipher(ctx, EVP_CIPHER_get0_name(enc), ptr::null()) }
                != 0
            {
                ret = 1;
                // SAFETY: `ctx` is live and `kstr`/`cb` are the caller's.
                if !kstr.is_null()
                    // SAFETY: `ctx` is live and the passphrase arguments are the caller's.
                    && unsafe {
                        OSSL_ENCODER_CTX_set_passphrase(ctx, kstr.cast::<c_uchar>(), klen as usize)
                    } == 0
                {
                    ret = 0;
                } else if let Some(f) = cb {
                    // SAFETY: `ctx` is live and `f`/`u` are the caller's.
                    if unsafe { OSSL_ENCODER_CTX_set_pem_password_cb(ctx, Some(f), u) } == 0 {
                        ret = 0;
                    }
                }
            }
        }
        // SAFETY: `ctx` is live and `bp` is the caller's.
        if ret != 0 && unsafe { OSSL_ENCODER_to_bio(ctx, bp) } == 0 {
            ret = 0;
        }
    } else {
        // SAFETY: `x` is live and this is the authority's internal PKCS#8 conversion.
        let p8inf = unsafe { ossl_evp_pkey2pkcs8(x) };
        if p8inf.is_null() {
            // SAFETY: a compile-time-constant site.
            unsafe { raise_site(&err_sites::PEM_PK8_132) };
            // SAFETY: `ctx` is this frame's own.
            unsafe { OSSL_ENCODER_CTX_free(ctx) };
            return ret;
        }
        if !enc.is_null() || nid != -1 {
            let mut buf = [0 as c_char; PEM_BUFSIZE as usize];
            if kstr.is_null() {
                // SAFETY: the arm above leaves `cb` non-NULL whenever `kstr` is NULL, so the
                // fallback is only for the type; `buf` is this frame's `PEM_BUFSIZE` bytes.
                klen =
                    unsafe { cb.unwrap_or(PEM_def_callback)(buf.as_mut_ptr(), PEM_BUFSIZE, 1, u) };
                if klen < 0 {
                    // SAFETY: a compile-time-constant site — the authority's
                    // `ERR_raise(ERR_LIB_PEM, PEM_R_READ_KEY)`.
                    unsafe { raise_site(&err_sites::PEM_PK8_139) };
                    // SAFETY: `p8inf` is this frame's own.
                    unsafe { PKCS8_PRIV_KEY_INFO_free(p8inf) };
                    // SAFETY: `ctx` is this frame's own.
                    unsafe { OSSL_ENCODER_CTX_free(ctx) };
                    return ret;
                }
                kstr = buf.as_ptr();
            }
            // SAFETY: `p8inf` is live, `kstr` is the caller's string or `buf`, and `nid`/`enc`
            // are the PBE selector `PKCS8_encrypt` expects.
            let p8 = unsafe { PKCS8_encrypt(nid, enc, kstr, klen, ptr::null_mut(), 0, 0, p8inf) };
            if kstr == buf.as_ptr() {
                // SAFETY: `buf` holds `klen` bytes and cleanse is the authority's.
                unsafe { OPENSSL_cleanse(buf.as_mut_ptr().cast::<c_void>(), klen as usize) };
            }
            if p8.is_null() {
                // SAFETY: `p8inf` is this frame's own.
                unsafe { PKCS8_PRIV_KEY_INFO_free(p8inf) };
                // SAFETY: `ctx` is this frame's own.
                unsafe { OSSL_ENCODER_CTX_free(ctx) };
                return ret;
            }
            ret = if isder != 0 {
                // SAFETY: `bp` is live and `p8` is live.
                unsafe { i2d_pkcs8_bio(bp, p8) }
            } else {
                // SAFETY: `bp` is live and `p8` is live.
                unsafe { pem_write_bio_pkcs8(bp, p8) }
            };
            // SAFETY: `p8` is this frame's own.
            unsafe { X509_SIG_free(p8) };
        } else if isder != 0 {
            // SAFETY: `bp` is live, the encoder is `i2d_PKCS8_PRIV_KEY_INFO`'s, `p8inf` is live.
            ret = unsafe { i2d_pkcs8_priv_key_info_bio(bp, p8inf) };
        } else {
            // SAFETY: `bp` is live and `p8inf` is live.
            ret = unsafe { pem_write_bio_pkcs8_priv_key_info(bp, p8inf) };
        }
        // SAFETY: `p8inf` is this frame's own.
        unsafe { PKCS8_PRIV_KEY_INFO_free(p8inf) };
    }
    // SAFETY: `ctx` is this frame's own.
    unsafe { OSSL_ENCODER_CTX_free(ctx) };
    ret
}

/// `IMPLEMENT_PEM_i2d_bio(PKCS8_PRIV_KEY_INFO, …)`'s body — `i2d_PKCS8_PRIV_KEY_INFO_bio`.
///
/// # Safety
/// `bp` a live BIO; `p8inf` live.
unsafe fn i2d_pkcs8_priv_key_info_bio(bp: *mut Bio, p8inf: *const Pkcs8PrivKeyInfo) -> c_int {
    // SAFETY: this wrapper restates `i2d_PKCS8_PRIV_KEY_INFO`'s contract in `I2dOfVoid`'s terms.
    /// # Safety
    /// Installed as an `I2dOfVoid` trampoline: `x` must be the live `Pkcs8PrivKeyInfo`
    /// the enclosing wrapper's caller supplied (cast back here), and `out` must be a
    /// valid output slot per `I2dOfVoid`. The call reinterprets `x`; it does not accept
    /// any other pointee type.
    unsafe extern "C" fn i2d_void(x: *const c_void, out: *mut *mut c_uchar) -> c_int {
        // SAFETY: the caller's contract, restated in the typed encoder's terms.
        unsafe { i2d_PKCS8_PRIV_KEY_INFO(x.cast::<Pkcs8PrivKeyInfo>(), out) }
    }
    let i2d: I2dOfVoid = i2d_void;
    // SAFETY: `bp` is live, `i2d` is the encoder above, `p8inf` is live.
    unsafe { ASN1_i2d_bio(i2d, bp, p8inf.cast::<c_void>()) }
}

/// `IMPLEMENT_PEM_write_bio(PKCS8_PRIV_KEY_INFO, …)`'s body — `PEM_write_bio_PKCS8_PRIV_KEY_INFO`.
///
/// # Safety
/// `bp` a live BIO; `p8inf` live.
unsafe fn pem_write_bio_pkcs8_priv_key_info(bp: *mut Bio, p8inf: *const Pkcs8PrivKeyInfo) -> c_int {
    // SAFETY: this wrapper restates `i2d_PKCS8_PRIV_KEY_INFO`'s contract in `I2dOfVoid`'s terms.
    /// # Safety
    /// Installed as an `I2dOfVoid` trampoline: `x` must be the live `Pkcs8PrivKeyInfo`
    /// the enclosing wrapper's caller supplied (cast back here), and `out` must be a
    /// valid output slot per `I2dOfVoid`. The call reinterprets `x`; it does not accept
    /// any other pointee type.
    unsafe extern "C" fn i2d_void(x: *const c_void, out: *mut *mut c_uchar) -> c_int {
        // SAFETY: the caller's contract, restated in the typed encoder's terms.
        unsafe { i2d_PKCS8_PRIV_KEY_INFO(x.cast::<Pkcs8PrivKeyInfo>(), out) }
    }
    let i2d: I2dOfVoid = i2d_void;
    // SAFETY: every argument is live; the two NULLs are the authority's no-cipher arms.
    unsafe {
        PEM_ASN1_write_bio(
            Some(i2d),
            PEM_STRING_PKCS8INF,
            bp,
            p8inf.cast::<c_void>(),
            ptr::null(),
            ptr::null(),
            0,
            None,
            ptr::null_mut(),
        )
    }
}

/// `IMPLEMENT_PEM_write_bio(PKCS8, X509_SIG, …)`'s body — `PEM_write_bio_PKCS8`.
///
/// # Safety
/// `bp` a live BIO; `p8` live.
unsafe fn pem_write_bio_pkcs8(bp: *mut Bio, p8: *const crate::asn1::x_sig::X509Sig) -> c_int {
    // SAFETY: this wrapper restates `i2d_X509_SIG`'s contract in `I2dOfVoid`'s terms.
    /// # Safety
    /// Installed as an `I2dOfVoid` trampoline: `x` must be the live `X509Sig` the
    /// enclosing wrapper's caller supplied (cast back here), and `out` must be a valid
    /// output slot per `I2dOfVoid`. The call reinterprets `x`; it does not accept any
    /// other pointee type.
    unsafe extern "C" fn i2d_void(x: *const c_void, out: *mut *mut c_uchar) -> c_int {
        // SAFETY: the caller's contract, restated in the typed encoder's terms.
        unsafe { i2d_X509_SIG(x.cast::<crate::asn1::x_sig::X509Sig>(), out) }
    }
    let i2d: I2dOfVoid = i2d_void;
    // SAFETY: every argument is live; the two NULLs are the authority's no-cipher arms.
    unsafe {
        PEM_ASN1_write_bio(
            Some(i2d),
            PEM_STRING_PKCS8,
            bp,
            p8.cast::<c_void>(),
            ptr::null(),
            ptr::null(),
            0,
            None,
            ptr::null_mut(),
        )
    }
}

/// `IMPLEMENT_PEM_d2i_bio(PKCS8, X509_SIG, …)`'s body — `d2i_PKCS8_bio`.
///
/// # Safety
/// `bp` a live BIO.
unsafe fn d2i_pkcs8_bio(bp: *mut Bio) -> *mut crate::asn1::x_sig::X509Sig {
    // SAFETY: `X509_SIG_new` takes no arguments; the wrapper matches `ASN1_d2i_bio`'s `xnew`.
    /// # Safety
    /// Installed as `ASN1_d2i_bio`'s `xnew` constructor: it takes no pointer arguments
    /// and returns either a new, owned `X509_SIG` as `c_void` or NULL on allocation
    /// failure. The caller takes ownership of a non-NULL result.
    unsafe extern "C" fn xnew() -> *mut c_void {
        X509_SIG_new().cast::<c_void>()
    }
    // SAFETY: this wrapper restates `d2i_X509_SIG`'s contract in `D2iOfVoid`'s terms.
    /// # Safety
    /// Installed as a `D2iOfVoid` trampoline: `a` is the output slot, `in_`/`len` the
    /// input buffer per `D2iOfVoid`. On success the decoder writes a newly owned
    /// `X509_SIG` through `a` as `c_void`; the caller owns it. The call reinterprets `a`
    /// as `*mut *mut X509Sig`.
    unsafe extern "C" fn d2i_void(
        a: *mut *mut c_void,
        in_: *mut *const c_uchar,
        len: c_long,
    ) -> *mut c_void {
        // SAFETY: the caller's contract, restated in the typed decoder's terms.
        unsafe { d2i_X509_SIG(a.cast(), in_, len).cast::<c_void>() }
    }
    let d2i: D2iOfVoid = d2i_void;
    // SAFETY: `bp` is live and the two callbacks are the type's own.
    unsafe { ASN1_d2i_bio(xnew, d2i, bp, ptr::null_mut()).cast() }
}

/// `IMPLEMENT_PEM_i2d_bio(PKCS8, X509_SIG, …)`'s body — `i2d_PKCS8_bio`.
///
/// # Safety
/// `bp` a live BIO; `p8` live.
unsafe fn i2d_pkcs8_bio(bp: *mut Bio, p8: *const crate::asn1::x_sig::X509Sig) -> c_int {
    // SAFETY: this wrapper restates `i2d_X509_SIG`'s contract in `I2dOfVoid`'s terms.
    /// # Safety
    /// Installed as an `I2dOfVoid` trampoline: `x` must be the live `X509Sig` the
    /// enclosing wrapper's caller supplied (cast back here), and `out` must be a valid
    /// output slot per `I2dOfVoid`. The call reinterprets `x`; it does not accept any
    /// other pointee type.
    unsafe extern "C" fn i2d_void(x: *const c_void, out: *mut *mut c_uchar) -> c_int {
        // SAFETY: the caller's contract, restated in the typed encoder's terms.
        unsafe { i2d_X509_SIG(x.cast::<crate::asn1::x_sig::X509Sig>(), out) }
    }
    let i2d: I2dOfVoid = i2d_void;
    // SAFETY: `bp` is live, `i2d` is the encoder above, `p8` is live.
    unsafe { ASN1_i2d_bio(i2d, bp, p8.cast::<c_void>()) }
}

/// `int PEM_write_bio_PKCS8PrivateKey_nid(BIO *bp, const EVP_PKEY *x, int nid, const char *kstr,
/// int klen, pem_password_cb *cb, void *u)` — `pem_pk8.c:41-46`.
///
/// The PKCS#5 v1.5 spelling: a PBE `nid` forces `do_pk8pkey`'s legacy `PKCS8_encrypt` arm,
/// because the comment above the authority's `do_pk8pkey` says a `nid` is a PBE algorithm that
/// cannot be fetched.
///
/// # Safety
/// As [`do_pk8pkey`] with `isder = 0` and the PBE `nid`; `enc` is NULL.
#[no_mangle]
pub unsafe extern "C" fn PEM_write_bio_PKCS8PrivateKey_nid(
    bp: *mut Bio,
    x: *const crate::evp::pkey::EvpPkey,
    nid: c_int,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> c_int {
    // SAFETY: every argument is the caller's.
    unsafe { do_pk8pkey(bp, x, 0, nid, ptr::null(), kstr, klen, cb, u, ptr::null()) }
}

/// `int PEM_write_bio_PKCS8PrivateKey(BIO *bp, const EVP_PKEY *x, const EVP_CIPHER *enc, const
/// char *kstr, int klen, pem_password_cb *cb, void *u)` — `pem_pk8.c:48-53`.
///
/// The PKCS#5 v2.0 spelling the `PEM_write_cb_*_PrivateKey` writers' `legacy:` fall-through
/// reaches; it is one of the two dependencies this unit owes `crypto/pem/pem_pkey.c`.
///
/// # Safety
/// As [`do_pk8pkey`] with `isder = 0`, `nid = -1`.
#[no_mangle]
pub unsafe extern "C" fn PEM_write_bio_PKCS8PrivateKey(
    bp: *mut Bio,
    x: *const crate::evp::pkey::EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> c_int {
    // SAFETY: every argument is the caller's.
    unsafe { do_pk8pkey(bp, x, 0, -1, enc, kstr, klen, cb, u, ptr::null()) }
}

/// `int i2d_PKCS8PrivateKey_bio(BIO *bp, const EVP_PKEY *x, const EVP_CIPHER *enc, const char
/// *kstr, int klen, pem_password_cb *cb, void *u)` — `pem_pk8.c:55-60`.
///
/// # Safety
/// As [`do_pk8pkey`] with `isder = 1`, `nid = -1`.
#[no_mangle]
pub unsafe extern "C" fn i2d_PKCS8PrivateKey_bio(
    bp: *mut Bio,
    x: *const crate::evp::pkey::EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> c_int {
    // SAFETY: every argument is the caller's.
    unsafe { do_pk8pkey(bp, x, 1, -1, enc, kstr, klen, cb, u, ptr::null()) }
}

/// `int i2d_PKCS8PrivateKey_nid_bio(BIO *bp, const EVP_PKEY *x, int nid, const char *kstr, int
/// klen, pem_password_cb *cb, void *u)` — `pem_pk8.c:62-67`.
///
/// # Safety
/// As [`do_pk8pkey`] with `isder = 1` and the PBE `nid`; `enc` is NULL.
#[no_mangle]
pub unsafe extern "C" fn i2d_PKCS8PrivateKey_nid_bio(
    bp: *mut Bio,
    x: *const crate::evp::pkey::EvpPkey,
    nid: c_int,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> c_int {
    // SAFETY: every argument is the caller's.
    unsafe { do_pk8pkey(bp, x, 1, nid, ptr::null(), kstr, klen, cb, u, ptr::null()) }
}

/// `EVP_PKEY *d2i_PKCS8PrivateKey_bio(BIO *bp, EVP_PKEY **x, pem_password_cb *cb, void *u)` —
/// `pem_pk8.c:168-203`.
///
/// # Safety
/// `bp` a live BIO; `x` NULL or a writable key slot; `cb` the caller's.
#[no_mangle]
pub unsafe extern "C" fn d2i_PKCS8PrivateKey_bio(
    bp: *mut Bio,
    x: *mut *mut crate::evp::pkey::EvpPkey,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> *mut crate::evp::pkey::EvpPkey {
    let mut psbuf = [0 as c_char; PEM_BUFSIZE as usize + 1];

    // SAFETY: `bp` is live and this is the authority's `d2i_PKCS8_bio`.
    let p8 = unsafe { d2i_pkcs8_bio(bp) };
    if p8.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: `cb` is the caller's or `PEM_def_callback`.
    let klen = match cb {
        // SAFETY: the callback's contract is the header's.
        Some(f) => unsafe { f(psbuf.as_mut_ptr(), PEM_BUFSIZE, 0, u) },
        // SAFETY: the callback contract is `PEM_def_callback`'s.
        None => unsafe { PEM_def_callback(psbuf.as_mut_ptr(), PEM_BUFSIZE, 0, u) },
    };
    if !(0..=PEM_BUFSIZE).contains(&klen) {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::PEM_PK8_185) };
        // SAFETY: `p8` is this frame's own.
        unsafe { X509_SIG_free(p8) };
        return ptr::null_mut();
    }
    // SAFETY: `p8` is live, `psbuf` is this frame's and `klen` its length.
    let p8inf = unsafe { PKCS8_decrypt(p8, psbuf.as_ptr(), klen) };
    // SAFETY: `p8` is this frame's own.
    unsafe { X509_SIG_free(p8) };
    // SAFETY: `psbuf` holds `klen` bytes and cleanse is the authority's.
    unsafe { OPENSSL_cleanse(psbuf.as_mut_ptr().cast::<c_void>(), klen as usize) };
    if p8inf.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: `p8inf` is live and the context is NULL, as `EVP_PKCS82PKEY` passes.
    let ret = unsafe { ossl_evp_pkcs82pkey_ex(p8inf, ptr::null_mut(), ptr::null()) };
    // SAFETY: `p8inf` is this frame's own.
    unsafe { PKCS8_PRIV_KEY_INFO_free(p8inf) };
    if ret.is_null() {
        return ptr::null_mut();
    }
    if !x.is_null() {
        // SAFETY: `x` is a writable slot holding the caller's key.
        unsafe {
            EVP_PKEY_free(*x);
            *x = ret;
        }
    }
    ret
}

/// `static int do_pk8pkey_fp(FILE *fp, const EVP_PKEY *x, int isder, int nid, const EVP_CIPHER
/// *enc, const char *kstr, int klen, pem_password_cb *cb, void *u, const char *propq)` —
/// `pem_pk8.c:235-249`.
///
/// # Safety
/// `fp` a live `FILE *`; the rest as [`do_pk8pkey`].
unsafe fn do_pk8pkey_fp(
    fp: *mut c_void,
    x: *const crate::evp::pkey::EvpPkey,
    isder: c_int,
    nid: c_int,
    enc: *const EvpCipher,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
    propq: *const c_char,
) -> c_int {
    // SAFETY: `fp` is live and `BIO_NOCLOSE` leaves it to the caller.
    let bp = unsafe { BIO_new_fp(fp, BIO_NOCLOSE) };
    if bp.is_null() {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::PEM_PK8_243) };
        return 0;
    }
    // SAFETY: `bp` is live and every other argument is the caller's.
    let ret = unsafe { do_pk8pkey(bp, x, isder, nid, enc, kstr, klen, cb, u, propq) };
    // SAFETY: `bp` is this frame's own.
    unsafe { BIO_free(bp) };
    ret
}

/// `int i2d_PKCS8PrivateKey_fp(FILE *fp, const EVP_PKEY *x, const EVP_CIPHER *enc, const char
/// *kstr, int klen, pem_password_cb *cb, void *u)` — `pem_pk8.c:207-212`.
///
/// # Safety
/// `fp` a live `FILE *`; the rest as [`do_pk8pkey`].
#[no_mangle]
pub unsafe extern "C" fn i2d_PKCS8PrivateKey_fp(
    fp: *mut c_void,
    x: *const crate::evp::pkey::EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> c_int {
    // SAFETY: every argument is the caller's.
    unsafe { do_pk8pkey_fp(fp, x, 1, -1, enc, kstr, klen, cb, u, ptr::null()) }
}

/// `int i2d_PKCS8PrivateKey_nid_fp(FILE *fp, const EVP_PKEY *x, int nid, const char *kstr, int
/// klen, pem_password_cb *cb, void *u)` — `pem_pk8.c:214-219`.
///
/// # Safety
/// `fp` a live `FILE *`; the rest as [`do_pk8pkey_fp`] with `isder = 1` and the PBE `nid`.
#[no_mangle]
pub unsafe extern "C" fn i2d_PKCS8PrivateKey_nid_fp(
    fp: *mut c_void,
    x: *const crate::evp::pkey::EvpPkey,
    nid: c_int,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> c_int {
    // SAFETY: every argument is the caller's.
    unsafe { do_pk8pkey_fp(fp, x, 1, nid, ptr::null(), kstr, klen, cb, u, ptr::null()) }
}

/// `int PEM_write_PKCS8PrivateKey_nid(FILE *fp, const EVP_PKEY *x, int nid, const char *kstr,
/// int klen, pem_password_cb *cb, void *u)` — `pem_pk8.c:221-226`.
///
/// # Safety
/// `fp` a live `FILE *`; the rest as [`do_pk8pkey_fp`] with `isder = 0` and the PBE `nid`.
#[no_mangle]
pub unsafe extern "C" fn PEM_write_PKCS8PrivateKey_nid(
    fp: *mut c_void,
    x: *const crate::evp::pkey::EvpPkey,
    nid: c_int,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> c_int {
    // SAFETY: every argument is the caller's.
    unsafe { do_pk8pkey_fp(fp, x, 0, nid, ptr::null(), kstr, klen, cb, u, ptr::null()) }
}

/// `int PEM_write_PKCS8PrivateKey(FILE *fp, const EVP_PKEY *x, const EVP_CIPHER *enc, const char
/// *kstr, int klen, pem_password_cb *cb, void *u)` — `pem_pk8.c:228-233`.
///
/// # Safety
/// `fp` a live `FILE *`; the rest as [`do_pk8pkey_fp`] with `isder = 0`, `nid = -1`.
#[no_mangle]
pub unsafe extern "C" fn PEM_write_PKCS8PrivateKey(
    fp: *mut c_void,
    x: *const crate::evp::pkey::EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_char,
    klen: c_int,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> c_int {
    // SAFETY: every argument is the caller's.
    unsafe { do_pk8pkey_fp(fp, x, 0, -1, enc, kstr, klen, cb, u, ptr::null()) }
}

/// `EVP_PKEY *d2i_PKCS8PrivateKey_fp(FILE *fp, EVP_PKEY **x, pem_password_cb *cb, void *u)` —
/// `pem_pk8.c:251-264`.
///
/// # Safety
/// `fp` a live `FILE *`; `x` NULL or a writable key slot.
#[no_mangle]
pub unsafe extern "C" fn d2i_PKCS8PrivateKey_fp(
    fp: *mut c_void,
    x: *mut *mut crate::evp::pkey::EvpPkey,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> *mut crate::evp::pkey::EvpPkey {
    // SAFETY: `fp` is live and `BIO_NOCLOSE` leaves it to the caller.
    let bp = unsafe { BIO_new_fp(fp, BIO_NOCLOSE) };
    if bp.is_null() {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::PEM_PK8_258) };
        return ptr::null_mut();
    }
    // SAFETY: `bp` is live and the rest is the caller's.
    let ret = unsafe { d2i_PKCS8PrivateKey_bio(bp, x, cb, u) };
    // SAFETY: `bp` is this frame's own.
    unsafe { BIO_free(bp) };
    ret
}

// ---------------------------------------------------------------------------------------------
// `IMPLEMENT_PEM_rw(PKCS8, X509_SIG, PEM_STRING_PKCS8, X509_SIG)` — `pem_pk8.c:268`.
// ---------------------------------------------------------------------------------------------

/// `(d2i_of_void *)d2i_X509_SIG` — the cast this pair's reader spells.
///
/// # Safety
/// The `void *` arguments must be `d2i_X509_SIG`'s own arguments.
unsafe extern "C" fn d2i_void_x509_sig(
    a: *mut *mut c_void,
    in_: *mut *const c_uchar,
    len: c_long,
) -> *mut c_void {
    // SAFETY: the caller's contract, restated in the typed decoder's terms.
    unsafe { d2i_X509_SIG(a.cast::<*mut X509Sig>(), in_, len).cast::<c_void>() }
}

/// `(i2d_of_void *)i2d_X509_SIG` — the cast this pair's writers spell.
///
/// # Safety
/// `x` must be live and `out` the encoder's own cursor.
unsafe extern "C" fn i2d_void_x509_sig(x: *const c_void, out: *mut *mut c_uchar) -> c_int {
    // SAFETY: the caller's contract, restated in the typed encoder's terms.
    unsafe { i2d_X509_SIG(x.cast::<X509Sig>(), out) }
}

/// `X509_SIG *PEM_read_PKCS8(FILE *fp, X509_SIG **x, pem_password_cb *cb, void *u)` —
/// `crypto/pem/pem_pk8.c:268`'s `IMPLEMENT_PEM_read_fp`.
///
/// # Safety
/// `fp` an open readable stream; `x` the decoder's destination; `cb`/`u` passed to the reader.
#[no_mangle]
pub unsafe extern "C" fn PEM_read_PKCS8(
    fp: *mut c_void,
    x: *mut *mut X509Sig,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> *mut X509Sig {
    // SAFETY: `d2i_X509_SIG` is the decoder and the arguments are the caller's.
    unsafe {
        PEM_ASN1_read(
            d2i_void_x509_sig,
            PEM_STRING_PKCS8,
            fp,
            x.cast::<*mut c_void>(),
            cb,
            u,
        )
    }
    .cast::<X509Sig>()
}

/// `X509_SIG *PEM_read_bio_PKCS8(BIO *bp, X509_SIG **x, pem_password_cb *cb, void *u)` —
/// `crypto/pem/pem_pk8.c:268`'s `IMPLEMENT_PEM_read_bio`.
///
/// # Safety
/// `bp` a live readable BIO; `x` the decoder's destination; `cb`/`u` passed to the reader.
#[no_mangle]
pub unsafe extern "C" fn PEM_read_bio_PKCS8(
    bp: *mut Bio,
    x: *mut *mut X509Sig,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> *mut X509Sig {
    // SAFETY: `d2i_X509_SIG` is the decoder and the arguments are the caller's.
    unsafe {
        PEM_ASN1_read_bio(
            d2i_void_x509_sig,
            PEM_STRING_PKCS8,
            bp,
            x.cast::<*mut c_void>(),
            cb,
            u,
        )
    }
    .cast::<X509Sig>()
}

/// `int PEM_write_PKCS8(FILE *out, const X509_SIG *x)` — `crypto/pem/pem_pk8.c:268`'s
/// `IMPLEMENT_PEM_write_fp`.
///
/// # Safety
/// `out` an open writable stream; `x` a live `X509_SIG`.
#[no_mangle]
pub unsafe extern "C" fn PEM_write_PKCS8(out: *mut c_void, x: *const X509Sig) -> c_int {
    // SAFETY: `i2d_X509_SIG` is the encoder and the arguments are the caller's; the two NULLs are
    // the macro's no-cipher arms.
    unsafe {
        PEM_ASN1_write(
            Some(i2d_void_x509_sig),
            PEM_STRING_PKCS8,
            out,
            x.cast::<c_void>(),
            ptr::null(),
            ptr::null(),
            0,
            None,
            ptr::null_mut(),
        )
    }
}

/// `int PEM_write_bio_PKCS8(BIO *out, const X509_SIG *x)` — `crypto/pem/pem_pk8.c:268`'s
/// `IMPLEMENT_PEM_write_bio`.
///
/// # Safety
/// `out` a live writable BIO; `x` a live `X509_SIG`.
#[no_mangle]
pub unsafe extern "C" fn PEM_write_bio_PKCS8(out: *mut Bio, x: *const X509Sig) -> c_int {
    // SAFETY: `out` and `x` are the caller's.
    unsafe { pem_write_bio_pkcs8(out, x) }
}

// ---------------------------------------------------------------------------------------------
// `IMPLEMENT_PEM_rw(PKCS8_PRIV_KEY_INFO, PKCS8_PRIV_KEY_INFO, PEM_STRING_PKCS8INF,
// PKCS8_PRIV_KEY_INFO)` — `pem_pk8.c:270`.
// ---------------------------------------------------------------------------------------------

/// `(d2i_of_void *)d2i_PKCS8_PRIV_KEY_INFO` — the cast this pair's reader spells.
///
/// # Safety
/// The `void *` arguments must be `d2i_PKCS8_PRIV_KEY_INFO`'s own arguments.
unsafe extern "C" fn d2i_void_p8inf(
    a: *mut *mut c_void,
    in_: *mut *const c_uchar,
    len: c_long,
) -> *mut c_void {
    // SAFETY: the caller's contract, restated in the typed decoder's terms.
    unsafe { d2i_PKCS8_PRIV_KEY_INFO(a.cast::<*mut Pkcs8PrivKeyInfo>(), in_, len).cast::<c_void>() }
}

/// `(i2d_of_void *)i2d_PKCS8_PRIV_KEY_INFO` — the cast this pair's writers spell.
///
/// # Safety
/// `x` must be live and `out` the encoder's own cursor.
unsafe extern "C" fn i2d_void_p8inf(x: *const c_void, out: *mut *mut c_uchar) -> c_int {
    // SAFETY: the caller's contract, restated in the typed encoder's terms.
    unsafe { i2d_PKCS8_PRIV_KEY_INFO(x.cast::<Pkcs8PrivKeyInfo>(), out) }
}

/// `PKCS8_PRIV_KEY_INFO *PEM_read_PKCS8_PRIV_KEY_INFO(FILE *fp, PKCS8_PRIV_KEY_INFO **x,
/// pem_password_cb *cb, void *u)` — `crypto/pem/pem_pk8.c:270`'s `IMPLEMENT_PEM_read_fp`.
///
/// # Safety
/// `fp` an open readable stream; `x` the decoder's destination; `cb`/`u` passed to the reader.
#[no_mangle]
pub unsafe extern "C" fn PEM_read_PKCS8_PRIV_KEY_INFO(
    fp: *mut c_void,
    x: *mut *mut Pkcs8PrivKeyInfo,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> *mut Pkcs8PrivKeyInfo {
    // SAFETY: `d2i_PKCS8_PRIV_KEY_INFO` is the decoder and the arguments are the caller's.
    unsafe {
        PEM_ASN1_read(
            d2i_void_p8inf,
            PEM_STRING_PKCS8INF,
            fp,
            x.cast::<*mut c_void>(),
            cb,
            u,
        )
    }
    .cast::<Pkcs8PrivKeyInfo>()
}

/// `PKCS8_PRIV_KEY_INFO *PEM_read_bio_PKCS8_PRIV_KEY_INFO(BIO *bp, PKCS8_PRIV_KEY_INFO **x,
/// pem_password_cb *cb, void *u)` — `crypto/pem/pem_pk8.c:270`'s `IMPLEMENT_PEM_read_bio`.
///
/// # Safety
/// `bp` a live readable BIO; `x` the decoder's destination; `cb`/`u` passed to the reader.
#[no_mangle]
pub unsafe extern "C" fn PEM_read_bio_PKCS8_PRIV_KEY_INFO(
    bp: *mut Bio,
    x: *mut *mut Pkcs8PrivKeyInfo,
    cb: Option<PemPasswordCb>,
    u: *mut c_void,
) -> *mut Pkcs8PrivKeyInfo {
    // SAFETY: `d2i_PKCS8_PRIV_KEY_INFO` is the decoder and the arguments are the caller's.
    unsafe {
        PEM_ASN1_read_bio(
            d2i_void_p8inf,
            PEM_STRING_PKCS8INF,
            bp,
            x.cast::<*mut c_void>(),
            cb,
            u,
        )
    }
    .cast::<Pkcs8PrivKeyInfo>()
}

/// `int PEM_write_PKCS8_PRIV_KEY_INFO(FILE *out, const PKCS8_PRIV_KEY_INFO *x)` —
/// `crypto/pem/pem_pk8.c:270`'s `IMPLEMENT_PEM_write_fp`.
///
/// # Safety
/// `out` an open writable stream; `x` a live `PKCS8_PRIV_KEY_INFO`.
#[no_mangle]
pub unsafe extern "C" fn PEM_write_PKCS8_PRIV_KEY_INFO(
    out: *mut c_void,
    x: *const Pkcs8PrivKeyInfo,
) -> c_int {
    // SAFETY: `i2d_PKCS8_PRIV_KEY_INFO` is the encoder and the arguments are the caller's; the two
    // NULLs are the macro's no-cipher arms.
    unsafe {
        PEM_ASN1_write(
            Some(i2d_void_p8inf),
            PEM_STRING_PKCS8INF,
            out,
            x.cast::<c_void>(),
            ptr::null(),
            ptr::null(),
            0,
            None,
            ptr::null_mut(),
        )
    }
}

/// `int PEM_write_bio_PKCS8_PRIV_KEY_INFO(BIO *out, const PKCS8_PRIV_KEY_INFO *x)` —
/// `crypto/pem/pem_pk8.c:270`'s `IMPLEMENT_PEM_write_bio`.
///
/// # Safety
/// `out` a live writable BIO; `x` a live `PKCS8_PRIV_KEY_INFO`.
#[no_mangle]
pub unsafe extern "C" fn PEM_write_bio_PKCS8_PRIV_KEY_INFO(
    out: *mut Bio,
    x: *const Pkcs8PrivKeyInfo,
) -> c_int {
    // SAFETY: `out` and `x` are the caller's.
    unsafe { pem_write_bio_pkcs8_priv_key_info(out, x) }
}
