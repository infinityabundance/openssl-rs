//! The stateless part of the HMAC translation unit that both artifacts compile.
//!
//! `HmacCtx` is the authority's `struct hmac_ctx_st`: four pointers and a `plat`
//! `int`, with no `static`/`thread_local!`/`OnceLock` reach of its own. The
//! `static mut STATIC_MD` and the exported `HMAC_*` entry points stay in the
//! crypto-only `crate::mac::hmac`; only the type, its `CtxDestroy` body and the
//! allocator-attribution coordinates it must agree with live here, so the SSL
//! tree can name the handle type and own it through `OwnedCtx`.
//!
//! The `CtxDestroy` body is the authority's `HMAC_CTX_free` member body
//! (`crypto/hmac/hmac.c:177-205`): reset the three contexts, forget the method,
//! then release the three contexts. It reaches only `crypto_abi` declarations,
//! so it is valid in the artifact where `mac::hmac` is gated out.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int};

use crate::bio_owned_leaf::CtxDestroy;
use crate::crypto_abi::{EVP_MD_CTX_free, EVP_MD_CTX_reset};
use crate::evp_leaf::{EvpMd, EvpMdCtx};

/// `crypto/hmac/hmac.c` — the translation unit the crate's allocations and frees
/// are attributed to.
const FILE: *const c_char = c"../../src/openssl-3.6.4/crypto/hmac/hmac.c".as_ptr();

/// `HMAC_CTX_new`'s `OPENSSL_zalloc(sizeof(HMAC_CTX))` (line 166).
const LINE_ZALLOC_CTX: c_int = 166;
/// `HMAC_CTX_free`'s `OPENSSL_free(ctx)` (line 196).
const LINE_FREE_CTX: c_int = 196;

/// `struct hmac_ctx_st` — `crypto/hmac/hmac_local.h:20`.
///
/// `pub` for the reason every internal type in an exported signature is: the
/// twelve exports take an `HMAC_CTX *`, and the authority keeps the struct in an
/// uninstalled header. Every field is `pub(crate)`, so nothing outside the crate
/// can name or reach one.
#[repr(C)]
pub struct HmacCtx {
    /// `const EVP_MD *md` — what the caller last initialised with, and what `_get_md` answers.
    pub(crate) md: *const EvpMd,
    /// `EVP_MD_CTX *md_ctx` — the running context, a copy of `i_ctx` between calls.
    pub(crate) md_ctx: *mut EvpMdCtx,
    /// `EVP_MD_CTX *i_ctx` — the ipad-keyed context, copied into `md_ctx` on each init.
    pub(crate) i_ctx: *mut EvpMdCtx,
    /// `EVP_MD_CTX *o_ctx` — the opad-keyed context, copied into `md_ctx` by `HMAC_Final`.
    pub(crate) o_ctx: *mut EvpMdCtx,
    /// `union { int dummy; ... } plat` — the s390x scratch, an `int` on this profile.
    pub(crate) plat: c_int,
}

// SAFETY: (a) `destroy_body` is the authority's `HMAC_CTX_free` body without the block release:
// it resets the three `EVP_MD_CTX` members and forgets the method, each of which is NULL or
// exclusively owned, and it never releases the enclosing block, which `OwnedCtx` owns.
// `EVP_MD_CTX_reset`/`EVP_MD_CTX_free` accept NULL. (b) an all-zero block is a valid empty
// context (`md` and all three contexts NULL, `plat` zero), which is exactly the state
// `OPENSSL_zalloc` leaves, and both `destroy_body` and the operations on it are sound for it.
unsafe impl CtxDestroy for HmacCtx {
    const FILE: *const c_char = FILE;
    const LINE_ALLOC: c_int = LINE_ZALLOC_CTX;
    const LINE_FREE: c_int = LINE_FREE_CTX;

    /// `HMAC_CTX_free`'s member body: reset the three contexts, forget the method, then release
    /// the three contexts. The block itself is released by `bio_owned_leaf::OwnedCtx`'s `Drop` at
    /// `LINE_FREE_CTX`.
    /// `CtxDestroy::destroy_body` for `HmacCtx`: the three `EVP_MD_CTX`
    /// members reset and released, in the authority's order.
    ///
    /// # Safety
    /// `ptr` must be a live `HmacCtx` this crate allocated through the `CRYPTO_*`
    /// seam and not yet released. Each `EVP_MD_CTX` member is NULL or live and is
    /// released exactly once; the enclosing block is never released here, which
    /// `OwnedCtx`'s `Drop` frees.
    unsafe fn destroy_body(ptr: *mut HmacCtx) {
        // SAFETY: `ptr` is a live context per the owner's contract; the three members are NULL
        // or live, and the order is the authority's (reset before forgetting the method).
        unsafe {
            EVP_MD_CTX_reset((*ptr).i_ctx);
            EVP_MD_CTX_reset((*ptr).o_ctx);
            EVP_MD_CTX_reset((*ptr).md_ctx);
            (*ptr).md = core::ptr::null();
        }
        // SAFETY: each pointer is NULL or a live context this object owns; this is their single
        // release, and the enclosing block is released separately by `OwnedCtx`.
        unsafe {
            EVP_MD_CTX_free((*ptr).i_ctx);
            EVP_MD_CTX_free((*ptr).o_ctx);
            EVP_MD_CTX_free((*ptr).md_ctx);
        }
    }
}

// Pin the moved struct's layout in pointer-width terms, as the authority's
// `struct hmac_ctx_st` is four pointers followed by the `plat` `int`.
const _: () = {
    const P: usize = core::mem::size_of::<*const ()>();
    assert!(core::mem::align_of::<HmacCtx>() == core::mem::align_of::<*const ()>());
    assert!(core::mem::offset_of!(HmacCtx, md) == 0);
    assert!(core::mem::offset_of!(HmacCtx, md_ctx) == P);
    assert!(core::mem::offset_of!(HmacCtx, i_ctx) == 2 * P);
    assert!(core::mem::offset_of!(HmacCtx, o_ctx) == 3 * P);
    assert!(core::mem::offset_of!(HmacCtx, plat) == 4 * P);
};
