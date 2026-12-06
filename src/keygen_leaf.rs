//! `evp_pkey_keygen` — the provider keygen short-circuit chain, expressed only
//! through `crypto_abi` declarations.
//!
//! The function owns no state: a context that cannot be built, an init that
//! refuses and a parameter array the provider rejects all skip the generation,
//! and all three still return the NULL `pkey`. Because it names no gated
//! module, the SSL tree can call it directly; `evp::pkey` re-exports it for the
//! existing paths.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_void};
use core::ptr;

use crate::crypto_abi::{
    EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_from_name, EVP_PKEY_CTX_set_params, EVP_PKEY_generate,
    EVP_PKEY_keygen_init,
};
use crate::evp_leaf::{EvpPkey, OsslParam};

/// `static EVP_PKEY *evp_pkey_keygen(OSSL_LIB_CTX *libctx, const char *name, const char *propq,
/// const OSSL_PARAM *params)` — `crypto/evp/evp_lib.c:1204`.
///
/// The `EVP_PKEY_CTX` dance folded into one call, and its **short-circuit chain is the contract**:
/// a context that cannot be built, an init that refuses and a parameter array the provider rejects
/// all skip the generation, and all three still return the NULL `pkey`. The `(void)` around the
/// generate is the authority's: a generation that fails inside the context is reported through the
/// error queue and not through this function's answer.
///
/// # Safety
/// `libctx` NULL or live; `name` NUL-terminated; `propq` NULL or NUL-terminated; `params` NULL or a
/// terminated array.
pub(crate) unsafe fn evp_pkey_keygen(
    libctx: *mut c_void,
    name: *const c_char,
    propq: *const c_char,
    params: *const OsslParam,
) -> *mut EvpPkey {
    let mut pkey: *mut EvpPkey = ptr::null_mut();

    // SAFETY: `name` and `propq` are NUL-terminated or NULL.
    let ctx = unsafe { EVP_PKEY_CTX_new_from_name(libctx, name, propq) };
    if !ctx.is_null()
        // SAFETY: `ctx` is live.
        && unsafe { EVP_PKEY_keygen_init(ctx) } > 0
        // SAFETY: `ctx` is live and `params` is a terminated array.
        && unsafe { EVP_PKEY_CTX_set_params(ctx, params) } != 0
    {
        // SAFETY: `ctx` is live and `pkey` is this frame's writable local.
        unsafe { EVP_PKEY_generate(ctx, ptr::addr_of_mut!(pkey)) };
    }

    // SAFETY: `ctx` is NULL or live.
    unsafe { EVP_PKEY_CTX_free(ctx) };
    pkey
}
