//! Handle-typed exported definitions of the `OSSL_PARAM_BLD_*` ABI.
//!
//! `crypto_abi` declares the four entry points the SSL tree calls with the
//! opaque [`ParamBldHandle`] from `params_leaf`. The definitions here are the
//! exported symbols those declarations bind to: each names the same handle type,
//! so the declaration and the definition agree under
//! `forensics/tools/abi_signature_manifest.py`, and casts to the concrete
//! `crate::params::build::OSSL_PARAM_BLD` only inside the boundary. A pointer
//! cast carries no pointee layout obligation, so crossing the boundary asserts
//! nothing about the builder's layout, which stays private to the gated
//! `params::build` tree.
//!
//! The typed implementations remain in `params::build` (no longer `#[no_mangle]`
//! themselves); each wrapper below calls the matching typed interior unchanged,
//! preserving every allocation, failure and release path.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int};

use crate::evp_leaf::{BigNum, OsslParam};
use crate::params_leaf::ParamBldHandle;

/// `OSSL_PARAM_BLD *OSSL_PARAM_BLD_new(void)`.
#[no_mangle]
pub(crate) extern "C" fn OSSL_PARAM_BLD_new() -> *mut ParamBldHandle {
    crate::params::build::param_bld_new().cast::<ParamBldHandle>()
}

/// `void OSSL_PARAM_BLD_free(OSSL_PARAM_BLD *bld)`.
///
/// # Safety
///
/// `bld` must be NULL or a live builder this library allocated and has not
/// freed.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_PARAM_BLD_free(bld: *mut ParamBldHandle) {
    // SAFETY: the handle names the same builder the typed interior releases; a
    // pointer cast asserts no pointee layout.
    unsafe { crate::params::build::param_bld_free(bld.cast()) }
}

/// `int OSSL_PARAM_BLD_push_BN(OSSL_PARAM_BLD *bld, const char *key, const BIGNUM *bn)`.
///
/// # Safety
///
/// `bld` must be live; `key` must be NUL-terminated; `bn` must be live.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_PARAM_BLD_push_BN(
    bld: *mut ParamBldHandle,
    key: *const c_char,
    bn: *const BigNum,
) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::params::build::param_bld_push_bn(bld.cast(), key, bn) }
}

/// `OSSL_PARAM *OSSL_PARAM_BLD_to_param(OSSL_PARAM_BLD *bld)`.
///
/// # Safety
///
/// `bld` must be live.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_PARAM_BLD_to_param(
    bld: *mut ParamBldHandle,
) -> *mut OsslParam {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::params::build::param_bld_to_param(bld.cast()) }
}
