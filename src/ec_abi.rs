//! Handle-typed exported definitions of the EC accessor ABI.
//!
//! `crypto_abi` declares `EVP_PKEY_get0_EC_KEY`, `EC_KEY_get0_group` and
//! `EC_GROUP_get_curve_name` with the opaque [`EcKeyHandle`]/[`EcGroupHandle`]
//! pointers from `evp_leaf`. The definitions here are the exported symbols those
//! declarations bind to: each names the same handle types, so the declaration and
//! the definition agree under `forensics/tools/abi_signature_manifest.py`, and
//! casts to the concrete `EcKey`/`EcGroup` only inside the boundary. A
//! pointer-to-pointer cast carries no pointee layout obligation, so crossing the
//! boundary asserts nothing about `EcKey`/`EcGroup` layout, which stays private
//! to the gated `ec` tree.
//!
//! The typed implementations remain in `ec::key`, `ec::lib` and
//! `evp::p_legacy_assign` (no longer `#[no_mangle]` themselves); each wrapper
//! below calls the matching typed interior unchanged.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_int;

use crate::evp_leaf::{EcGroupHandle, EcKeyHandle, EvpPkey};

/// `const EC_KEY *EVP_PKEY_get0_EC_KEY(const EVP_PKEY *pkey)` —
/// `crypto/evp/p_legacy.c:85`. The exported symbol `crypto_abi` declares.
///
/// # Safety
///
/// `pkey` must be NULL or a live `EVP_PKEY`; the result is the key it owns or NULL.
#[no_mangle]
pub(crate) unsafe extern "C" fn EVP_PKEY_get0_EC_KEY(pkey: *const EvpPkey) -> *const EcKeyHandle {
    // SAFETY: the caller's contract; the typed interior returns the key `pkey`
    // owns, and a pointer-to-pointer cast asserts no pointee layout.
    unsafe { crate::evp::p_legacy_assign::EVP_PKEY_get0_EC_KEY(pkey).cast::<EcKeyHandle>() }
}

/// `const EC_GROUP *EC_KEY_get0_group(const EC_KEY *key)` —
/// `crypto/ec/ec_key.c:711-714`. The exported symbol `crypto_abi` declares.
///
/// # Safety
///
/// `key` must be NULL or a live `EC_KEY`; a non-NULL result is the group that key
/// owns and remains live with it.
#[no_mangle]
pub(crate) unsafe extern "C" fn EC_KEY_get0_group(key: *const EcKeyHandle) -> *const EcGroupHandle {
    // SAFETY: the caller's contract; the handle names the same `EC_KEY` the typed
    // interior reads, and a pointer-to-pointer cast asserts no pointee layout.
    unsafe {
        crate::ec::key::EC_KEY_get0_group(key.cast::<crate::ec::EcKey>()).cast::<EcGroupHandle>()
    }
}

/// `int EC_GROUP_get_curve_name(const EC_GROUP *group)` —
/// `crypto/ec/ec_lib.c:495-498`. The exported symbol `crypto_abi` declares.
///
/// # Safety
///
/// `group` must be NULL or a live `EC_GROUP`; a NULL group yields `NID_undef`.
#[no_mangle]
pub(crate) unsafe extern "C" fn EC_GROUP_get_curve_name(group: *const EcGroupHandle) -> c_int {
    // SAFETY: the caller's contract; the handle names the same `EC_GROUP` the
    // typed interior reads, and a pointer-to-pointer cast asserts no pointee layout.
    unsafe { crate::ec::lib::EC_GROUP_get_curve_name(group.cast::<crate::ec::EcGroup>()) }
}
