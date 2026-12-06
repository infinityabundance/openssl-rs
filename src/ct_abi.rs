//! Handle-typed exported definitions of the `CTLOG_STORE_*` ABI the SSL tree
//! calls.
//!
//! `crypto_abi` declares the four entry points with the opaque
//! [`CtlogStoreHandle`] from `ct_leaf`. The definitions here are the exported
//! symbols those declarations bind to: each names the same handle type, so the
//! declaration and the definition agree under
//! `forensics/tools/abi_signature_manifest.py`, and casts to the concrete
//! `crate::ct::ct_log::CtlogStore` only inside the boundary. A pointer cast
//! carries no pointee layout obligation.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void};

use crate::ct_leaf::CtlogStoreHandle;

/// `CTLOG_STORE *CTLOG_STORE_new_ex(OSSL_LIB_CTX *libctx, const char *propq)`.
///
/// # Safety
/// `libctx` must be NULL or a live library context; `propq` NULL or
/// NUL-terminated.
#[no_mangle]
pub(crate) unsafe extern "C" fn CTLOG_STORE_new_ex(
    libctx: *mut c_void,
    propq: *const c_char,
) -> *mut CtlogStoreHandle {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::ct::ct_log::CTLOG_STORE_new_ex(libctx, propq) }.cast::<CtlogStoreHandle>()
}

/// `void CTLOG_STORE_free(CTLOG_STORE *store)`.
///
/// # Safety
/// `store` must be NULL or a live store this library allocated and has not
/// freed.
#[no_mangle]
pub(crate) unsafe extern "C" fn CTLOG_STORE_free(store: *mut CtlogStoreHandle) {
    // SAFETY: the handle names the same store the typed interior releases; a
    // pointer cast asserts no pointee layout.
    unsafe { crate::ct::ct_log::CTLOG_STORE_free(store.cast()) }
}

/// `int CTLOG_STORE_load_file(CTLOG_STORE *store, const char *file)`.
///
/// # Safety
/// `store` must be live; `file` must be NUL-terminated.
#[no_mangle]
pub(crate) unsafe extern "C" fn CTLOG_STORE_load_file(
    store: *mut CtlogStoreHandle,
    file: *const c_char,
) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::ct::ct_log::CTLOG_STORE_load_file(store.cast(), file) }
}

/// `int CTLOG_STORE_load_default_file(CTLOG_STORE *store)`.
///
/// # Safety
/// `store` must be live.
#[no_mangle]
pub(crate) unsafe extern "C" fn CTLOG_STORE_load_default_file(
    store: *mut CtlogStoreHandle,
) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::ct::ct_log::CTLOG_STORE_load_default_file(store.cast()) }
}
