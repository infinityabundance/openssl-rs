//! Handle-typed exported definitions of the `OSSL_STORE_*` ABI the SSL
//! certificate and URI loaders call.
//!
//! `crypto_abi` declares the nine entry points with the opaque handles from
//! `store_leaf`. The definitions here are the exported symbols those
//! declarations bind to: each names the same handle types, so the declaration
//! and the definition agree under `forensics/tools/abi_signature_manifest.py`,
//! and casts to the concrete `crate::store::store_lib` types happen only inside
//! the boundary. A pointer cast carries no pointee layout obligation.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void};

use crate::store_leaf::{OsslStoreCtx, OsslStoreInfo, StorePostProcessInfoFn, UiMethodHandle};

/// `OSSL_STORE_CTX *OSSL_STORE_open(const char *uri, const UI_METHOD *ui_method,
/// void *ui_data, OSSL_STORE_post_process_info_fn post_process, void *post_process_data)`.
///
/// # Safety
/// `uri` must be NUL-terminated; `ui_method` NULL or a live UI method;
/// `post_process` NULL (`None`) or a function with the authority's contract.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_open(
    uri: *const c_char,
    ui_method: *const UiMethodHandle,
    ui_data: *mut c_void,
    post_process: Option<StorePostProcessInfoFn>,
    post_process_data: *mut c_void,
) -> *mut OsslStoreCtx {
    // SAFETY: both pointer casts assert no pointee layout. The callback's handle
    // type differs only in the pointer type the authority treats as opaque, so the
    // two `extern "C"` function-pointer layouts are identical.
    let typed_cb = post_process.map(|f| unsafe {
        core::mem::transmute::<
            StorePostProcessInfoFn,
            crate::store::store_lib::OsslStorePostProcessInfoFn,
        >(f)
    });
    // SAFETY: the caller's contract.
    unsafe {
        crate::store::store_lib::ossl_store_open(
            uri,
            ui_method.cast::<crate::ui::ui_lib::UiMethod>(),
            ui_data,
            typed_cb,
            post_process_data,
        )
    }
    .cast::<OsslStoreCtx>()
}

/// `OSSL_STORE_INFO *OSSL_STORE_load(OSSL_STORE_CTX *ctx)`.
///
/// # Safety
/// `ctx` must be live.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_load(ctx: *mut OsslStoreCtx) -> *mut OsslStoreInfo {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::store::store_lib::ossl_store_load(ctx.cast()) }.cast::<OsslStoreInfo>()
}

/// `int OSSL_STORE_eof(OSSL_STORE_CTX *ctx)`.
///
/// # Safety
/// `ctx` must be live.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_eof(ctx: *mut OsslStoreCtx) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::store::store_lib::ossl_store_eof(ctx.cast()) }
}

/// `int OSSL_STORE_error(OSSL_STORE_CTX *ctx)`.
///
/// # Safety
/// `ctx` must be live.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_error(ctx: *mut OsslStoreCtx) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::store::store_lib::ossl_store_error(ctx.cast()) }
}

/// `int OSSL_STORE_close(OSSL_STORE_CTX *ctx)`.
///
/// # Safety
/// `ctx` must be NULL or a live store this library allocated and has not freed.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_close(ctx: *mut OsslStoreCtx) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::store::store_lib::ossl_store_close(ctx.cast()) }
}

/// `void OSSL_STORE_INFO_free(OSSL_STORE_INFO *info)`.
///
/// # Safety
/// `info` must be NULL or a live record this library allocated and has not freed.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_INFO_free(info: *mut OsslStoreInfo) {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::store::store_lib::ossl_store_info_free(info.cast()) }
}

/// `X509 *OSSL_STORE_INFO_get0_CERT(const OSSL_STORE_INFO *info)`.
///
/// # Safety
/// `info` must be live and of type `OSSL_STORE_INFO_CERT`.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_INFO_get0_CERT(
    info: *const OsslStoreInfo,
) -> *mut c_void {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::store::store_lib::ossl_store_info_get0_cert(info.cast()) }
}

/// `char *OSSL_STORE_INFO_get0_NAME(const OSSL_STORE_INFO *info)`.
///
/// # Safety
/// `info` must be live and of type `OSSL_STORE_INFO_NAME`.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_INFO_get0_NAME(
    info: *const OsslStoreInfo,
) -> *const c_char {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::store::store_lib::ossl_store_info_get0_name(info.cast()) }
}

/// `int OSSL_STORE_INFO_get_type(const OSSL_STORE_INFO *info)`.
///
/// # Safety
/// `info` must be live.
#[no_mangle]
pub(crate) unsafe extern "C" fn OSSL_STORE_INFO_get_type(info: *const OsslStoreInfo) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::store::store_lib::ossl_store_info_get_type(info.cast()) }
}
