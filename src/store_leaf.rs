//! The opaque `OSSL_STORE` handles and the load-callback type that both
//! artifacts compile.
//!
//! The SSL tree opens a store, iterates its INFO records and closes it, but
//! never inspects either structure: the concrete `OsslStoreCtx`/`OsslStoreInfo`
//! layouts and the `OSSL_STORE_LOADER` dispatch stay in the crypto-only
//! `store` tree. `UiMethod` is likewise only ever passed as (a NULL) pointer.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_int, c_void};

// ---------------------------------------------------------------------------
// The public `OSSL_STORE_INFO_*` type numbers — `include/openssl/store.h:157-162`
// ---------------------------------------------------------------------------

/// `#define OSSL_STORE_INFO_NAME 1` — `store.h:157`.
pub const OSSL_STORE_INFO_NAME: c_int = 1;
/// `#define OSSL_STORE_INFO_PARAMS 2` — `store.h:158`.
pub const OSSL_STORE_INFO_PARAMS: c_int = 2;
/// `#define OSSL_STORE_INFO_PUBKEY 3` — `store.h:159`.
pub const OSSL_STORE_INFO_PUBKEY: c_int = 3;
/// `#define OSSL_STORE_INFO_PKEY 4` — `store.h:160`.
pub const OSSL_STORE_INFO_PKEY: c_int = 4;
/// `#define OSSL_STORE_INFO_CERT 5` — `store.h:161`.
pub const OSSL_STORE_INFO_CERT: c_int = 5;
/// `#define OSSL_STORE_INFO_CRL 6` — `store.h:162`.
pub const OSSL_STORE_INFO_CRL: c_int = 6;

/// Opaque `OSSL_STORE_CTX *` as the SSL artifact names it.
#[repr(C)]
pub(crate) struct OsslStoreCtx {
    _opaque: [u8; 0],
}

/// Opaque `OSSL_STORE_INFO *` as the SSL artifact names it.
#[repr(C)]
pub(crate) struct OsslStoreInfo {
    _opaque: [u8; 0],
}

/// Opaque `const UI_METHOD *` as the SSL artifact names it.
#[repr(C)]
pub(crate) struct UiMethodHandle {
    _opaque: [u8; 0],
}

/// `OSSL_STORE_post_process_info_fn` in terms of the opaque info handle.
pub(crate) type StorePostProcessInfoFn =
    unsafe extern "C" fn(*mut OsslStoreInfo, *mut c_void) -> *mut OsslStoreInfo;

const _: () = {
    assert!(core::mem::size_of::<OsslStoreCtx>() == 0);
    assert!(core::mem::align_of::<OsslStoreCtx>() == 1);
    assert!(core::mem::size_of::<OsslStoreInfo>() == 0);
    assert!(core::mem::align_of::<OsslStoreInfo>() == 1);
    assert!(core::mem::size_of::<UiMethodHandle>() == 0);
    assert!(core::mem::align_of::<UiMethodHandle>() == 1);
};
