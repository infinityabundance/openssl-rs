//! Phase 8 — the default provider's `OSSL_OP_SKEYMGMT` rows, and the algorithm units behind them.
//!
//! Two registration rows of `providers/defltprov.c`'s `deflt_skeymgmt[]` are published here, in the
//! authority's order: `AES` (with its OID alias `2.16.840.1.101.3.4.1`), whose unit is
//! `providers/implementations/skeymgmt/aes_skmgmt.c`; and `GENERIC-SECRET`, whose unit is
//! `providers/implementations/skeymgmt/generic.c`. Each unit is transcribed **whole** (D327's
//! rule).
//!
//! ## The two units, and why the AES one is four functions
//!
//! `generic.c` is the base: `generic_import` decodes a `raw-bytes` record into a freshly allocated
//! `PROV_SKEY`, `generic_free` releases it, `generic_export` hands the bytes back through the
//! caller's `OSSL_CALLBACK`, and `generic_imp_settable_params` publishes the one-key import list.
//! `aes_skmgmt.c` is a **subclass** built on those four: its `aes_import` calls `generic_import` and
//! then refuses any key whose length is not 16, 24 or 32, stamping `SKEY_TYPE_AES`; its `aes_export`
//! refuses a keydata that is not already stamped `SKEY_TYPE_AES` and otherwise defers to
//! `generic_export`. The two dispatch tables therefore differ in exactly the two slots, and the
//! free/settable slots are the *same function pointers*.
//!
//! ## The one raise, and where it comes from
//!
//! `generic.c` raises once, in the generated import decoder: a second `raw-bytes` record is
//! `PROV_R_REPEATED_PARAMETER`. `aes_skmgmt.c` raises nothing at all — every refusal in it is a
//! bare `return NULL`/`return 0` — so it is deliberately absent from `gen_err_raise_sites.py`, the
//! same way `mdc2_prov.c` and `rsa_meth.c` are.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void, CStr};
use core::ptr;

use crate::context::dispatch::{OsslDispatch, OSSL_DISPATCH_END};
use crate::crypto_abi::{CRYPTO_clear_free, CRYPTO_memdup};
use crate::evp::skeymgmt::{
    OSSL_FUNC_SKEYMGMT_EXPORT, OSSL_FUNC_SKEYMGMT_FREE, OSSL_FUNC_SKEYMGMT_IMPORT,
    OSSL_FUNC_SKEYMGMT_IMP_SETTABLE_PARAMS,
};
use crate::params::{
    OSSL_PARAM_construct_end, OSSL_PARAM_construct_octet_string, OsslParam, END,
    OSSL_PARAM_OCTET_STRING,
};
use crate::provider::activate::OsslAlgorithm;
use crate::provider::cipher::param_octet_string;
use crate::provider::ctx::prov_libctx_of;
use crate::runtime::bio::owned::{CtxDestroy, OwnedCtx};
use crate::runtime::err::{err_sites, raise_site};
use crate::selftest::OsslCallback;

/// `FILE_GENERIC_SKEYMGMT` — the generated unit's own `__FILE__`.
const FILE_GENERIC_SKEYMGMT: *const c_char =
    c"providers/implementations/skeymgmt/generic.c".as_ptr();

/// `OSSL_SKEY_PARAM_RAW_BYTES` — `include/openssl/core_names.h:572`.
const OSSL_SKEY_PARAM_RAW_BYTES: *const c_char = c"raw-bytes".as_ptr();

/// `OSSL_SKEYMGMT_SELECT_SECRET_KEY` — `include/openssl/core_dispatch.h:472`.
const OSSL_SKEYMGMT_SELECT_SECRET_KEY: c_int = 0x02;

/// `SKEY_TYPE_GENERIC` — `include/internal/skey.h:14`.
const SKEY_TYPE_GENERIC: c_int = 1;

/// `SKEY_TYPE_AES` — `include/internal/skey.h:15`.
const SKEY_TYPE_AES: c_int = 2;

/// `struct prov_skey_st` — `include/internal/skey.h:17-31`. A symmetric key is a byte buffer, its
/// length, the library context it was imported in, and the type that says what it is for.
#[repr(C)]
pub(crate) struct ProvSkey {
    /// `OSSL_LIB_CTX *libctx`.
    pub libctx: *mut c_void,
    /// `int type` — `SKEY_TYPE_GENERIC` or `SKEY_TYPE_AES`.
    pub type_: c_int,
    /// `unsigned char *data` / `size_t length`.
    pub data: *mut u8,
    pub length: usize,
}

/// `SKEYMGMT` rows live in the default provider, which is always in a happy state on this build.
#[inline]
fn is_running() -> c_int {
    1
}

// ---------------------------------------------------------------------------------------------
// Ownership of the `PROV_SKEY` block and its secret member
// ---------------------------------------------------------------------------------------------

// SAFETY: (a) `destroy_body` is `generic_free`'s member body, releasing exactly this key's own
// secret buffer once (the clearer accepts the unset NULL) and never the enclosing block, which
// `OwnedCtx` releases; (b) `ProvSkey` is a `#[repr(C)]` record of raw pointers and integers, so an
// all-zero block is a valid `ProvSkey` the body is sound on (`CRYPTO_clear_free(NULL, 0, ...)`).
unsafe impl CtxDestroy for ProvSkey {
    const FILE: *const c_char = FILE_GENERIC_SKEYMGMT;
    const LINE_ALLOC: c_int = 0;
    const LINE_FREE: c_int = 0;

    /// # Safety
    ///
    /// `ptr` is a live, fully constructed `ProvSkey` at `size_of::<ProvSkey>()`, allocated by
    /// `generic_skey_import`'s context constructor through `OwnedCtx::zalloc` (`CRYPTO_zalloc`) and
    /// exclusively owned by the caller, which releases it exactly once. The body is `generic_free`'s
    /// member release: `data` is NULL or this key's own secret buffer of `length` bytes, released by
    /// the authority's cleansing `CRYPTO_clear_free` at `FILE_GENERIC_SKEYMGMT`/`0`. It never
    /// releases the enclosing block, which `OwnedCtx`'s `Drop` releases. An all-zero key is the
    /// constructor's starting state, where the release is a no-op.
    unsafe fn destroy_body(ptr: *mut ProvSkey) {
        // SAFETY: `ptr` is a live key per the trait contract.
        unsafe {
            CRYPTO_clear_free((*ptr).data.cast(), (*ptr).length, FILE_GENERIC_SKEYMGMT, 0);
        }
    }
}

/// `static const OSSL_PARAM generic_skey_import_list[]` — `generic.c:37-40`.
static GENERIC_SKEY_IMPORT_LIST: [OsslParam; 2] =
    [param_octet_string(OSSL_SKEY_PARAM_RAW_BYTES), END];

/// `static int generic_skey_import_decoder(const OSSL_PARAM *p, struct generic_skey_import_st *r)` —
/// `generic.c:48-67`. One key, and a second occurrence of it is `PROV_R_REPEATED_PARAMETER` at
/// `:63`. It returns the single field rather than filling a struct, because the struct has one.
///
/// # Safety
/// `params` is NULL or a key-terminated array.
unsafe fn generic_skey_import_decode(params: *const OsslParam) -> Result<*const OsslParam, ()> {
    let mut raw_bytes: *const OsslParam = ptr::null();
    if params.is_null() {
        return Ok(raw_bytes);
    }
    // SAFETY: the walk stops at the NULL key.
    unsafe {
        let mut p = params;
        while !(*p).key.is_null() {
            if CStr::from_ptr((*p).key).to_bytes()
                == CStr::from_ptr(OSSL_SKEY_PARAM_RAW_BYTES).to_bytes()
            {
                if !raw_bytes.is_null() {
                    raise_site(&err_sites::PROV_GENERIC_SKEYMGMT_63);
                    return Err(());
                }
                raw_bytes = p;
            }
            p = p.add(1);
        }
    }
    Ok(raw_bytes)
}

/// `void generic_free(void *keydata)` — `generic.c:25-34`.
///
/// The authority's body opens with `if (skey == NULL) return;`, and the slot is the provider's
/// **mandatory** `free`: `EVP_SKEY_free` reaches it on the failure arms of `EVP_SKEY_import` and
/// `EVP_SKEY_generate` with `keydata == NULL` (`s_lib.c:207-226`, `skeymgmt_meth.c:42-46`). The
/// guard is therefore a provider-facing ABI contract, not a convenience.
///
/// # Safety
/// `keydata` is NULL or a `PROV_SKEY` this module allocated.
pub(crate) unsafe extern "C" fn generic_free(keydata: *mut c_void) {
    // The explicit guard is the authority's own first line. `OwnedCtx::from_raw` already maps NULL
    // to `None` (and `drop(None)` is a no-op), so this is not fixing a latent dereference -- it is
    // making the NULL tolerance visible at the dispatch boundary, where a C caller and a future
    // reader can both check it.
    if keydata.is_null() {
        return;
    }
    // SAFETY: `keydata` is a live key this module allocated and no other owner has released;
    // `from_raw` runs its `Drop`, which executes the authority's own `generic_free` body (the
    // `CRYPTO_clear_free` of the secret bytes) and the block release.
    drop(unsafe { OwnedCtx::<ProvSkey>::from_raw(keydata.cast::<ProvSkey>()) });
}

/// `void *generic_import(void *provctx, int selection, const OSSL_PARAM params[])` — `generic.c:70-115`.
/// The `goto end` is a labelled block whose single exit releases the half-built key when `ok` is 0.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn generic_import(
    provctx: *mut c_void,
    selection: c_int,
    params: *const OsslParam,
) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        let libctx = prov_libctx_of(provctx);
        let mut ok = 0;

        if is_running() == 0 {
            return ptr::null_mut();
        }

        if (selection & OSSL_SKEYMGMT_SELECT_SECRET_KEY) == 0 {
            return ptr::null_mut();
        }

        let raw_bytes = match generic_skey_import_decode(params) {
            Ok(r) => r,
            Err(()) => return ptr::null_mut(),
        };

        if raw_bytes.is_null() || (*raw_bytes).data_type != OSSL_PARAM_OCTET_STRING {
            return ptr::null_mut();
        }

        // A fresh zeroed `PROV_SKEY` is the authority's own `OPENSSL_zalloc` state, so this is
        // `CRYPTO_zalloc` at the authority's exact size/`file`/`line`; `Drop` reclaims the block at
        // `generic_free`'s own site.
        let Some(generic) = OwnedCtx::<ProvSkey>::zalloc() else {
            return ptr::null_mut();
        };
        let generic_ptr = generic.as_ptr();

        (*generic_ptr).libctx = libctx;

        (*generic_ptr).type_ = SKEY_TYPE_GENERIC;

        'end: {
            (*generic_ptr).data = CRYPTO_memdup(
                (*raw_bytes).data,
                (*raw_bytes).data_size,
                FILE_GENERIC_SKEYMGMT,
                0,
            )
            .cast::<u8>();
            if (*generic_ptr).data.is_null() {
                break 'end;
            }
            (*generic_ptr).length = (*raw_bytes).data_size;
            ok = 1;
        }

        if ok == 0 {
            // `generic`'s `Drop` runs `generic_free`'s body (the member `CRYPTO_clear_free`) and the
            // block release, and the half-built key is never handed out.
            return ptr::null_mut();
        }
        generic.into_raw().cast()
    }
}

/// `const OSSL_PARAM *generic_imp_settable_params(void *provctx)` — `generic.c:117-120`.
///
/// # Safety
/// The dispatch contract; `provctx` is unused.
pub(crate) unsafe extern "C" fn generic_imp_settable_params(
    _provctx: *mut c_void,
) -> *const OsslParam {
    GENERIC_SKEY_IMPORT_LIST.as_ptr()
}

/// `int generic_export(void *keydata, int selection, OSSL_CALLBACK *param_callback, void *cbarg)` —
/// `generic.c:122-145`. The bytes leave through the caller's callback, which is the whole reason
/// `export` returns a status rather than a buffer.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn generic_export(
    keydata: *mut c_void,
    selection: c_int,
    param_callback: Option<OsslCallback>,
    cbarg: *mut c_void,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let gen = keydata.cast::<ProvSkey>();

        if is_running() == 0 || gen.is_null() {
            return 0;
        }

        /* If we use generic SKEYMGMT as a "base class", we shouldn't check the type */
        if (selection & OSSL_SKEYMGMT_SELECT_SECRET_KEY) == 0 {
            return 0;
        }

        let mut params = [END, END];
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_SKEY_PARAM_RAW_BYTES,
            (*gen).data.cast(),
            (*gen).length,
        );
        params[1] = OSSL_PARAM_construct_end();

        match param_callback {
            Some(cb) => cb(params.as_ptr(), cbarg),
            None => 0,
        }
    }
}

/// `static void *aes_import(void *provctx, int selection, const OSSL_PARAM params[])` —
/// `aes_skmgmt.c:20-35`. The generic import, then the AES length rule, then the type stamp.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_import(
    provctx: *mut c_void,
    selection: c_int,
    params: *const OsslParam,
) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        let aes = generic_import(provctx, selection, params).cast::<ProvSkey>();

        if aes.is_null() {
            return ptr::null_mut();
        }

        if (*aes).length != 16 && (*aes).length != 24 && (*aes).length != 32 {
            generic_free(aes.cast());
            return ptr::null_mut();
        }
        (*aes).type_ = SKEY_TYPE_AES;

        aes.cast()
    }
}

/// `static int aes_export(void *keydata, int selection, OSSL_CALLBACK *param_callback, void
/// *cbarg)` — `aes_skmgmt.c:37-46`. A keydata that is not stamped `SKEY_TYPE_AES` is refused
/// outright rather than exported as generic bytes.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_export(
    keydata: *mut c_void,
    selection: c_int,
    param_callback: Option<OsslCallback>,
    cbarg: *mut c_void,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let aes = keydata.cast::<ProvSkey>();

        if aes.is_null() || (*aes).type_ != SKEY_TYPE_AES {
            return 0;
        }

        generic_export(keydata, selection, param_callback, cbarg)
    }
}

/// `const OSSL_DISPATCH ossl_generic_skeymgmt_functions[]` — `generic.c:147-155`.
pub(crate) static GENERIC_SKEYMGMT_FUNCTIONS: [OsslDispatch; 5] = [
    OsslDispatch {
        function_id: OSSL_FUNC_SKEYMGMT_FREE,
        function: generic_free as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_SKEYMGMT_IMPORT,
        function: generic_import as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_SKEYMGMT_EXPORT,
        function: generic_export as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_SKEYMGMT_IMP_SETTABLE_PARAMS,
        function: generic_imp_settable_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_DISPATCH_END,
        function: ptr::null_mut(),
    },
];

/// `const OSSL_DISPATCH ossl_aes_skeymgmt_functions[]` — `aes_skmgmt.c:48-57`. The free and
/// settable slots are `generic.c`'s own function pointers; only the import and export slots differ.
pub(crate) static AES_SKEYMGMT_FUNCTIONS: [OsslDispatch; 5] = [
    OsslDispatch {
        function_id: OSSL_FUNC_SKEYMGMT_FREE,
        function: generic_free as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_SKEYMGMT_IMPORT,
        function: aes_import as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_SKEYMGMT_EXPORT,
        function: aes_export as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_SKEYMGMT_IMP_SETTABLE_PARAMS,
        function: generic_imp_settable_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_DISPATCH_END,
        function: ptr::null_mut(),
    },
];

/// `static const OSSL_ALGORITHM deflt_skeymgmt[]` — `providers/defltprov.c:667-673`, in the
/// authority's order: `AES` first, `GENERIC-SECRET` second.
///
/// **The property definition is `"provider=default"` on both rows**, which is `defltprov.c`'s `ALG`
/// macro (D247).
pub(crate) static DEFLT_SKEYMGMT: [OsslAlgorithm; 3] = [
    OsslAlgorithm {
        // `PROV_NAMES_AES` — the OID alias is part of the row.
        algorithm_names: c"AES:2.16.840.1.101.3.4.1".as_ptr(),
        property_definition: c"provider=default".as_ptr(),
        implementation: AES_SKEYMGMT_FUNCTIONS.as_ptr().cast(),
        algorithm_description: ptr::null(),
    },
    OsslAlgorithm {
        // `PROV_NAMES_GENERIC` — the primary name alone.
        algorithm_names: c"GENERIC-SECRET".as_ptr(),
        property_definition: c"provider=default".as_ptr(),
        implementation: GENERIC_SKEYMGMT_FUNCTIONS.as_ptr().cast(),
        algorithm_description: ptr::null(),
    },
    OsslAlgorithm {
        algorithm_names: ptr::null(),
        property_definition: ptr::null(),
        implementation: ptr::null(),
        algorithm_description: ptr::null(),
    },
];

// OB-3 obligation (b): execute every shared `CtxDestroy` body on an all-zero block.
#[cfg(test)]
crate::runtime::bio::zero_state::zero_state_sweep!(ProvSkey => zero_state_sweep_prov_skey);

#[cfg(test)]
mod tests {
    use super::*;

    /// The provider's mandatory `free` must tolerate NULL: `EVP_SKEY_free` calls it on the
    /// `EVP_SKEY_import`/`EVP_SKEY_generate` failure arms before any key data exists
    /// (`s_lib.c:207-226`, `skeymgmt_meth.c:42-46`). The builtin provider's `generic_free` is the
    /// authority's `generic_free` (`generic.c:25-34`), whose first line is the NULL return.
    ///
    /// This suite does not run under Miri; the negative-control evidence that the call performs no
    /// dereference is that the body returns before `OwnedCtx::from_raw` is reached.
    #[test]
    fn the_builtin_provider_free_tolerates_null() {
        // SAFETY: NULL is admitted by `generic_free`'s contract; the body returns without a
        // dereference and owns/releases nothing.
        unsafe { generic_free(ptr::null_mut()) };
    }
}
