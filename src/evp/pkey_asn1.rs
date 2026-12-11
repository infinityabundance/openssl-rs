//! Phase 7.4c-ii — `crypto/asn1/ameth_lib.c`: the `EVP_PKEY_ASN1_METHOD` registry and its accessors.
//!
//! Twenty-six exports, and this file lands all twenty-six: the eight accessors — `get_count`,
//! `get0`, `add0`, `add_alias`, `get0_info`, `new`, `copy` and `free` — the fifteen
//! `EVP_PKEY_asn1_set_*` mutators, the two `find` functions and `get0_asn1`.
//!
//! ## The struct is forty-one members and the order is the ABI
//!
//! It is `include/crypto/asn1.h`'s `struct evp_pkey_asn1_method_st`, and the reason it lives here
//! rather than in Phase 8 is worth stating once: the typedef is in `include/openssl/types.h`, the
//! **body** is in an *internal* header that is not installed, and the exported accessors are declared
//! in `evp.h`. So the ownership atlas sees `evp.h`, assigns the accessors to this stratum, and this
//! stratum must define the struct to implement its own exports — exactly as it defines `EvpPkeyCtx`
//! to implement `pmeth_lib.c`'s. What is Phase 8's is the twelve `ossl_<alg>_asn1_meth` **objects**
//! that populate `standard_methods[]` (D163, D165), and only the two `find` functions touch that
//! table.
//!
//! Thirty-six of the forty-one members are function-pointer types. `ABI-PROTOTYPE` cannot see them,
//! because they are fields and not exports, and D170 records two real defects of exactly that shape
//! in this project. The check D170 named as missing is `forensics/tools/dispatch_court.py`, which
//! landed as D180 and compares every Rust function-type alias against the authority's
//! `OSSL_CORE_MAKE_FUNC` typedef on both its first run and every run after.
//!
//! ## The two flags, and the check `add0` makes that nothing else does
//!
//! ```text
//! ASN1_PKEY_ALIAS    0x1
//! ASN1_PKEY_DYNAMIC  0x2      set by `new`, and the only thing `free` frees on
//! ```
//!
//! `add0` refuses an entry whose `pem_str` and `ASN1_PKEY_ALIAS` disagree — an alias must have no
//! PEM string and a non-alias must have one — with `ERR_R_PASSED_INVALID_ARGUMENT`, because letting
//! one through "may lead to a corrupt ASN1 method table". That is the only validation in the file,
//! and it is a *pair* of conditions rather than one.
//!
//! ## `copy` copies the function pointers and restores five fields
//!
//! `*dst = *src` then five restores, and the authority's comment says why: "We only copy the function
//! pointers so restore the other values". So `dst` keeps its own `pkey_id`, `pkey_base_id`,
//! `pkey_flags`, `pem_str` and `info` — the owned strings and the identity — and takes everything
//! else from `src`. A transcription that copied the whole struct would alias `src`'s strings into
//! `dst` and then free them twice.
//!
//! ## The two `find` functions: all fifteen rows, and the engine arm that cannot fire
//!
//! `pkey_asn1_find` asks `app_methods` first and then `standard_methods[]`, which D353 populated
//! with eleven of the authority's fifteen rows and **D372 completes to all fifteen** by landing
//! `crypto/ec/ecx_meth.c`'s four. So `EVP_PKEY_asn1_find`/`_find_str` answer the authority's own
//! method for every legacy type including `EVP_PKEY_X25519`, `_X448`, `_ED25519` and `_ED448`, and
//! `EVP_PKEY_type` answers their NIDs; the withheld-row narrowing D353 recorded at
//! [`STANDARD_METHODS`] and in `docs/DECISIONS.md` is gone. Both functions are defined rather than
//! withheld, for the reason the whole project defines rather than withholds: a consumer that calls
//! them must link, and the answer is right in every state this crate can reach.
//!
//! The engine arm is **absent and cannot fire**. `OPENSSL_NO_ENGINE` is undefined in this profile, so
//! the authority's `ENGINE_get_pkey_asn1_meth_engine` / `ENGINE_pkey_asn1_find_str` /
//! `ENGINE_init` / `ENGINE_free` calls are compiled *in*; `ENGINE` is Phase 13's, so this crate has no
//! engine type, no engine registry and no way to register one. A consumer that calls `ENGINE_add`
//! fails to link before it can reach this state, and with no engine registered the authority's own
//! arm answers NULL too — which is why the crate's transcription writes the `*pe = NULL` that
//! follows it and nothing else, and why the answer is identical rather than approximate.
//!
//! `EVP_PKEY_get0_asn1` is `return pkey->ameth;` with no NULL test. `pkey_set_type` now sets the
//! field from this table for every type the crate carries, so it answers the authority's own method
//! for the eleven rows and NULL for a provider key or a blank one -- the states the authority also
//! answers NULL for.
//!
//! ## The fifteen mutators, and why their signatures are the whole of their contract
//!
//! Each of `EVP_PKEY_asn1_set_*` is a list of field assignments and nothing else: no validation, no
//! allocation, no reference counting and no return value. That is worth stating as a group, because
//! it means the whole of their contract is the **parameter list** — fifteen signatures of one to six
//! function-pointer parameters each, where a wrong argument order or a missing `const` is invisible
//! to every court until a provider object built with them is driven. That is D170's class, and it is
//! the reason these are transcribed against `include/openssl/evp.h:1642-1748` one parameter at a
//! time rather than written from the struct's member order.
//!
//! Two details of the group are contract rather than style. `set_item` assigns `item_sign` **before**
//! `item_verify`, which is the reverse of its parameter order — nothing can observe the order, and
//! copying it is still right, because a reader who "tidied" it would be editing the authority.
//! `set_public_check` and `set_param_check` name their parameter `pkey_pub_check` /
//! `pkey_param_check` and store it in `pkey_public_check` / `pkey_param_check`.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr;
use std::sync::{Mutex, MutexGuard};

use crate::asn1::layout::{Asn1Item, Asn1Pctx, Asn1String};
use crate::crypto_abi::{CRYPTO_free, CRYPTO_strdup};
use crate::evp::digest::EvpMdCtx;
use crate::evp::keymgmt::KeymgmtImportFn;
use crate::evp::pkey::EvpPkey;
use crate::runtime::bio::owned::{CtxDestroy, OwnedCtx};
use crate::runtime::bio::sys::strlen;
use crate::runtime::bio::Bio;
use crate::runtime::err::{err_sites, raise_site};
use crate::runtime::stack::{
    OPENSSL_sk_find, OPENSSL_sk_new, OPENSSL_sk_num, OPENSSL_sk_push, OPENSSL_sk_sort,
    OPENSSL_sk_value, OpenSslStack,
};
use crate::runtime::str::OPENSSL_strncasecmp;
use crate::selftest::OsslCallback;

/// `ASN1_PKEY_ALIAS` — `include/openssl/evp.h:1603`. `pub(crate)` because the `rsa_ameth.c`,
/// `dsa_ameth.c`, `ec_ameth.c` and `ecx_meth.c` method objects set it.
pub(crate) const ASN1_PKEY_ALIAS: c_long = 0x1;
/// `ASN1_PKEY_DYNAMIC` — `include/openssl/evp.h:1604`.
pub(crate) const ASN1_PKEY_DYNAMIC: c_long = 0x2;

// ---------------------------------------------------------------------------------------------
// The four types this module names that the crate had left as placeholders, plus one
// re-export that is still one.
//
// Each of the four was `#[repr(C)]` and empty, which is this crate's documented idiom for a
// type that appears in a signature — here, in a struct's member — before its body is. That
// was honest while the bodies were Phase 10's; now that the authority units defining them
// have crate modules, a placeholder would be a second, divergent declaration, so the
// canonical definition is re-exported instead (D348's rule for `X509Algor`, extended to the
// other three by D349).
//
// `Asn1BitString` is the fifth and is deliberately **not** made real here: the authority's
// `ASN1_BIT_STRING` is a `typedef` of the same `struct asn1_string_st` as `ASN1_STRING`, and
// the crate writes every `ASN1_BIT_STRING *` it *takes* as `*mut Asn1String`
// (`src/asn1/bitstr.rs`). This name survives only for the two `item_sign`/`item_verify`
// callback signatures below, where a distinct type name is wanted and no field is read; it is
// not this slice's and D349 records it.
// ---------------------------------------------------------------------------------------------

/// `PKCS8_PRIV_KEY_INFO` — `include/crypto/x509.h:291-297`, re-exported.
///
/// The `priv_decode`/`priv_encode` callback signatures below name `PKCS8_PRIV_KEY_INFO *`;
/// the canonical definition and its offsets live in [`crate::asn1::p8_pkey`] (D349).
pub use crate::asn1::p8_pkey::Pkcs8PrivKeyInfo;
/// `X509_ALGOR` — the authority's own definition, re-exported (D348).
///
/// The fifteen `EVP_PKEY_asn1_set_*` signatures below name `X509_ALGOR *` and nothing here ever
/// dereferences one; until `src/asn1/x_algor.rs` landed, that was reason enough for a placeholder.
/// With the real item in the crate the placeholder would be a second, divergent declaration, so
/// the canonical struct is re-exported instead.
pub use crate::asn1::x_algor::X509Algor;
/// `X509_SIG_INFO` — `include/crypto/x509.h:50-59`, re-exported.
///
/// The `sig_print` callback signature below names `X509_SIG_INFO *`; the canonical definition
/// and its offsets live in [`crate::x509::x509_set`] (D349).
pub use crate::x509::x509_set::X509SigInfo;
/// `X509_PUBKEY` — `crypto/x509/x_pubkey.c:31-43`'s `struct X509_pubkey_st`, re-exported.
///
/// The `pub_encode`/`pub_decode` callback signatures below name `X509_PUBKEY *`; the
/// canonical definition and its offsets live in [`crate::x509::x_pubkey`] (D349).
pub use crate::x509::x_pubkey::X509Pubkey;
/// `ASN1_BIT_STRING` — Phase 5's object, and the one of the five whose body is in a header this
/// project has already read.
#[repr(C)]
pub struct Asn1BitString {
    _private: [u8; 0],
}

/// `struct evp_pkey_asn1_method_st` — `include/crypto/asn1.h:23-89`, forty-one members in ABI order.
#[repr(C)]
pub struct EvpPkeyAsn1Method {
    /// `int pkey_id`.
    pub(crate) pkey_id: c_int,
    /// `int pkey_base_id`.
    pub(crate) pkey_base_id: c_int,
    /// `unsigned long pkey_flags`.
    pub(crate) pkey_flags: c_long,
    /// `char *pem_str` — owned when `ASN1_PKEY_DYNAMIC` is set.
    pub(crate) pem_str: *mut c_char,
    /// `char *info` — owned on the same condition.
    pub(crate) info: *mut c_char,
    /// `int (*pub_decode)(EVP_PKEY *, const X509_PUBKEY *)`.
    pub(crate) pub_decode: Option<unsafe extern "C" fn(*mut EvpPkey, *const X509Pubkey) -> c_int>,
    /// `int (*pub_encode)(X509_PUBKEY *, const EVP_PKEY *)`.
    pub(crate) pub_encode: Option<unsafe extern "C" fn(*mut X509Pubkey, *const EvpPkey) -> c_int>,
    /// `int (*pub_cmp)(const EVP_PKEY *, const EVP_PKEY *)`.
    pub(crate) pub_cmp: Option<unsafe extern "C" fn(*const EvpPkey, *const EvpPkey) -> c_int>,
    /// `int (*pub_print)(BIO *, const EVP_PKEY *, int, ASN1_PCTX *)`.
    pub(crate) pub_print:
        Option<unsafe extern "C" fn(*mut Bio, *const EvpPkey, c_int, *mut Asn1Pctx) -> c_int>,
    /// `int (*priv_decode)(EVP_PKEY *, const PKCS8_PRIV_KEY_INFO *)`.
    pub(crate) priv_decode:
        Option<unsafe extern "C" fn(*mut EvpPkey, *const Pkcs8PrivKeyInfo) -> c_int>,
    /// `int (*priv_encode)(PKCS8_PRIV_KEY_INFO *, const EVP_PKEY *)`.
    pub(crate) priv_encode:
        Option<unsafe extern "C" fn(*mut Pkcs8PrivKeyInfo, *const EvpPkey) -> c_int>,
    /// `int (*priv_print)(BIO *, const EVP_PKEY *, int, ASN1_PCTX *)`.
    pub(crate) priv_print:
        Option<unsafe extern "C" fn(*mut Bio, *const EvpPkey, c_int, *mut Asn1Pctx) -> c_int>,
    /// `int (*pkey_size)(const EVP_PKEY *)`.
    pub(crate) pkey_size: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    /// `int (*pkey_bits)(const EVP_PKEY *)`.
    pub(crate) pkey_bits: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    /// `int (*pkey_security_bits)(const EVP_PKEY *)`.
    pub(crate) pkey_security_bits: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    /// `int (*param_decode)(EVP_PKEY *, const unsigned char **, int)`.
    pub(crate) param_decode:
        Option<unsafe extern "C" fn(*mut EvpPkey, *mut *const u8, c_int) -> c_int>,
    /// `int (*param_encode)(const EVP_PKEY *, unsigned char **)`.
    pub(crate) param_encode: Option<unsafe extern "C" fn(*const EvpPkey, *mut *mut u8) -> c_int>,
    /// `int (*param_missing)(const EVP_PKEY *)`.
    pub(crate) param_missing: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    /// `int (*param_copy)(EVP_PKEY *, const EVP_PKEY *)`.
    pub(crate) param_copy: Option<unsafe extern "C" fn(*mut EvpPkey, *const EvpPkey) -> c_int>,
    /// `int (*param_cmp)(const EVP_PKEY *, const EVP_PKEY *)`.
    pub(crate) param_cmp: Option<unsafe extern "C" fn(*const EvpPkey, *const EvpPkey) -> c_int>,
    /// `int (*param_print)(BIO *, const EVP_PKEY *, int, ASN1_PCTX *)`.
    pub(crate) param_print:
        Option<unsafe extern "C" fn(*mut Bio, *const EvpPkey, c_int, *mut Asn1Pctx) -> c_int>,
    /// `int (*sig_print)(BIO *, const X509_ALGOR *, const ASN1_STRING *, int, ASN1_PCTX *)`.
    pub(crate) sig_print: Option<
        unsafe extern "C" fn(
            *mut Bio,
            *const X509Algor,
            *const Asn1String,
            c_int,
            *mut Asn1Pctx,
        ) -> c_int,
    >,
    /// `void (*pkey_free)(EVP_PKEY *)`.
    pub(crate) pkey_free: Option<unsafe extern "C" fn(*mut EvpPkey)>,
    /// `int (*pkey_ctrl)(EVP_PKEY *, int, long, void *)`.
    pub(crate) pkey_ctrl:
        Option<unsafe extern "C" fn(*mut EvpPkey, c_int, c_long, *mut c_void) -> c_int>,
    /// `int (*old_priv_decode)(EVP_PKEY *, const unsigned char **, int)`.
    pub(crate) old_priv_decode:
        Option<unsafe extern "C" fn(*mut EvpPkey, *mut *const u8, c_int) -> c_int>,
    /// `int (*old_priv_encode)(const EVP_PKEY *, unsigned char **)`.
    pub(crate) old_priv_encode: Option<unsafe extern "C" fn(*const EvpPkey, *mut *mut u8) -> c_int>,
    /// `int (*item_verify)(EVP_MD_CTX *, const ASN1_ITEM *, const void *, const X509_ALGOR *,
    /// const ASN1_BIT_STRING *, EVP_PKEY *)`.
    pub(crate) item_verify: Option<
        unsafe extern "C" fn(
            *mut EvpMdCtx,
            *const Asn1Item,
            *const c_void,
            *const X509Algor,
            *const Asn1BitString,
            *mut EvpPkey,
        ) -> c_int,
    >,
    /// `int (*item_sign)(EVP_MD_CTX *, const ASN1_ITEM *, const void *, X509_ALGOR *, X509_ALGOR *,
    /// ASN1_BIT_STRING *)`.
    pub(crate) item_sign: Option<
        unsafe extern "C" fn(
            *mut EvpMdCtx,
            *const Asn1Item,
            *const c_void,
            *mut X509Algor,
            *mut X509Algor,
            *mut Asn1BitString,
        ) -> c_int,
    >,
    /// `int (*siginf_set)(X509_SIG_INFO *, const X509_ALGOR *, const ASN1_STRING *)`.
    pub(crate) siginf_set: Option<
        unsafe extern "C" fn(*mut X509SigInfo, *const X509Algor, *const Asn1String) -> c_int,
    >,
    /// `int (*pkey_check)(const EVP_PKEY *)`.
    pub(crate) pkey_check: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    /// `int (*pkey_public_check)(const EVP_PKEY *)`.
    pub(crate) pkey_public_check: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    /// `int (*pkey_param_check)(const EVP_PKEY *)`.
    pub(crate) pkey_param_check: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    /// `int (*set_priv_key)(EVP_PKEY *, const unsigned char *, size_t)`.
    pub(crate) set_priv_key: Option<unsafe extern "C" fn(*mut EvpPkey, *const u8, usize) -> c_int>,
    /// `int (*set_pub_key)(EVP_PKEY *, const unsigned char *, size_t)`.
    pub(crate) set_pub_key: Option<unsafe extern "C" fn(*mut EvpPkey, *const u8, usize) -> c_int>,
    /// `int (*get_priv_key)(const EVP_PKEY *, unsigned char *, size_t *)`.
    pub(crate) get_priv_key:
        Option<unsafe extern "C" fn(*const EvpPkey, *mut u8, *mut usize) -> c_int>,
    /// `int (*get_pub_key)(const EVP_PKEY *, unsigned char *, size_t *)`.
    pub(crate) get_pub_key:
        Option<unsafe extern "C" fn(*const EvpPkey, *mut u8, *mut usize) -> c_int>,
    /// `size_t (*dirty_cnt)(const EVP_PKEY *)`.
    pub(crate) dirty_cnt: Option<unsafe extern "C" fn(*const EvpPkey) -> usize>,
    /// `int (*export_to)(const EVP_PKEY *, void *, OSSL_FUNC_keymgmt_import_fn *, OSSL_LIB_CTX *,
    /// const char *)`.
    pub(crate) export_to: Option<
        unsafe extern "C" fn(
            *const EvpPkey,
            *mut c_void,
            Option<KeymgmtImportFn>,
            *mut c_void,
            *const c_char,
        ) -> c_int,
    >,
    /// `OSSL_CALLBACK *import_from` — and `OsslCallback` is `selftest`'s canonical declaration of
    /// the authority's `OSSL_CALLBACK`, reused rather than redeclared because two aliases of one
    /// name in one crate shadow each other in `ABI-PROTOTYPE`'s alias table.
    pub(crate) import_from: Option<OsslCallback>,
    /// `int (*copy)(EVP_PKEY *, EVP_PKEY *)`.
    pub(crate) copy: Option<unsafe extern "C" fn(*mut EvpPkey, *mut EvpPkey) -> c_int>,
    /// `int (*priv_decode_ex)(EVP_PKEY *, const PKCS8_PRIV_KEY_INFO *, OSSL_LIB_CTX *,
    /// const char *)`.
    pub(crate) priv_decode_ex: Option<
        unsafe extern "C" fn(
            *mut EvpPkey,
            *const Pkcs8PrivKeyInfo,
            *mut c_void,
            *const c_char,
        ) -> c_int,
    >,
}

/// `ENGINE` — the real engine object.
///
/// This was once an opaque placeholder, declared before Phase 13 landed the engine
/// framework. The body now exists as [`crate::evp_leaf::Engine`], so this is a re-export:
/// every `evp` signature that names `Engine` denotes the one engine type the registry
/// allocates.
pub use crate::evp_leaf::Engine;

// SAFETY: every `EVP_PKEY_ASN1_METHOD` the `standard_methods[]` table names is an immutable
// compile-time object whose pointer members are function addresses or string literals and whose
// scalar members are the authority's own values; nothing in the crate writes one after
// initialisation, so sharing a reference across threads is sound. 8.8 needs this to declare the
// eleven `ossl_<alg>_asn1_meth` objects as `static`s, which is what gives each a single address
// the table rows and the `d2i_dhp`-style identity comparisons can agree on.
unsafe impl Sync for EvpPkeyAsn1Method {}

/// `standard_methods[]` — `crypto/asn1/ameth_lib.c`'s table, from `crypto/asn1/standard_methods.h`.
///
/// **All fifteen of the authority's rows, over all eleven of its named objects**, in ascending
/// `pkey_id` order, which `OBJ_bsearch_ameth` requires. D353 landed eleven of them and withheld the
/// four `crypto/ec/ecx_meth.c` rows (`EVP_PKEY_X25519` 1034, `_X448` 1035, `_ED25519` 1087,
/// `_ED448` 1088) under `docs/SECURITY_DIVERGENCE_POLICY.md`'s `D-PKEY-AMETH-3`; **D372 lands
/// `crypto/ec/ecx_meth.c` and its four rows**, so `EVP_PKEY_asn1_find`/`_find_str` answer the
/// authority's own objects for the four ECX types, `EVP_PKEY_type` answers their NIDs,
/// `EVP_PKEY_asn1_get0(10)` answers `&ossl_ecx25519_asn1_meth` where it used to answer
/// `ossl_sm2_asn1_meth`, and this table has no narrowing left. Every row is the authority's object
/// by address.
///
/// The count `EVP_PKEY_asn1_get_count` reports is this table's length plus the application count,
/// which is the authority's own arithmetic.
pub const STANDARD_METHODS: [*const EvpPkeyAsn1Method; 15] = [
    &raw const crate::rsa::ameth::ossl_rsa_asn1_meths[0],
    &raw const crate::rsa::ameth::ossl_rsa_asn1_meths[1],
    &raw const crate::dh::ameth::ossl_dh_asn1_meth,
    &raw const crate::dsa::ameth::ossl_dsa_asn1_meths[0],
    &raw const crate::dsa::ameth::ossl_dsa_asn1_meths[1],
    &raw const crate::dsa::ameth::ossl_dsa_asn1_meths[2],
    &raw const crate::dsa::ameth::ossl_dsa_asn1_meths[3],
    &raw const crate::ec::ameth::ossl_eckey_asn1_meth,
    &raw const crate::rsa::ameth::ossl_rsa_pss_asn1_meth,
    &raw const crate::dh::ameth::ossl_dhx_asn1_meth,
    &raw const crate::ec::ecx_meth::ossl_ecx25519_asn1_meth,
    &raw const crate::ec::ecx_meth::ossl_ecx448_asn1_meth,
    &raw const crate::ec::ecx_meth::ossl_ed25519_asn1_meth,
    &raw const crate::ec::ecx_meth::ossl_ed448_asn1_meth,
    &raw const crate::ec::ameth::ossl_sm2_asn1_meth,
];

/// `app_methods` — the application-registered methods, sorted by `ameth_cmp`.
///
/// The authority declares a bare stack pointer and mutates it with no synchronisation. In Rust
/// that is a data race (and therefore UB) as soon as two threads call `EVP_PKEY_asn1_add0` or
/// read the table while another thread registers, so the slot and every stack operation on it
/// are serialised by one mutex, exactly as `x509_vpm.rs` serialises its parameter table. The
/// lock is never held across a caller-supplied callback: `ameth_cmp` is this module's own
/// comparator and the stack helpers are internal. A registration's caller still owns `ameth`
/// and must keep it alive (and unmodified) for as long as it remains registered.
struct AppMethods {
    stack: *mut OpenSslStack,
}

// SAFETY: `stack` is only dereferenced while `APP_METHODS` is locked, and the stack it names is
// only mutated under that lock. The method pointers it holds are caller-owned objects.
unsafe impl Send for AppMethods {}

static APP_METHODS: Mutex<AppMethods> = Mutex::new(AppMethods {
    stack: ptr::null_mut(),
});

/// The registry guard. Poisoning records a defect in a previous critical section; the pointer
/// slot is never left half-written (the stack is either installed or it is not), so the value is
/// recovered rather than propagated to the C caller.
fn lock_app_methods() -> MutexGuard<'static, AppMethods> {
    match APP_METHODS.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// `EVP_PKEY_asn1_get_count`'s arithmetic, with the registry already locked.
fn app_count_locked(slot: &AppMethods) -> c_int {
    let mut num = STANDARD_METHODS.len() as c_int;
    if !slot.stack.is_null() {
        // SAFETY: `slot.stack` is NULL or the live stack this module owns, under the lock.
        num += unsafe { OPENSSL_sk_num(slot.stack) };
    }
    num
}

/// `EVP_PKEY_asn1_get0`'s index walk, with the registry already locked.
fn app_get0_locked(slot: &AppMethods, idx: c_int) -> *const EvpPkeyAsn1Method {
    let num = STANDARD_METHODS.len() as c_int;
    if idx < 0 {
        return ptr::null();
    }
    if idx < num {
        return STANDARD_METHODS[idx as usize];
    }
    // SAFETY: `slot.stack` is the live registry or NULL, under the lock; an out-of-range index
    // answers NULL.
    unsafe { OPENSSL_sk_value(slot.stack, idx - num) }.cast::<EvpPkeyAsn1Method>()
}

/// The authority's translation unit, so a failing allocation records its coordinates.
const FILE: *const c_char = c"../../src/openssl-3.6.4/crypto/asn1/ameth_lib.c".as_ptr();
/// `EVP_PKEY_asn1_new`'s `OPENSSL_zalloc(sizeof(*ameth))` (line 227).
const LINE_ZALLOC_AMETH: c_int = 227;
/// `EVP_PKEY_asn1_free`'s `OPENSSL_free(ameth->pem_str)` (line 277).
const LINE_FREE_PEM_STR: c_int = 277;
/// `EVP_PKEY_asn1_free`'s `OPENSSL_free(ameth->info)` (line 278).
const LINE_FREE_INFO: c_int = 278;
/// `EVP_PKEY_asn1_free`'s `OPENSSL_free(ameth)` (line 279).
const LINE_FREE_AMETH: c_int = 279;
/// `EVP_PKEY_asn1_new`'s `OPENSSL_strdup(info)` (line 237).
const LINE_DUP_INFO: c_int = 237;
/// `EVP_PKEY_asn1_new`'s `OPENSSL_strdup(pem_str)` (line 243).
const LINE_DUP_PEM_STR: c_int = 243;

/// `static int ameth_cmp(const EVP_PKEY_ASN1_METHOD *const *a,
/// const EVP_PKEY_ASN1_METHOD *const *b)` — `crypto/asn1/ameth_lib.c:31`.
///
/// # Safety
/// Both arguments must point at live `*const EvpPkeyAsn1Method` slots.
unsafe extern "C" fn ameth_cmp(a: *const c_void, b: *const c_void) -> c_int {
    /* The stack stores the elements themselves and hands the comparator the addresses of the slots
     * they live in -- what the authority's `DECLARE_OBJ_BSEARCH_CMP_FN` macro spells as a
     * `*const *const` pair, and what the crate's `CompFn` erases to a `*const c_void` pair. */
    let a = a.cast::<*const EvpPkeyAsn1Method>();
    let b = b.cast::<*const EvpPkeyAsn1Method>();
    // SAFETY: both arguments are slots holding live methods per the contract.
    let (x, y) = unsafe { ((**a).pkey_id, (**b).pkey_id) };
    x - y
}

/// `int EVP_PKEY_asn1_get_count(void)` — `crypto/asn1/ameth_lib.c:40`.
///
/// `OSSL_NELEM(standard_methods)` plus the application count -- **fifteen** plus the application
/// count since D372 landed `crypto/ec/ecx_meth.c`'s four rows, which is the authority's own answer.
///
/// # Safety
/// Nothing: it touches no pointer argument.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_get_count() -> c_int {
    let slot = lock_app_methods();
    app_count_locked(&slot)
}

/// `const EVP_PKEY_ASN1_METHOD *EVP_PKEY_asn1_get0(int idx)` — `crypto/asn1/ameth_lib.c:48`.
///
/// `idx < 0` answers NULL and the standard methods come first, so the two halves of the count are
/// two halves of the index space: indices `0..15` land in [`STANDARD_METHODS`] and the rest in
/// `app_methods`. (D372 moved the boundary from 11 to the authority's own 15 by landing the four
/// `crypto/ec/ecx_meth.c` rows, so `EVP_PKEY_asn1_get0(10)` is now `&ossl_ecx25519_asn1_meth`.)
///
/// # Safety
/// Nothing: it touches no pointer argument. It is an `unsafe fn` because every export in this crate
/// is, and because it reads the module's own `APP_METHODS`.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_get0(idx: c_int) -> *const EvpPkeyAsn1Method {
    let slot = lock_app_methods();
    app_get0_locked(&slot, idx)
}

/// `int EVP_PKEY_asn1_add0(const EVP_PKEY_ASN1_METHOD *ameth)` — `crypto/asn1/ameth_lib.c:144`.
///
/// The file's only validation, and it is a **pair** of conditions rather than one: an alias must have
/// no `pem_str` and a non-alias must have one, and anything else "may lead to a corrupt ASN1 method
/// table". Then a duplicate `pkey_id` is refused with its own reason code, and only then is the
/// method pushed and the stack re-sorted.
///
/// # Safety
/// `ameth` must be a live method, and it must outlive the registry. Registration does not take a
/// reference: releasing a `DYNAMIC` method with [`EVP_PKEY_asn1_free`] while it is still registered
/// leaves a dangling entry (the authority has the same contract, and no API unregisters a method).
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_add0(ameth: *const EvpPkeyAsn1Method) -> c_int {
    // SAFETY: `ameth` is live per the contract.
    let (pem_str, flags, id) = unsafe { ((*ameth).pem_str, (*ameth).pkey_flags, (*ameth).pkey_id) };
    let is_alias = (flags & ASN1_PKEY_ALIAS) != 0;
    if !((pem_str.is_null() && is_alias) || (!pem_str.is_null() && !is_alias)) {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::AMETH_LIB_162) };
        return 0;
    }

    let mut slot = lock_app_methods();
    if slot.stack.is_null() {
        // SAFETY: the comparator reads only `pkey_id`, which every pushed method has.
        /* `OPENSSL_sk_new` is a safe entry point of this crate. */
        let st = OPENSSL_sk_new(Some(ameth_cmp));
        if st.is_null() {
            return 0;
        }
        slot.stack = st;
    }

    /* The duplicate test compares `pkey_id` alone, which is why a caller that registers the same id
     * twice is refused here rather than at the sort. */
    /* SAFETY: every field is a scalar, a raw pointer or an `Option` of a function pointer, so
     * the all-zero bit pattern is valid -- and the comparator reads only `pkey_id`, which is
     * assigned immediately below. */
    let mut probe: EvpPkeyAsn1Method = unsafe { core::mem::zeroed() };
    probe.pkey_id = id;
    // SAFETY: `slot.stack` is live and `probe` is a live local of the right shape for the
    // comparator, which reads only `pkey_id`.
    if unsafe { OPENSSL_sk_find(slot.stack, ptr::addr_of!(probe).cast::<c_void>()) } >= 0 {
        // SAFETY: a compile-time-constant site.
        unsafe { raise_site(&err_sites::AMETH_LIB_174) };
        return 0;
    }

    // SAFETY: `slot.stack` is live and `ameth` outlives the registry per the contract.
    if unsafe { OPENSSL_sk_push(slot.stack, ameth.cast::<c_void>()) } == 0 {
        return 0;
    }
    // SAFETY: `slot.stack` is live.
    unsafe { OPENSSL_sk_sort(slot.stack) };
    1
}

/// `int EVP_PKEY_asn1_add_alias(int to, int from)` — `crypto/asn1/ameth_lib.c:185`.
///
/// A new method for `from` with `ASN1_PKEY_ALIAS` set, its `pkey_base_id` pointed at `to`, then
/// `add0` — and on an `add0` refusal the new method is **freed**, which is only correct because
/// `new` set `ASN1_PKEY_DYNAMIC` and that is the flag `free` frees on.
///
/// # Safety
/// Nothing: both arguments are integers.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_add_alias(to: c_int, from: c_int) -> c_int {
    // SAFETY: the constructor takes no pointer the caller owns; the two strings are NULL, which the
    // alias flag requires.
    let ameth =
        unsafe { EVP_PKEY_asn1_new(from, ASN1_PKEY_ALIAS as c_int, ptr::null(), ptr::null()) };
    if ameth.is_null() {
        return 0;
    }
    // SAFETY: `ameth` is this call's own object.
    unsafe { (*ameth).pkey_base_id = to };
    // SAFETY: `ameth` is live.
    if unsafe { EVP_PKEY_asn1_add0(ameth) } == 0 {
        // SAFETY: `ameth` is this call's own object and has not been registered.
        unsafe { EVP_PKEY_asn1_free(ameth) };
        return 0;
    }
    1
}

/// `int EVP_PKEY_asn1_get0_info(int *, int *, int *, const char **, const char **,
/// const EVP_PKEY_ASN1_METHOD *)` — `crypto/asn1/ameth_lib.c:199`.
///
/// Six parameters and five out-parameters, each written **only if the caller passed one**, and a
/// NULL method answers 0 rather than raising. The two string outputs are the method's *own* pointers
/// and not copies — a caller that keeps `*pinfo` past the method's lifetime is holding a dangling
/// pointer, which is why `free` is the only thing that releases them.
///
/// # Safety
/// `ameth` NULL or live; every out-parameter NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_get0_info(
    ppkey_id: *mut c_int,
    ppkey_base_id: *mut c_int,
    ppkey_flags: *mut c_int,
    pinfo: *mut *const c_char,
    ppem_str: *mut *const c_char,
    ameth: *const EvpPkeyAsn1Method,
) -> c_int {
    if ameth.is_null() {
        return 0;
    }
    // SAFETY: `ameth` is live per the contract.
    let m = unsafe { &*ameth };
    if !ppkey_id.is_null() {
        // SAFETY: `ppkey_id` is writable per the contract.
        unsafe { *ppkey_id = m.pkey_id };
    }
    if !ppkey_base_id.is_null() {
        // SAFETY: as above.
        unsafe { *ppkey_base_id = m.pkey_base_id };
    }
    if !ppkey_flags.is_null() {
        // SAFETY: as above.
        unsafe { *ppkey_flags = m.pkey_flags as c_int };
    }
    if !pinfo.is_null() {
        // SAFETY: as above; the method's own pointer, not a copy.
        unsafe { *pinfo = m.info };
    }
    if !ppem_str.is_null() {
        // SAFETY: as above.
        unsafe { *ppem_str = m.pem_str };
    }
    1
}

/// [`EVP_PKEY_asn1_free`]'s member body (`ameth_lib.c:274`), without the block release
/// [`OwnedCtx`]'s `Drop` performs: the method's two owned strings, in the authority's own order.
///
/// [`EVP_PKEY_asn1_free`] gates this body on `ASN1_PKEY_DYNAMIC` -- a *static* method the caller owns
/// must survive the call -- whereas the constructor's owner reaches it only for the object it just
/// built, whose flags it has already set, which is why the body carries no gate of its own.
// SAFETY: (a) `destroy_body` is the authority's `EVP_PKEY_asn1_free` member body for a `DYNAMIC`
// method, releasing exactly this object's own `pem_str` and `info` once (each NULL or this object's
// own `CRYPTO_strdup` block) and never the enclosing block, which `OwnedCtx` releases; (b)
// `EvpPkeyAsn1Method` is a `#[repr(C)]` record of integers, raw pointers and function pointers, so an
// all-zero block is a valid `EvpPkeyAsn1Method` the body is sound on.
unsafe impl CtxDestroy for EvpPkeyAsn1Method {
    const FILE: *const c_char = FILE;
    const LINE_ALLOC: c_int = LINE_ZALLOC_AMETH;
    const LINE_FREE: c_int = LINE_FREE_AMETH;

    /// `CtxDestroy::destroy_body` for `EvpPkeyAsn1Method`: the PEM name and the
    /// info strings.
    ///
    /// # Safety
    /// `ptr` must be a live `EvpPkeyAsn1Method` this crate allocated and not yet
    /// released. Both strings are NULL or this record's own `CRYPTO_strdup`
    /// blocks and are released exactly once; the enclosing block is never
    /// released here.
    unsafe fn destroy_body(ptr: *mut EvpPkeyAsn1Method) {
        // SAFETY: `ptr` is a live record per the trait contract; both strings are NULL or this
        // record's own `CRYPTO_strdup` blocks.
        unsafe {
            CRYPTO_free((*ptr).pem_str.cast::<c_void>(), FILE, LINE_FREE_PEM_STR);
            CRYPTO_free((*ptr).info.cast::<c_void>(), FILE, LINE_FREE_INFO);
        }
    }
}

/// `EVP_PKEY_ASN1_METHOD *EVP_PKEY_asn1_new(int id, int flags, const char *pem_str,
/// const char *info)` — `crypto/asn1/ameth_lib.c:224`.
///
/// `pkey_base_id` starts equal to `id` and `ASN1_PKEY_DYNAMIC` is **or**ed into the caller's flags,
/// which is what makes `free` able to release the object and its two strings later. The two
/// duplications are separately guarded and share one `err:` label, so a failure of the second leaves
/// the first allocated — and `free` releases both, because both are owned by then.
///
/// # Safety
/// `pem_str` and `info` NULL or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_new(
    id: c_int,
    flags: c_int,
    pem_str: *const c_char,
    info: *const c_char,
) -> *mut EvpPkeyAsn1Method {
    // The object is allocated through the crate's allocator seam at the authority's own line and
    // owned by `ameth` until it is handed to the caller below.
    // SAFETY: `EvpPkeyAsn1Method`'s zero-validity obligation (b) holds (see the `CtxDestroy` impl
    // above).
    let Some(ameth) = OwnedCtx::<EvpPkeyAsn1Method>::zalloc() else {
        return ptr::null_mut();
    };

    // SAFETY: `ameth` is this call's own object.
    unsafe {
        (*ameth.as_ptr()).pkey_id = id;
        (*ameth.as_ptr()).pkey_base_id = id;
        (*ameth.as_ptr()).pkey_flags = (flags as c_long) | ASN1_PKEY_DYNAMIC;
    }

    if !info.is_null() {
        /* SAFETY: `info` is NUL-terminated per the contract. */
        let dup = unsafe { CRYPTO_strdup(info, FILE, LINE_DUP_INFO) };
        if dup.is_null() {
            // `ameth`'s `Drop` runs the authority's own free body and its single block release.
            return ptr::null_mut();
        }
        // SAFETY: `ameth` is this call's own object.
        unsafe { (*ameth.as_ptr()).info = dup };
    }

    if !pem_str.is_null() {
        // SAFETY: `pem_str` is NUL-terminated per the contract.
        let dup = unsafe { CRYPTO_strdup(pem_str, FILE, LINE_DUP_PEM_STR) };
        if dup.is_null() {
            // `ameth`'s `Drop` runs the authority's own free body and its single block release.
            return ptr::null_mut();
        }
        // SAFETY: `ameth` is this call's own object.
        unsafe { (*ameth.as_ptr()).pem_str = dup };
    }

    ameth.into_raw()
}

/// `void EVP_PKEY_asn1_copy(EVP_PKEY_ASN1_METHOD *dst, const EVP_PKEY_ASN1_METHOD *src)` —
/// `crypto/asn1/ameth_lib.c:255`.
///
/// `*dst = *src` and then **five restores**, and the authority's comment says why: "We only copy the
/// function pointers so restore the other values". So `dst` keeps its own identity and its own two
/// owned strings, and a transcription that copied the whole struct would alias `src`'s strings into
/// `dst` and then free them twice.
///
/// `*dst = *src` is a defined whole-object assignment when `dst == src`, and the authority's five
/// restores make the self-copy a net no-op. This transcription returns before the raw copy so the
/// identity case never reaches `ptr::copy_nonoverlapping`.
///
/// # Safety
/// `dst` and `src` must be live. `dst == src` is accepted.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_copy(
    dst: *mut EvpPkeyAsn1Method,
    src: *const EvpPkeyAsn1Method,
) {
    if ptr::eq(dst.cast_const(), src) {
        return;
    }
    // SAFETY: `dst` is live per the contract.
    let (pkey_id, pkey_base_id, pkey_flags, pem_str, info) = unsafe {
        (
            (*dst).pkey_id,
            (*dst).pkey_base_id,
            (*dst).pkey_flags,
            (*dst).pem_str,
            (*dst).info,
        )
    };

    // SAFETY: both are live and non-overlapping per the contract.
    unsafe { ptr::copy_nonoverlapping(src, dst, 1) };

    // SAFETY: `dst` is live.
    unsafe {
        (*dst).pkey_id = pkey_id;
        (*dst).pkey_base_id = pkey_base_id;
        (*dst).pkey_flags = pkey_flags;
        (*dst).pem_str = pem_str;
        (*dst).info = info;
    }
}

/// `void EVP_PKEY_asn1_free(EVP_PKEY_ASN1_METHOD *ameth)` — `crypto/asn1/ameth_lib.c:274`.
///
/// **Only frees a `DYNAMIC` method**, and that is not a fast path: a method the caller owns
/// statically — which is every one of Phase 8's twelve — must survive a `free` call, so a
/// transcription that freed unconditionally would free a `static const` object.
///
/// # Safety
/// `ameth` NULL or live.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_free(ameth: *mut EvpPkeyAsn1Method) {
    if ameth.is_null() {
        return;
    }
    // SAFETY: `ameth` is live per the contract.
    if (unsafe { (*ameth).pkey_flags } & ASN1_PKEY_DYNAMIC) == 0 {
        return;
    }
    // SAFETY: `ameth` is live, `DYNAMIC` is set, so the two strings are this object's own; the
    // destructor body releases them and this single `CRYPTO_free` is the block release, both at the
    // authority's own site.
    unsafe {
        <EvpPkeyAsn1Method as CtxDestroy>::destroy_body(ameth);
        CRYPTO_free(ameth.cast::<c_void>(), FILE, LINE_FREE_AMETH);
    }
}

// ---------------------------------------------------------------------------------------------
// The fifteen `EVP_PKEY_asn1_set_*` mutators.
//
// Every one is a list of field assignments and nothing else: no validation, no allocation, no
// reference counting, and no return value. That is worth stating as a group because it is the only
// family in this file that has *no* branch — and because it means the whole of their contract is the
// **parameter list**, which is what D170's class is about: fifteen signatures of five to six
// function-pointer parameters each, where a wrong argument order or a missing `const` is invisible to
// every court until a provider object built with them is driven.
//
// Two details of the group are contract rather than style:
//
//   * **`set_item` assigns `item_sign` before `item_verify`**, which is the reverse of its parameter
//     order. Nothing can observe the order, and copying it is still right: a reader who "tidied" it
//     would be editing the authority;
//   * **`set_public_check` and `set_param_check` name their parameter `pkey_pub_check` /
//     `pkey_param_check`** and store it in `pkey_public_check` / `pkey_param_check`. The first is the
//     one place the two sides of the assignment are spelled differently.
// ---------------------------------------------------------------------------------------------

/// `void EVP_PKEY_asn1_set_public(EVP_PKEY_ASN1_METHOD *ameth, ...)` — six members at once.
///
/// # Safety
/// `ameth` must be live; every callback is the caller's and must outlive the method.
#[allow(clippy::too_many_arguments)] // mirrors the authority's signature exactly
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_public(
    ameth: *mut EvpPkeyAsn1Method,
    pub_decode: Option<unsafe extern "C" fn(*mut EvpPkey, *const X509Pubkey) -> c_int>,
    pub_encode: Option<unsafe extern "C" fn(*mut X509Pubkey, *const EvpPkey) -> c_int>,
    pub_cmp: Option<unsafe extern "C" fn(*const EvpPkey, *const EvpPkey) -> c_int>,
    pub_print: Option<
        unsafe extern "C" fn(*mut Bio, *const EvpPkey, c_int, *mut Asn1Pctx) -> c_int,
    >,
    pkey_size: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    pkey_bits: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe {
        (*ameth).pub_decode = pub_decode;
        (*ameth).pub_encode = pub_encode;
        (*ameth).pub_cmp = pub_cmp;
        (*ameth).pub_print = pub_print;
        (*ameth).pkey_size = pkey_size;
        (*ameth).pkey_bits = pkey_bits;
    }
}

/// `void EVP_PKEY_asn1_set_private(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// # Safety
/// `ameth` must be live; every callback is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_private(
    ameth: *mut EvpPkeyAsn1Method,
    priv_decode: Option<unsafe extern "C" fn(*mut EvpPkey, *const Pkcs8PrivKeyInfo) -> c_int>,
    priv_encode: Option<unsafe extern "C" fn(*mut Pkcs8PrivKeyInfo, *const EvpPkey) -> c_int>,
    priv_print: Option<
        unsafe extern "C" fn(*mut Bio, *const EvpPkey, c_int, *mut Asn1Pctx) -> c_int,
    >,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe {
        (*ameth).priv_decode = priv_decode;
        (*ameth).priv_encode = priv_encode;
        (*ameth).priv_print = priv_print;
    }
}

/// `void EVP_PKEY_asn1_set_param(EVP_PKEY_ASN1_METHOD *ameth, ...)` — six more members.
///
/// # Safety
/// `ameth` must be live; every callback is the caller's and must outlive the method.
#[allow(clippy::too_many_arguments)] // mirrors the authority's signature exactly
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_param(
    ameth: *mut EvpPkeyAsn1Method,
    param_decode: Option<unsafe extern "C" fn(*mut EvpPkey, *mut *const u8, c_int) -> c_int>,
    param_encode: Option<unsafe extern "C" fn(*const EvpPkey, *mut *mut u8) -> c_int>,
    param_missing: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
    param_copy: Option<unsafe extern "C" fn(*mut EvpPkey, *const EvpPkey) -> c_int>,
    param_cmp: Option<unsafe extern "C" fn(*const EvpPkey, *const EvpPkey) -> c_int>,
    param_print: Option<
        unsafe extern "C" fn(*mut Bio, *const EvpPkey, c_int, *mut Asn1Pctx) -> c_int,
    >,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe {
        (*ameth).param_decode = param_decode;
        (*ameth).param_encode = param_encode;
        (*ameth).param_missing = param_missing;
        (*ameth).param_copy = param_copy;
        (*ameth).param_cmp = param_cmp;
        (*ameth).param_print = param_print;
    }
}

/// `void EVP_PKEY_asn1_set_free(EVP_PKEY_ASN1_METHOD *ameth, void (*pkey_free)(EVP_PKEY *))`.
///
/// # Safety
/// `ameth` must be live; `pkey_free` is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_free(
    ameth: *mut EvpPkeyAsn1Method,
    pkey_free: Option<unsafe extern "C" fn(*mut EvpPkey)>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).pkey_free = pkey_free };
}

/// `void EVP_PKEY_asn1_set_ctrl(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// # Safety
/// `ameth` must be live; `pkey_ctrl` is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_ctrl(
    ameth: *mut EvpPkeyAsn1Method,
    pkey_ctrl: Option<unsafe extern "C" fn(*mut EvpPkey, c_int, c_long, *mut c_void) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).pkey_ctrl = pkey_ctrl };
}

/// `void EVP_PKEY_asn1_set_security_bits(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// # Safety
/// `ameth` must be live; `pkey_security_bits` is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_security_bits(
    ameth: *mut EvpPkeyAsn1Method,
    pkey_security_bits: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).pkey_security_bits = pkey_security_bits };
}

/// `void EVP_PKEY_asn1_set_item(EVP_PKEY_ASN1_METHOD *ameth, ...)` — and note the assignment order.
///
/// # Safety
/// `ameth` must be live; both callbacks are the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_item(
    ameth: *mut EvpPkeyAsn1Method,
    item_verify: Option<
        unsafe extern "C" fn(
            *mut EvpMdCtx,
            *const Asn1Item,
            *const c_void,
            *const X509Algor,
            *const Asn1BitString,
            *mut EvpPkey,
        ) -> c_int,
    >,
    item_sign: Option<
        unsafe extern "C" fn(
            *mut EvpMdCtx,
            *const Asn1Item,
            *const c_void,
            *mut X509Algor,
            *mut X509Algor,
            *mut Asn1BitString,
        ) -> c_int,
    >,
) {
    /* `item_sign` first, which is the reverse of this function's parameter order — the authority's
     * own order, and unobservable, which is exactly why it is copied rather than tidied. */
    // SAFETY: `ameth` is live per the contract.
    unsafe {
        (*ameth).item_sign = item_sign;
        (*ameth).item_verify = item_verify;
    }
}

/// `void EVP_PKEY_asn1_set_siginf(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// # Safety
/// `ameth` must be live; `siginf_set` is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_siginf(
    ameth: *mut EvpPkeyAsn1Method,
    siginf_set: Option<
        unsafe extern "C" fn(*mut X509SigInfo, *const X509Algor, *const Asn1String) -> c_int,
    >,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).siginf_set = siginf_set };
}

/// `void EVP_PKEY_asn1_set_check(EVP_PKEY_ASN1_METHOD *ameth, int (*pkey_check)(const EVP_PKEY *))`.
///
/// # Safety
/// `ameth` must be live; `pkey_check` is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_check(
    ameth: *mut EvpPkeyAsn1Method,
    pkey_check: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).pkey_check = pkey_check };
}

/// `void EVP_PKEY_asn1_set_public_check(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// The parameter is `pkey_pub_check` and the field is `pkey_public_check` — the one setter whose two
/// sides are spelled differently, and the reason this is not folded into `set_check`.
///
/// # Safety
/// `ameth` must be live; the callback is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_public_check(
    ameth: *mut EvpPkeyAsn1Method,
    pkey_pub_check: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).pkey_public_check = pkey_pub_check };
}

/// `void EVP_PKEY_asn1_set_param_check(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// # Safety
/// `ameth` must be live; the callback is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_param_check(
    ameth: *mut EvpPkeyAsn1Method,
    pkey_param_check: Option<unsafe extern "C" fn(*const EvpPkey) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).pkey_param_check = pkey_param_check };
}

/// `void EVP_PKEY_asn1_set_set_priv_key(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// The doubled `set_set_` is the authority's export name and not a typo here.
///
/// # Safety
/// `ameth` must be live; the callback is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_set_priv_key(
    ameth: *mut EvpPkeyAsn1Method,
    set_priv_key: Option<unsafe extern "C" fn(*mut EvpPkey, *const u8, usize) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).set_priv_key = set_priv_key };
}

/// `void EVP_PKEY_asn1_set_set_pub_key(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// # Safety
/// `ameth` must be live; the callback is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_set_pub_key(
    ameth: *mut EvpPkeyAsn1Method,
    set_pub_key: Option<unsafe extern "C" fn(*mut EvpPkey, *const u8, usize) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).set_pub_key = set_pub_key };
}

/// `void EVP_PKEY_asn1_set_get_priv_key(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// # Safety
/// `ameth` must be live; the callback is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_get_priv_key(
    ameth: *mut EvpPkeyAsn1Method,
    get_priv_key: Option<unsafe extern "C" fn(*const EvpPkey, *mut u8, *mut usize) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).get_priv_key = get_priv_key };
}

/// `void EVP_PKEY_asn1_set_get_pub_key(EVP_PKEY_ASN1_METHOD *ameth, ...)`.
///
/// # Safety
/// `ameth` must be live; the callback is the caller's and must outlive the method.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_set_get_pub_key(
    ameth: *mut EvpPkeyAsn1Method,
    get_pub_key: Option<unsafe extern "C" fn(*const EvpPkey, *mut u8, *mut usize) -> c_int>,
) {
    // SAFETY: `ameth` is live per the contract.
    unsafe { (*ameth).get_pub_key = get_pub_key };
}

/// `static const EVP_PKEY_ASN1_METHOD *pkey_asn1_find(int type)` — `crypto/asn1/ameth_lib.c:52`.
///
/// The application table first, then `standard_methods[]`. The authority asks the second with
/// `OBJ_bsearch_ameth` — `OBJ_bsearch_(key, base, num, sizeof(key), ameth_cmp)` — and with the
/// table now populated and sorted by `pkey_id` the crate asks it the same way rather than with the
/// linear stand-in an empty table needed. `add0`'s duplicate check keeps `app_methods`'s keys
/// unique and the authority's table's are; a miss is NULL.
///
/// # Safety
/// Nothing: both tables are this module's own.
unsafe fn pkey_asn1_find(type_: c_int) -> *const EvpPkeyAsn1Method {
    /* The comparator reads `pkey_id` alone, so a zeroed probe of the right shape is a legal
     * argument; see `add0`'s duplicate test for the same construction. */
    // SAFETY: every field is a scalar, a raw pointer or an `Option` of a function pointer, so the
    // all-zero bit pattern is valid, and `pkey_id` is assigned on the next line.
    let mut probe: EvpPkeyAsn1Method = unsafe { core::mem::zeroed() };
    probe.pkey_id = type_;

    let slot = lock_app_methods();
    if !slot.stack.is_null() {
        // SAFETY: `slot.stack` is live under the lock and `probe` is a live local the comparator
        // reads as a method.
        let idx = unsafe { OPENSSL_sk_find(slot.stack, ptr::addr_of!(probe).cast::<c_void>()) };
        if idx >= 0 {
            // SAFETY: `idx` is a valid index into `slot.stack`.
            return unsafe { OPENSSL_sk_value(slot.stack, idx) }.cast::<EvpPkeyAsn1Method>();
        }
    }
    // The standard table is immutable, so the lock is no longer needed for the search.
    drop(slot);

    /* `OBJ_bsearch_ameth(type, standard_methods, OSSL_NELEM(standard_methods))`, whose element size
     * is `sizeof(const EVP_PKEY_ASN1_METHOD *)` and whose comparator is `ameth_cmp`. The key is a
     * pointer to the *element* the table stores -- a `const EVP_PKEY_ASN1_METHOD *` -- which the
     * authority spells `&t` with `t = &tmp`; `ameth_cmp` dereferences it twice, so `&tmp` would be
     * read as the first field of the probe rather than as the search key. The answer is a pointer to
     * the matching slot, which holds the method pointer. */
    let key: *const EvpPkeyAsn1Method = ptr::addr_of!(probe);
    // SAFETY: `key` points at the live local `probe`, `STANDARD_METHODS` is a sorted array of `num`
    // elements of `size` bytes, and `ameth_cmp` is the comparator the table's order is defined by.
    let slot = unsafe {
        crate::runtime::obj::OBJ_bsearch_(
            ptr::addr_of!(key).cast::<c_void>(),
            STANDARD_METHODS.as_ptr().cast::<c_void>(),
            STANDARD_METHODS.len() as c_int,
            core::mem::size_of::<*const EvpPkeyAsn1Method>() as c_int,
            Some(ameth_cmp),
        )
    };
    if slot.is_null() {
        return ptr::null();
    }
    // SAFETY: `slot` is an element of `STANDARD_METHODS`, a live `*const EvpPkeyAsn1Method`.
    unsafe { *slot.cast::<*const EvpPkeyAsn1Method>() }
}

/// `const EVP_PKEY_ASN1_METHOD *EVP_PKEY_asn1_find(ENGINE **pe, int type)` —
/// `crypto/asn1/ameth_lib.c:90`.
///
/// The alias walk is the whole of the loop: an `ASN1_PKEY_ALIAS` method names another type in
/// `pkey_base_id`, and the authority follows the chain until it reaches one that does not, with no
/// cycle guard. A pair of aliases that point at each other is therefore an infinite loop in the
/// authority, and it is reproduced rather than repaired — see the module doc for the engine arm
/// that is absent and cannot fire.
///
/// # Safety
/// `pe` NULL or a writable slot for a pointer the caller owns.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_find(
    pe: *mut *mut Engine,
    type_: c_int,
) -> *const EvpPkeyAsn1Method {
    let mut type_ = type_;
    let mut t;
    loop {
        // SAFETY: no preconditions.
        t = unsafe { pkey_asn1_find(type_) };
        if t.is_null() {
            break;
        }
        // SAFETY: `t` is a live method.
        let flags = unsafe { (*t).pkey_flags };
        if (flags & ASN1_PKEY_ALIAS) == 0 {
            break;
        }
        // SAFETY: `t` is a live method.
        type_ = unsafe { (*t).pkey_base_id };
    }
    if !pe.is_null() {
        // SAFETY: `pe` is the caller's writable slot. This is the authority's `*pe = NULL`, which
        // is what its own engine arm answers with when no engine implements `type_`; see the
        // module doc for why the arm itself is absent rather than omitted.
        unsafe { *pe = ptr::null_mut() };
    }
    t
}

/// `const EVP_PKEY_ASN1_METHOD *EVP_PKEY_asn1_find_str(ENGINE **pe, const char *str, int len)` —
/// `crypto/asn1/ameth_lib.c:114`.
///
/// A **case-insensitive** walk of the whole index space, backwards, skipping aliases: the authority
/// starts at `EVP_PKEY_asn1_get_count()` and pre-decrements, so the last registered method wins if
/// two share a PEM name. `len == -1` means "measure `str`", and an explicit `len` is compared
/// against the method's own length first, so a shorter string that is a prefix of a PEM name does
/// not match.
///
/// # Safety
/// `pe` NULL or a writable slot; `str` NUL-terminated, or readable for `len` bytes when `len` is not
/// `-1`.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_asn1_find_str(
    pe: *mut *mut Engine,
    str_: *const c_char,
    len: c_int,
) -> *const EvpPkeyAsn1Method {
    let mut len = len;
    if len == -1 {
        // SAFETY: `str_` is NUL-terminated per the contract.
        len = unsafe { strlen(str_) as c_int };
    }
    if !pe.is_null() {
        // SAFETY: `pe` is the caller's writable slot; the engine arm is absent for the reason the
        // module doc gives.
        unsafe { *pe = ptr::null_mut() };
    }
    // The snapshot is taken under the registry lock so a concurrent registration cannot make the
    // count and the per-index reads disagree. Method pointers themselves are caller-owned and the
    // registry never releases one, so a pointer returned from this walk stays valid as long as its
    // owner keeps the method alive.
    let slot = lock_app_methods();
    let mut i = app_count_locked(&slot);
    while i > 0 {
        i -= 1;
        let ameth = app_get0_locked(&slot, i);
        if ameth.is_null() {
            continue;
        }
        // SAFETY: `ameth` is a live method.
        let (flags, pem_str) = unsafe { ((*ameth).pkey_flags, (*ameth).pem_str) };
        if (flags & ASN1_PKEY_ALIAS) != 0 {
            continue;
        }
        /* A non-alias method has a `pem_str`: `add0` refuses one that does not, and every
         * non-alias row of [`STANDARD_METHODS`] is the authority's own object, whose `pem_str` is
         * set, so the dereference the authority performs is guarded by the same check on both sides. */
        // SAFETY: `pem_str` is non-NULL for a registered non-alias method.
        if unsafe { strlen(pem_str) as c_int } == len
            // SAFETY: both strings are readable for `len` bytes per the contract.
            && unsafe { OPENSSL_strncasecmp(pem_str, str_, len as usize) } == 0
        {
            return ameth;
        }
    }
    ptr::null()
}

/// `const EVP_PKEY_ASN1_METHOD *EVP_PKEY_get0_asn1(const EVP_PKEY *pkey)` —
/// `crypto/asn1/ameth_lib.c:480`.
///
/// `return pkey->ameth;`, with **no** NULL test on `pkey` -- the authority dereferences
/// unconditionally, so a null `pkey` faults there and here rather than being refused.
/// `pkey_set_type` sets the field from [`STANDARD_METHODS`] for every type the crate carries, so
/// this answers the authority's own method for the eleven rows and NULL for a provider or blank key.
///
/// # Safety
/// `pkey` must be live.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_get0_asn1(pkey: *const EvpPkey) -> *const EvpPkeyAsn1Method {
    // SAFETY: `pkey` is live per the contract.
    unsafe { (*pkey).ameth() }
}

/// `int EVP_PKEY_type(int type)` — `crypto/evp/evp_pkey_type.c:63`.
///
/// The active arm of the unit's two: `#ifndef OPENSSL_NO_DEPRECATED_3_6`, which resolves `type`
/// through `EVP_PKEY_asn1_find` and answers the found method's own `pkey_id`, or `NID_undef` when no
/// method is found. The `#else` arm — the hard-coded `base_id_conversion[]` table at `:34-60` — is
/// compiled out on this profile (`OPENSSL_NO_DEPRECATED_3_6` is undefined) and is named rather than
/// built.
///
/// It lives in this module rather than one of its own because `EVP_PKEY_asn1_find`'s table search is
/// here and one copy of the resolution is the whole point: the crate carried this body as the
/// internal `evp_pkey_type` until D353, which landed it as the authority's own `#[no_mangle]` name.
///
/// The alias walk is `EVP_PKEY_asn1_find`'s, so an alias's `pkey_id` is never returned: `type` is
/// followed through `pkey_base_id` until a non-alias row answers. The engine arm is absent for the
/// reason this module's doc gives — no engine can be registered — and the authority's own arm then
/// answers `*pe = NULL` and falls through.
///
/// # Safety
/// Nothing: the lookup is over this module's own tables and touches no pointer argument.
#[no_mangle]
pub unsafe extern "C" fn EVP_PKEY_type(type_: c_int) -> c_int {
    // SAFETY: the out-parameter is a live local and the search is over this module's own tables.
    let ameth = unsafe { EVP_PKEY_asn1_find(ptr::null_mut(), type_) };
    if ameth.is_null() {
        return crate::runtime::obj::NID_undef;
    }
    // SAFETY: `ameth` is a live method.
    unsafe { (*ameth).pkey_id }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The authority's `*dst = *src` is a defined whole-object assignment when the pointers are
    /// equal, and its five restores make the self-copy a net no-op. The identity guard must leave
    /// the object — including its two owned strings — exactly as it was, so the later `free` still
    /// releases each string once.
    #[test]
    fn asn1_copy_accepts_the_identity() {
        let _g = crate::test_support::lock_global_state();
        // SAFETY: the two literals are NUL-terminated and the answer is this test's object.
        let ameth = unsafe {
            EVP_PKEY_asn1_new(1, 0, c"self-copy-pem".as_ptr(), c"self-copy-info".as_ptr())
        };
        assert!(!ameth.is_null());
        // SAFETY: `ameth` is a live object this test owns.
        let before = unsafe {
            (
                (*ameth).pkey_id,
                (*ameth).pkey_base_id,
                (*ameth).pkey_flags,
                (*ameth).pem_str,
                (*ameth).info,
            )
        };
        // SAFETY: `ameth` is live and is both arguments, the identity case under test.
        unsafe { EVP_PKEY_asn1_copy(ameth, ameth) };
        // SAFETY: `ameth` is still live; the guard performs no store.
        let after = unsafe {
            (
                (*ameth).pkey_id,
                (*ameth).pkey_base_id,
                (*ameth).pkey_flags,
                (*ameth).pem_str,
                (*ameth).info,
            )
        };
        assert_eq!(after, before, "the identity copy changes nothing");
        // SAFETY: `ameth` is this test's dynamic method and has not been released.
        unsafe { EVP_PKEY_asn1_free(ameth) };
    }
}

// OB-3 obligation (b): execute every shared `CtxDestroy` body on an all-zero block.
#[cfg(test)]
crate::runtime::bio::zero_state::zero_state_sweep!(EvpPkeyAsn1Method => zero_state_sweep_evp_pkey_asn1_method);
