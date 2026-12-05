//! Leaf definitions of EVP handle structs that more than one owner module names.
//!
//! These types sit at the bottom of the `evp` dependency graph so that a consumer
//! (`src/ssl`, `src/apps`, another `evp` module) can name the handle without
//! pulling in the module that implements it. Each struct keeps the authority's
//! `#[repr(C)]` field order; fields whose declared type names a *different*
//! crypto type are stored as `*mut c_void` / `*const c_void` here and reached
//! through a typed `pub(crate)` accessor in the module that owns the invariant.
//! That confines the "the pointer really is a `T *`" assumption to one audited
//! accessor per field instead of every use site.
//!
//! **ABI note.** Every erased field was already a pointer (`*mut OsslProvider`,
//! `*const EvpCipher`, or `Option<unsafe extern "C" fn ...>`). A function pointer
//! and `*mut c_void` are both pointer-width with the same alignment, and
//! `Option<fn>` uses the null-pointer niche, so erasing a field preserves the
//! struct's size, alignment and field offsets exactly. No exported signature
//! changes: the accessors return the original types.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_uchar, c_ulong, c_void};
use core::sync::atomic::AtomicI32;

/// `EVP_MAX_IV_LENGTH`.
const EVP_MAX_IV_LENGTH: usize = 16;
/// `EVP_MAX_BLOCK_LENGTH`.
const EVP_MAX_BLOCK_LENGTH: usize = 32;

// ---------------------------------------------------------------------------------------------
// Provider-side function types that name no type outside this leaf. The ones whose
// signature names `OsslParam` stay next to the dispatch code in `evp::cipher`; their
// fields are the erased `*mut c_void` slots below.
// ---------------------------------------------------------------------------------------------

/// `OSSL_FUNC_cipher_newctx_fn`.
pub(crate) type CipherNewCtxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_cipher_update_fn`.
pub(crate) type CipherUpdateFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize, *const u8, usize) -> c_int;
/// `OSSL_FUNC_cipher_final_fn`.
pub(crate) type CipherFinalFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize) -> c_int;
/// `OSSL_FUNC_cipher_cipher_fn`.
pub(crate) type CipherCipherFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize, *const u8, usize) -> c_int;
/// `OSSL_FUNC_cipher_freectx_fn`.
pub(crate) type CipherFreeCtxFn = unsafe extern "C" fn(*mut c_void);
/// `OSSL_FUNC_cipher_dupctx_fn`.
pub(crate) type CipherDupCtxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_cipher_pipeline_update_fn`.
pub(crate) type CipherPipelineUpdateFn = unsafe extern "C" fn(
    *mut c_void,
    usize,
    *mut *mut u8,
    *mut usize,
    *const usize,
    *mut *const u8,
    *const usize,
) -> c_int;
/// `OSSL_FUNC_cipher_pipeline_final_fn`.
pub(crate) type CipherPipelineFinalFn =
    unsafe extern "C" fn(*mut c_void, usize, *mut *mut u8, *mut usize, *const usize) -> c_int;
/// `int (*init)(EVP_CIPHER_CTX *, const unsigned char *, const unsigned char *, int)`.
pub(crate) type CipherLegacyInitFn =
    unsafe extern "C" fn(*mut c_void, *const u8, *const u8, c_int) -> c_int;
/// `int (*do_cipher)(EVP_CIPHER_CTX *, unsigned char *, const unsigned char *, size_t)`.
pub(crate) type CipherLegacyDoFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *const u8, usize) -> c_int;
/// `int (*cleanup)(EVP_CIPHER_CTX *)`.
pub(crate) type CipherLegacyCleanupFn = unsafe extern "C" fn(*mut c_void) -> c_int;
/// `int (*set_asn1_parameters)(EVP_CIPHER_CTX *, ASN1_TYPE *)`.
pub(crate) type CipherLegacyAsn1Fn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
/// `int (*ctrl)(EVP_CIPHER_CTX *, int, int, void *)`.
pub(crate) type CipherLegacyCtrlFn =
    unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void) -> c_int;

/// `struct evp_cipher_st` — `EVP_CIPHER`, from `include/crypto/evp.h`.
///
/// The authority's field order, with the same boundary `EvpMd` has: everything above `name_id` is
/// the legacy method object and everything below is the provider-side one, and `origin` says which
/// is live. **`EVP_CIPH_FLAG_PIPELINE` is not a local field** — a provider that wants it says so in
/// the `mode` parameter `evp_cipher_cache_constants` asks for, because `flags` is assigned from
/// `mode` wholesale rather than OR-ed into.
///
/// Every function-pointer field is an `Option` because the authority tests each for NULL: the
/// dispatch walk fills a field only if it is still NULL, which is how the first entry for an id
/// wins, and `EVP_CIPHER_can_pipeline` reads three of them.
///
/// **`pub` for the reason every internal type in an exported signature is**: `EVP_CIPHER_fetch` and
/// its siblings are exported, Rust requires an exported parameter's type to be at least as visible,
/// and the authority keeps `evp_cipher_st` in `include/crypto/evp.h`, which is not installed.
/// Every field is `pub(crate)`, so nothing outside this crate can name or reach one.
///
/// Fields typed `*mut c_void` are the erased cross-links: `prov` (an `OsslProvider *`), and the
/// callbacks whose signature names `OsslParam`. The typed accessors live in `evp::cipher`.
#[repr(C)]
pub struct EvpCipher {
    /// `int nid` — the legacy NID, or `NID_undef` for a provider method whose names match no
    /// legacy entry.
    pub(crate) nid: c_int,
    /// `int block_size` — filled by `evp_cipher_cache_constants` from the provider.
    pub(crate) block_size: c_int,
    /// `int key_len` — the *default* for a variable-length cipher.
    pub(crate) key_len: c_int,
    /// `int iv_len` — filled by `evp_cipher_cache_constants`.
    pub(crate) iv_len: c_int,
    /// `unsigned long flags` — `EVP_CIPH_*`. Assigned from the provider's `mode` parameter, then
    /// OR-ed with the flags that parameter cannot express.
    pub(crate) flags: c_ulong,
    /// `int origin` — `EVP_ORIG_DYNAMIC`, `EVP_ORIG_GLOBAL` or `EVP_ORIG_METH`.
    pub(crate) origin: c_int,
    /// `int (*init)(EVP_CIPHER_CTX *, const unsigned char *, const unsigned char *, int)`.
    pub(crate) init: Option<CipherLegacyInitFn>,
    /// `int (*do_cipher)(EVP_CIPHER_CTX *, unsigned char *, const unsigned char *, size_t)`.
    pub(crate) do_cipher: Option<CipherLegacyDoFn>,
    /// `int (*cleanup)(EVP_CIPHER_CTX *)`.
    pub(crate) cleanup: Option<CipherLegacyCleanupFn>,
    /// `int ctx_size` — how big `ctx->cipher_data` must be; the legacy half's business.
    pub(crate) ctx_size: c_int,
    /// `int (*set_asn1_parameters)(EVP_CIPHER_CTX *, ASN1_TYPE *)`.
    pub(crate) set_asn1_parameters: Option<CipherLegacyAsn1Fn>,
    /// `int (*get_asn1_parameters)(EVP_CIPHER_CTX *, ASN1_TYPE *)`.
    pub(crate) get_asn1_parameters: Option<CipherLegacyAsn1Fn>,
    /// `int (*ctrl)(EVP_CIPHER_CTX *, int, int, void *)`.
    pub(crate) ctrl: Option<CipherLegacyCtrlFn>,
    /// `void *app_data` — the method's own pointer, never touched by this crate.
    pub(crate) app_data: *mut c_void,
    /// `int name_id` — the namemap identity the method was fetched under.
    pub(crate) name_id: c_int,
    /// `char *type_name` — the first alias, owned.
    pub(crate) type_name: *mut c_char,
    /// `const char *description` — the provider's own string, **not** owned.
    pub(crate) description: *const c_char,
    /// `OSSL_PROVIDER *prov` — erased to `void *`; see `EvpCipher::provider`.
    pub(crate) prov: *mut c_void,
    /// `CRYPTO_REF_COUNT refcnt`.
    pub(crate) refcnt: AtomicI32,
    /// `OSSL_FUNC_cipher_newctx_fn *newctx`.
    pub(crate) newctx: Option<CipherNewCtxFn>,
    /// `OSSL_FUNC_cipher_encrypt_init_fn *einit` — erased; see `EvpCipher::einit`.
    pub(crate) einit: *mut c_void,
    /// `OSSL_FUNC_cipher_decrypt_init_fn *dinit` — erased; see `EvpCipher::dinit`.
    pub(crate) dinit: *mut c_void,
    /// `OSSL_FUNC_cipher_update_fn *cupdate`.
    pub(crate) cupdate: Option<CipherUpdateFn>,
    /// `OSSL_FUNC_cipher_final_fn *cfinal`.
    pub(crate) cfinal: Option<CipherFinalFn>,
    /// `OSSL_FUNC_cipher_cipher_fn *ccipher`.
    pub(crate) ccipher: Option<CipherCipherFn>,
    /// `OSSL_FUNC_cipher_pipeline_encrypt_init_fn *p_einit` — erased; see `EvpCipher::p_einit`.
    pub(crate) p_einit: *mut c_void,
    /// `OSSL_FUNC_cipher_pipeline_decrypt_init_fn *p_dinit` — erased; see `EvpCipher::p_dinit`.
    pub(crate) p_dinit: *mut c_void,
    /// `OSSL_FUNC_cipher_pipeline_update_fn *p_cupdate`.
    pub(crate) p_cupdate: Option<CipherPipelineUpdateFn>,
    /// `OSSL_FUNC_cipher_pipeline_final_fn *p_cfinal`.
    pub(crate) p_cfinal: Option<CipherPipelineFinalFn>,
    /// `OSSL_FUNC_cipher_freectx_fn *freectx`.
    pub(crate) freectx: Option<CipherFreeCtxFn>,
    /// `OSSL_FUNC_cipher_dupctx_fn *dupctx`.
    pub(crate) dupctx: Option<CipherDupCtxFn>,
    /// `OSSL_FUNC_cipher_get_params_fn *get_params` — erased; see `EvpCipher::get_params`.
    pub(crate) get_params: *mut c_void,
    /// `OSSL_FUNC_cipher_get_ctx_params_fn *get_ctx_params` — erased.
    pub(crate) get_ctx_params: *mut c_void,
    /// `OSSL_FUNC_cipher_set_ctx_params_fn *set_ctx_params` — erased.
    pub(crate) set_ctx_params: *mut c_void,
    /// `OSSL_FUNC_cipher_gettable_params_fn *gettable_params` — erased.
    pub(crate) gettable_params: *mut c_void,
    /// `OSSL_FUNC_cipher_gettable_ctx_params_fn *gettable_ctx_params` — erased.
    pub(crate) gettable_ctx_params: *mut c_void,
    /// `OSSL_FUNC_cipher_settable_ctx_params_fn *settable_ctx_params` — erased.
    pub(crate) settable_ctx_params: *mut c_void,
    /// `OSSL_FUNC_cipher_encrypt_skey_init_fn *einit_skey` — erased.
    pub(crate) einit_skey: *mut c_void,
    /// `OSSL_FUNC_cipher_decrypt_skey_init_fn *dinit_skey` — erased.
    pub(crate) dinit_skey: *mut c_void,
}

/// `struct evp_cipher_ctx_st` — `EVP_CIPHER_CTX`, from `crypto/evp/evp_local.h`.
///
/// The authority's field order, and the two runs of it are commented as the authority comments
/// them: everything above `numpipes` is the state the legacy half maintains, and `algctx` /
/// `fetched_cipher` are the provider-side pair. `engine` is always NULL in this crate — see the
/// module documentation — and is kept so the layout is the authority's.
///
/// **`pub` for the reason every internal type in an exported signature is**: `EVP_CIPHER_CTX_new`,
/// `EVP_CIPHER_CTX_dup` and the rest are exported, Rust requires an exported parameter's type to
/// be at least as visible, and the authority keeps this struct in a non-installed header. Every
/// field is `pub(crate)`.
///
/// `cipher` and `fetched_cipher` are erased to `void *`; the typed accessors live in
/// `evp::cipher_ctx`.
#[repr(C)]
pub struct EvpCipherCtx {
    /// `const EVP_CIPHER *cipher` — erased; borrowed, the reference is held by `fetched_cipher`.
    pub(crate) cipher: *const c_void,
    /// `ENGINE *engine` — **always NULL** here; ENGINE is Phase 13's.
    pub(crate) engine: *mut c_void,
    /// `int encrypt` — 1 while encrypting, 0 while decrypting.
    pub(crate) encrypt: c_int,
    /// `int buf_len` — how many bytes of a partial block are held in `buf`.
    pub(crate) buf_len: c_int,
    /// `unsigned char oiv[EVP_MAX_IV_LENGTH]` — the IV as it was given.
    pub(crate) oiv: [c_uchar; EVP_MAX_IV_LENGTH],
    /// `unsigned char iv[EVP_MAX_IV_LENGTH]` — the running IV.
    pub(crate) iv: [c_uchar; EVP_MAX_IV_LENGTH],
    /// `unsigned char buf[EVP_MAX_BLOCK_LENGTH]` — the partial block.
    pub(crate) buf: [c_uchar; EVP_MAX_BLOCK_LENGTH],
    /// `int num` — the counter CFB, OFB and CTR keep; not a byte count.
    pub(crate) num: c_int,
    /// `void *app_data` — untouched by this crate.
    pub(crate) app_data: *mut c_void,
    /// `int key_len` — cached, and **-1 means "ask the provider"**.
    pub(crate) key_len: c_int,
    /// `int iv_len` — cached, and -1 means "ask the provider".
    pub(crate) iv_len: c_int,
    /// `unsigned long flags` — `EVP_CIPH_*`, and on a context the caller may set.
    pub(crate) flags: c_ulong,
    /// `void *cipher_data` — the legacy implementation's own block.
    ///
    /// **Retained raw boundary.** The block is a `#[repr(C)]` member whose stable address the ABI
    /// hands out (`EVP_CIPHER_CTX_get_cipher_data`), whose size is the *dynamic* `cipher->ctx_size`
    /// rather than `size_of::<Self>()`, and whose release the authority performs inline in
    /// `EVP_CIPHER_CTX_reset` and in the two legacy init sites at their own `__LINE__`s. It cannot
    /// become an owned Rust block without changing the layout the ABI publishes or the release
    /// coordinate a caller's `CRYPTO_set_mem_functions` hook observes, so it stays a raw pointer
    /// released by the authority's own `CRYPTO_free`/`CRYPTO_clear_free` at those sites.
    ///
    /// The allocation provenance and extent come from one of two places: this file's own
    /// `CRYPTO_zalloc` in `evp_cipher_init_legacy_internal` (where the size is exactly
    /// `cipher->ctx_size`), or the caller of `EVP_CIPHER_CTX_set_cipher_data` (whose contract
    /// requires a seam-allocated block of at least that size). Both release sites rely on that
    /// contract; see the setter's `# Safety` section.
    pub(crate) cipher_data: *mut c_void,
    /// `int final_used`.
    pub(crate) final_used: c_int,
    /// `int block_mask` — `block_size - 1`, set at init.
    pub(crate) block_mask: c_int,
    /// `unsigned char final[EVP_MAX_BLOCK_LENGTH]`.
    pub(crate) final_: [c_uchar; EVP_MAX_BLOCK_LENGTH],
    /// `size_t numpipes` — 0 unless this context was armed for a pipeline.
    pub(crate) numpipes: usize,
    /// `void *algctx` — the provider's own context, from `newctx`.
    pub(crate) algctx: *mut c_void,
    /// `EVP_CIPHER *fetched_cipher` — erased; owned, and `cipher` borrows it.
    pub(crate) fetched_cipher: *mut c_void,
}
