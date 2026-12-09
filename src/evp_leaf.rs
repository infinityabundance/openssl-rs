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

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};
use core::sync::atomic::AtomicI32;

/// The `bn` limb storage word: an unsigned machine word.
///
/// [`BigNum`] below stores its magnitude as `Vec<Limb>`, so the alias lives with
/// the representation it types; `bn::limbs` re-exports it for the crypto tree.
/// It is a pure alias with no invariant of its own.
pub(crate) type Limb = u64;
const _: () = {
    assert!(core::mem::size_of::<Limb>() == core::mem::size_of::<u64>());
    assert!(core::mem::align_of::<Limb>() == core::mem::align_of::<u64>());
};

/// `EVP_MAX_IV_LENGTH`.
const EVP_MAX_IV_LENGTH: usize = 16;
/// `EVP_MAX_BLOCK_LENGTH`.
const EVP_MAX_BLOCK_LENGTH: usize = 32;

// ---------------------------------------------------------------------------------------------
// Algorithm identities the SSL tree names. The values are the authority's NID
// numbers, spelled here so the leaf does not pull in the object table.
// ---------------------------------------------------------------------------------------------

/// `EVP_PKEY_RSA` = `NID_rsaEncryption` — `include/openssl/evp.h:63`.
pub(crate) const EVP_PKEY_RSA: c_int = 6;
/// `EVP_PKEY_RSA_PSS` = `NID_rsassaPss` — `include/openssl/evp.h:65`.
pub(crate) const EVP_PKEY_RSA_PSS: c_int = 912;
/// `EVP_PKEY_DSA` = `NID_dsa` — `include/openssl/evp.h:66`.
pub(crate) const EVP_PKEY_DSA: c_int = 116;
/// `EVP_PKEY_EC` = `NID_X9_62_id_ecPublicKey` — `include/openssl/evp.h:73`.
pub(crate) const EVP_PKEY_EC: c_int = 408;
/// `EVP_PKEY_ED25519` = `NID_ED25519` — `include/openssl/evp.h:83`.
pub(crate) const EVP_PKEY_ED25519: c_int = 1087;
/// `EVP_PKEY_ED448` = `NID_ED448` — `include/openssl/evp.h:85`.
pub(crate) const EVP_PKEY_ED448: c_int = 1088;

/// `RSA_PKCS1_PADDING` — `include/openssl/rsa.h:194`.
pub(crate) const RSA_PKCS1_PADDING: c_int = 1;
/// `RSA_NO_PADDING` — `include/openssl/rsa.h:195`.
pub(crate) const RSA_NO_PADDING: c_int = 3;
/// `RSA_PKCS1_WITH_TLS_PADDING` — `include/openssl/rsa.h:201`.
pub(crate) const RSA_PKCS1_WITH_TLS_PADDING: c_int = 7;

/// `OSSL_KEYMGMT_SELECT_PRIVATE_KEY`.
pub(crate) const OSSL_KEYMGMT_SELECT_PRIVATE_KEY: c_int = 0x01;
/// `OSSL_KEYMGMT_SELECT_PUBLIC_KEY`.
pub(crate) const OSSL_KEYMGMT_SELECT_PUBLIC_KEY: c_int = 0x02;
/// `OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS` — the authority's `SELECT_PARAMETERS`.
pub(crate) const OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS: c_int = 0x04;
/// `OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS`.
pub(crate) const OSSL_KEYMGMT_SELECT_OTHER_PARAMETERS: c_int = 0x80;

/// `pem_password_cb` — `include/openssl/pem.h:57`'s function *type*.
///
/// A type and not a pointer, exactly as `d2i_of_void` is, so a parameter spelled
/// `pem_password_cb *` is a bare function pointer and a NULL one is `Option::None`.
pub type PemPasswordCb = unsafe extern "C" fn(*mut c_char, c_int, c_int, *mut c_void) -> c_int;

// ---------------------------------------------------------------------------------------------
// Provider-side function types. Every one names only types defined in this leaf
// (`OsslParam` is defined below), so they live here beside the structs whose fields
// they type.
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

/// `OSSL_FUNC_cipher_encrypt_init_fn` / `_decrypt_init_fn`.
pub(crate) type CipherInitFn = unsafe extern "C" fn(
    *mut c_void,
    *const u8,
    usize,
    *const u8,
    usize,
    *const OsslParam,
) -> c_int;

/// `OSSL_FUNC_cipher_get_params_fn` — no context, because the parameters are the *method's*.
pub(crate) type CipherGetParamsFn = unsafe extern "C" fn(*mut OsslParam) -> c_int;
/// `OSSL_FUNC_cipher_get_ctx_params_fn`.
pub(crate) type CipherGetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *mut OsslParam) -> c_int;
/// `OSSL_FUNC_cipher_set_ctx_params_fn`.
pub(crate) type CipherSetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_cipher_gettable_params_fn` — takes the provider context, which is why
/// `EVP_CIPHER_gettable_params` reaches for `ossl_provider_ctx`.
pub(crate) type CipherGettableParamsFn = unsafe extern "C" fn(*mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_cipher_gettable_ctx_params_fn`.
pub(crate) type CipherGettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_cipher_settable_ctx_params_fn`.
pub(crate) type CipherSettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_cipher_pipeline_encrypt_init_fn` / `_pipeline_decrypt_init_fn`. The two differ
/// only in name; the authority's dispatch walk sets two separate fields from them.
pub(crate) type CipherPipelineInitFn = unsafe extern "C" fn(
    *mut c_void,
    *const u8,
    usize,
    usize,
    *mut *const u8,
    usize,
    *const OsslParam,
) -> c_int;

/// `OSSL_FUNC_cipher_encrypt_skey_init_fn` / `_decrypt_skey_init_fn`.
pub(crate) type CipherSkeyInitFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const u8, usize, *const OsslParam) -> c_int;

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
/// Fields typed `*mut c_void` are the erased cross-links: `prov` (an `OsslProvider *`). The
/// provider callbacks name only leaf types and keep their typed `Option<...>` fields.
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
    /// `OSSL_FUNC_cipher_encrypt_init_fn *einit`.
    pub(crate) einit: Option<CipherInitFn>,
    /// `OSSL_FUNC_cipher_decrypt_init_fn *dinit`.
    pub(crate) dinit: Option<CipherInitFn>,
    /// `OSSL_FUNC_cipher_update_fn *cupdate`.
    pub(crate) cupdate: Option<CipherUpdateFn>,
    /// `OSSL_FUNC_cipher_final_fn *cfinal`.
    pub(crate) cfinal: Option<CipherFinalFn>,
    /// `OSSL_FUNC_cipher_cipher_fn *ccipher`.
    pub(crate) ccipher: Option<CipherCipherFn>,
    /// `OSSL_FUNC_cipher_pipeline_encrypt_init_fn *p_einit`.
    pub(crate) p_einit: Option<CipherPipelineInitFn>,
    /// `OSSL_FUNC_cipher_pipeline_decrypt_init_fn *p_dinit`.
    pub(crate) p_dinit: Option<CipherPipelineInitFn>,
    /// `OSSL_FUNC_cipher_pipeline_update_fn *p_cupdate`.
    pub(crate) p_cupdate: Option<CipherPipelineUpdateFn>,
    /// `OSSL_FUNC_cipher_pipeline_final_fn *p_cfinal`.
    pub(crate) p_cfinal: Option<CipherPipelineFinalFn>,
    /// `OSSL_FUNC_cipher_freectx_fn *freectx`.
    pub(crate) freectx: Option<CipherFreeCtxFn>,
    /// `OSSL_FUNC_cipher_dupctx_fn *dupctx`.
    pub(crate) dupctx: Option<CipherDupCtxFn>,
    /// `OSSL_FUNC_cipher_get_params_fn *get_params`.
    pub(crate) get_params: Option<CipherGetParamsFn>,
    /// `OSSL_FUNC_cipher_get_ctx_params_fn *get_ctx_params`.
    pub(crate) get_ctx_params: Option<CipherGetCtxParamsFn>,
    /// `OSSL_FUNC_cipher_set_ctx_params_fn *set_ctx_params`.
    pub(crate) set_ctx_params: Option<CipherSetCtxParamsFn>,
    /// `OSSL_FUNC_cipher_gettable_params_fn *gettable_params`.
    pub(crate) gettable_params: Option<CipherGettableParamsFn>,
    /// `OSSL_FUNC_cipher_gettable_ctx_params_fn *gettable_ctx_params`.
    pub(crate) gettable_ctx_params: Option<CipherGettableCtxParamsFn>,
    /// `OSSL_FUNC_cipher_settable_ctx_params_fn *settable_ctx_params`.
    pub(crate) settable_ctx_params: Option<CipherSettableCtxParamsFn>,
    /// `OSSL_FUNC_cipher_encrypt_skey_init_fn *einit_skey`.
    pub(crate) einit_skey: Option<CipherSkeyInitFn>,
    /// `OSSL_FUNC_cipher_decrypt_skey_init_fn *dinit_skey`.
    pub(crate) dinit_skey: Option<CipherSkeyInitFn>,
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
#[repr(C)]
pub struct EvpCipherCtx {
    /// `const EVP_CIPHER *cipher` — borrowed, the reference is held by `fetched_cipher`.
    pub(crate) cipher: *const EvpCipher,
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
    /// `EVP_CIPHER *fetched_cipher` — owned, and `cipher` borrows it.
    pub(crate) fetched_cipher: *mut EvpCipher,
}

// ---------------------------------------------------------------------------------------------
// Digest (`EVP_MD`, `EVP_MD_CTX`). Every callback type names only leaf types and lives
// here; `OsslParam` is defined below in this leaf.
// ---------------------------------------------------------------------------------------------

/// `int (*init)(EVP_MD_CTX *)`.
pub(crate) type MdLegacyInitFn = unsafe extern "C" fn(*mut EvpMdCtx) -> c_int;
/// `int (*update)(EVP_MD_CTX *, const void *, size_t)` — also `EVP_MD_CTX`'s own member.
pub(crate) type MdLegacyUpdateFn =
    unsafe extern "C" fn(*mut EvpMdCtx, *const c_void, usize) -> c_int;
/// `int (*final)(EVP_MD_CTX *, unsigned char *)`.
pub(crate) type MdLegacyFinalFn = unsafe extern "C" fn(*mut EvpMdCtx, *mut c_uchar) -> c_int;
/// `int (*copy)(EVP_MD_CTX *, const EVP_MD_CTX *)`.
pub(crate) type MdLegacyCopyFn = unsafe extern "C" fn(*mut EvpMdCtx, *const EvpMdCtx) -> c_int;
/// `int (*cleanup)(EVP_MD_CTX *)`.
pub(crate) type MdLegacyCleanupFn = unsafe extern "C" fn(*mut EvpMdCtx) -> c_int;
/// `int (*md_ctrl)(EVP_MD_CTX *, int, int, void *)`.
pub(crate) type MdLegacyCtrlFn =
    unsafe extern "C" fn(*mut EvpMdCtx, c_int, c_int, *mut c_void) -> c_int;

/// `OSSL_FUNC_digest_newctx_fn` — `void *(*)(void *provctx)`.
pub(crate) type DigestNewCtxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_digest_update_fn` — `int (*)(void *dctx, const unsigned char *in, size_t inl)`.
pub(crate) type DigestUpdateFn = unsafe extern "C" fn(*mut c_void, *const c_uchar, usize) -> c_int;
/// `OSSL_FUNC_digest_final_fn` — `int (*)(void *dctx, unsigned char *out, size_t *outl,
/// size_t outsz)`.
pub(crate) type DigestFinalFn =
    unsafe extern "C" fn(*mut c_void, *mut c_uchar, *mut usize, usize) -> c_int;
/// `OSSL_FUNC_digest_squeeze_fn` — the same signature as `_final`.
pub(crate) type DigestSqueezeFn =
    unsafe extern "C" fn(*mut c_void, *mut c_uchar, *mut usize, usize) -> c_int;
/// `OSSL_FUNC_digest_digest_fn` — the one-shot form.
pub(crate) type DigestDigestFn = unsafe extern "C" fn(
    *mut c_void,
    *const c_uchar,
    usize,
    *mut c_uchar,
    *mut usize,
    usize,
) -> c_int;
/// `OSSL_FUNC_digest_freectx_fn` — `void (*)(void *dctx)`.
pub(crate) type DigestFreeCtxFn = unsafe extern "C" fn(*mut c_void);
/// `OSSL_FUNC_digest_dupctx_fn` — `void *(*)(void *dctx)`.
pub(crate) type DigestDupCtxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_digest_copyctx_fn` — `void (*)(void *outctx, void *inctx)`.
pub(crate) type DigestCopyCtxFn = unsafe extern "C" fn(*mut c_void, *mut c_void);

/// `OSSL_FUNC_digest_init_fn` — `int (*)(void *dctx, const OsslParam params[])`.
pub(crate) type DigestInitFn = unsafe extern "C" fn(*mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_digest_get_params_fn` — `int (*)(OsslParam params[])`.
pub(crate) type DigestGetParamsFn = unsafe extern "C" fn(*mut OsslParam) -> c_int;
/// `OSSL_FUNC_digest_set_ctx_params_fn` — `int (*)(void *vctx, const OsslParam params[])`.
pub(crate) type DigestSetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_digest_get_ctx_params_fn` — `int (*)(void *vctx, OsslParam params[])`.
pub(crate) type DigestGetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *mut OsslParam) -> c_int;
/// `OSSL_FUNC_digest_gettable_params_fn` — `const OsslParam *(*)(void *provctx)`.
pub(crate) type DigestGettableParamsFn = unsafe extern "C" fn(*mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_digest_settable_ctx_params_fn` — `const OsslParam *(*)(void *dctx,
/// void *provctx)`.
pub(crate) type DigestSettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_digest_gettable_ctx_params_fn` — the same signature.
pub(crate) type DigestGettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;

/// `struct evp_md_st` — `EVP_MD`, from `include/crypto/evp.h`.
///
/// Field order is the authority's: everything above `name_id` is the legacy method and
/// everything below is the provider-side one, with `origin` saying which is live.
///
/// **`pub` for the reason every internal type in an exported signature is**: `EVP_MD_fetch` and
/// its siblings are exported and the authority keeps this struct in a non-installed header.
/// Every field is `pub(crate)`, so nothing outside this crate can name or reach one.
///
/// Fields typed `*mut c_void` are the erased cross-link `prov` (an `OsslProvider *`).
/// The provider callbacks name only leaf types and keep their typed fields.
#[repr(C)]
pub struct EvpMd {
    /// `int type` — the legacy NID, or `NID_undef`.
    pub(crate) type_: c_int,
    /// `int pkey_type`.
    pub(crate) pkey_type: c_int,
    /// `int md_size` — filled by `evp_md_cache_constants` from the provider.
    pub(crate) md_size: c_int,
    /// `unsigned long flags` — `EVP_MD_FLAG_*`.
    pub(crate) flags: c_ulong,
    /// `int origin` — `EVP_ORIG_DYNAMIC` or `EVP_ORIG_METH`.
    pub(crate) origin: c_int,
    /// `int (*init)(EVP_MD_CTX *)`.
    pub(crate) init: Option<MdLegacyInitFn>,
    /// `int (*update)(EVP_MD_CTX *, const void *, size_t)`.
    pub(crate) update: Option<MdLegacyUpdateFn>,
    /// `int (*final)(EVP_MD_CTX *, unsigned char *)`.
    pub(crate) final_: Option<MdLegacyFinalFn>,
    /// `int (*copy)(EVP_MD_CTX *, const EVP_MD_CTX *)`.
    pub(crate) copy: Option<MdLegacyCopyFn>,
    /// `int (*cleanup)(EVP_MD_CTX *)`.
    pub(crate) cleanup: Option<MdLegacyCleanupFn>,
    /// `int block_size`.
    pub(crate) block_size: c_int,
    /// `int ctx_size` — how big `ctx->md_data` must be; the legacy half's business.
    pub(crate) ctx_size: c_int,
    /// `int (*md_ctrl)(EVP_MD_CTX *, int, int, void *)`.
    pub(crate) md_ctrl: Option<MdLegacyCtrlFn>,
    /// `int name_id` — the namemap identity the method was fetched under.
    pub(crate) name_id: c_int,
    /// `char *type_name` — the first alias, owned.
    pub(crate) type_name: *mut c_char,
    /// `const char *description` — the provider's own string, **not** owned.
    pub(crate) description: *const c_char,
    /// `OSSL_PROVIDER *prov` — erased; see `EvpMd::provider`.
    pub(crate) prov: *mut c_void,
    /// `CRYPTO_REF_COUNT refcnt`.
    pub(crate) refcnt: AtomicI32,
    /// `OSSL_FUNC_digest_newctx_fn *newctx`.
    pub(crate) newctx: Option<DigestNewCtxFn>,
    /// `OSSL_FUNC_digest_init_fn *dinit`.
    pub(crate) dinit: Option<DigestInitFn>,
    /// `OSSL_FUNC_digest_update_fn *dupdate`.
    pub(crate) dupdate: Option<DigestUpdateFn>,
    /// `OSSL_FUNC_digest_final_fn *dfinal`.
    pub(crate) dfinal: Option<DigestFinalFn>,
    /// `OSSL_FUNC_digest_squeeze_fn *dsqueeze`.
    pub(crate) dsqueeze: Option<DigestSqueezeFn>,
    /// `OSSL_FUNC_digest_digest_fn *digest`.
    pub(crate) digest: Option<DigestDigestFn>,
    /// `OSSL_FUNC_digest_freectx_fn *freectx`.
    pub(crate) freectx: Option<DigestFreeCtxFn>,
    /// `OSSL_FUNC_digest_copyctx_fn *copyctx`.
    pub(crate) copyctx: Option<DigestCopyCtxFn>,
    /// `OSSL_FUNC_digest_dupctx_fn *dupctx`.
    pub(crate) dupctx: Option<DigestDupCtxFn>,
    /// `OSSL_FUNC_digest_get_params_fn *get_params`.
    pub(crate) get_params: Option<DigestGetParamsFn>,
    /// `OSSL_FUNC_digest_set_ctx_params_fn *set_ctx_params`.
    pub(crate) set_ctx_params: Option<DigestSetCtxParamsFn>,
    /// `OSSL_FUNC_digest_get_ctx_params_fn *get_ctx_params`.
    pub(crate) get_ctx_params: Option<DigestGetCtxParamsFn>,
    /// `OSSL_FUNC_digest_gettable_params_fn *gettable_params`.
    pub(crate) gettable_params: Option<DigestGettableParamsFn>,
    /// `OSSL_FUNC_digest_settable_ctx_params_fn *settable_ctx_params`.
    pub(crate) settable_ctx_params: Option<DigestSettableCtxParamsFn>,
    /// `OSSL_FUNC_digest_gettable_ctx_params_fn *gettable_ctx_params`.
    pub(crate) gettable_ctx_params: Option<DigestGettableCtxParamsFn>,
}

/// `struct evp_md_ctx_st` — `EVP_MD_CTX`, from `crypto/evp/evp_local.h`.
///
/// Field order is the authority's: `reqdigest` first (what the caller asked for), then the
/// method that will actually run; `algctx` and `fetched_digest` arrived with the provider
/// interface. **`pub` for the reason every internal type in an exported signature is**:
/// `EVP_MD_CTX_new` returns one and twenty siblings take one. Every field is `pub(crate)`.
///
#[repr(C)]
pub struct EvpMdCtx {
    /// `const EVP_MD *reqdigest` — `EVP_MD_CTX_get0_md` answers this.
    pub(crate) reqdigest: *const EvpMd,
    /// `const EVP_MD *digest` — what will actually run.
    pub(crate) digest: *const EvpMd,
    /// `ENGINE *engine` — **always NULL** here; ENGINE is Phase 13's.
    pub(crate) engine: *mut c_void,
    /// `unsigned long flags` — the `EVP_MD_CTX_FLAG_*` bits.
    pub(crate) flags: c_ulong,
    /// `void *md_data` — the legacy half's block, `digest->ctx_size` bytes.
    pub(crate) md_data: *mut c_void,
    /// `EVP_PKEY_CTX *pctx` — owned, or claimed by the caller with
    /// `EVP_MD_CTX_FLAG_KEEP_PKEY_CTX`.
    pub(crate) pctx: *mut EvpPkeyCtx,
    /// `int (*update)(EVP_MD_CTX *, const void *, size_t)` — copied from the method.
    pub(crate) update: Option<MdLegacyUpdateFn>,
    /// `void *algctx` — the provider half's opaque context, from `newctx`.
    pub(crate) algctx: *mut c_void,
    /// `EVP_MD *fetched_digest` — a second reference to a method this context fetched itself.
    pub(crate) fetched_digest: *mut EvpMd,
}

// ---------------------------------------------------------------------------------------------
// `EVP_PKEY` and `EVP_PKEY_CTX`. The cross-links to non-leaf crypto structs (`EvpKeyMgmt`,
// `EvpPkeyAsn1Method`, `EvpAsymCipher`, `EvpKem`, `EvpPkeyMethod`) are erased to
// `*mut c_void` / `*const c_void`; the typed accessors live in `evp::pkey` and
// `evp::pkey_ctx`. `Engine`, `BigNum`, `EvpKeyExch` and `EvpSignature` are leaf types, so the
// fields that name them stay typed. Every erased field was already a pointer, so size,
// alignment and offsets are unchanged.
// ---------------------------------------------------------------------------------------------

/// `struct evp_pkey_st`'s `cache` member — the four computed key properties.
#[repr(C)]
pub struct EvpPkeyCache {
    /// `int bits`.
    pub(crate) bits: c_int,
    /// `int security_bits`.
    pub(crate) security_bits: c_int,
    /// `int security_category`.
    pub(crate) security_category: c_int,
    /// `int size`.
    pub(crate) size: c_int,
}

/// `struct evp_pkey_st` — `EVP_PKEY`, legacy block and provider block.
///
/// `ameth` and `keymgmt` are erased cross-links with typed accessors in `evp::pkey`; `engine` and
/// `pmeth_engine` name the leaf `Engine`. `pkey` and `legacy_cache_pkey` are the authority's union
/// spelled as its `.ptr` member and stay untyped.
#[repr(C)]
pub struct EvpPkey {
    /// `int type` — legacy NID, `EVP_PKEY_KEYMGMT`, or `EVP_PKEY_NONE`.
    pub(crate) type_: c_int,
    /// `int save_type` — the type as it was asked for.
    pub(crate) save_type: c_int,
    /// `const EVP_PKEY_ASN1_METHOD *ameth` — erased; see `EvpPkey::ameth`.
    pub(crate) ameth: *mut c_void,
    /// `ENGINE *engine` — Phase 13's object, written by nothing here.
    pub(crate) engine: *mut Engine,
    /// `ENGINE *pmeth_engine` — Phase 13's.
    pub(crate) pmeth_engine: *mut Engine,
    /// `union legacy_pkey_st pkey` — the origin legacy key, `.ptr` spelling.
    pub(crate) pkey: *mut c_void,
    /// `union legacy_pkey_st legacy_cache_pkey` — the non-origin legacy key.
    pub(crate) legacy_cache_pkey: *mut c_void,
    /// `CRYPTO_REF_COUNT references`.
    pub(crate) references: AtomicI32,
    /// `CRYPTO_RWLOCK *lock` — opaque; see [`CryptoRwlockHandle`].
    pub(crate) lock: *mut CryptoRwlockHandle,
    /// `STACK_OF(X509_ATTRIBUTE) *attributes`.
    pub(crate) attributes: *mut OpenSslStack,
    /// `int save_parameters`.
    pub(crate) save_parameters: c_int,
    /// `unsigned int foreign : 1` — projected as four-byte storage.
    pub(crate) foreign: c_int,
    /// `CRYPTO_EX_DATA ex_data`.
    pub(crate) ex_data: CryptoExData,
    /// `EVP_KEYMGMT *keymgmt` — erased; see `EvpPkey::keymgmt`.
    pub(crate) keymgmt: *mut c_void,
    /// `void *keydata` — owned by `keymgmt`.
    pub(crate) keydata: *mut c_void,
    /// `size_t dirty_cnt`.
    pub(crate) dirty_cnt: usize,
    /// `STACK_OF(OP_CACHE_ELEM) *operation_cache`.
    pub(crate) operation_cache: *mut OpenSslStack,
    /// `size_t dirty_cnt_copy`.
    pub(crate) dirty_cnt_copy: usize,
    /// `struct { int bits; ... } cache`.
    pub(crate) cache: EvpPkeyCache,
}

/// `struct evp_pkey_ctx_st`'s `cached_parameters` member.
#[repr(C)]
pub struct CachedParameters {
    /// `char *dist_id_name` — owned.
    pub(crate) dist_id_name: *mut c_char,
    /// `void *dist_id` — owned.
    pub(crate) dist_id: *mut c_void,
    /// `size_t dist_id_len`.
    pub(crate) dist_id_len: usize,
    /// `unsigned int dist_id_set : 1` — projected as four-byte storage.
    pub(crate) dist_id_set: c_int,
}

/// `EVP_PKEY_gen_cb` — `typedef int EVP_PKEY_gen_cb(EVP_PKEY_CTX *ctx)`.
pub(crate) type EvpPkeyGenCb = unsafe extern "C" fn(*mut EvpPkeyCtx) -> c_int;

/// `struct evp_pkey_ctx_st` — `EVP_PKEY_CTX`, with the `op` union flattened.
///
/// `keymgmt`, `op_ciph_cipher` and `op_encap_kem` are erased cross-links with typed accessors in
/// `evp::pkey_ctx`; `op_kex_exchange`, `op_sig_signature`, `engine`, `rsa_pubexp` and `pmeth`
/// name leaf types and stay typed, as do `pkey` and `peerkey` because `EvpPkey` is in this leaf.
#[repr(C)]
pub struct EvpPkeyCtx {
    /// `int operation`.
    pub(crate) operation: c_int,
    /// `OSSL_LIB_CTX *libctx`.
    pub(crate) libctx: *mut c_void,
    /// `char *propquery` — owned.
    pub(crate) propquery: *mut c_char,
    /// `const char *keytype` — borrowed.
    pub(crate) keytype: *const c_char,
    /// `EVP_KEYMGMT *keymgmt` — erased; see `EvpPkeyCtx::keymgmt`.
    pub(crate) keymgmt: *mut c_void,
    /// `op.keymgmt.genctx`.
    pub(crate) op_keymgmt_genctx: *mut c_void,
    /// `op.kex.exchange` — the key-exchange method this operation references.
    pub(crate) op_kex_exchange: *mut EvpKeyExch,
    /// `op.kex.algctx`.
    pub(crate) op_kex_algctx: *mut c_void,
    /// `op.sig.signature` — the signature method this operation references.
    pub(crate) op_sig_signature: *mut EvpSignature,
    /// `op.sig.algctx`.
    pub(crate) op_sig_algctx: *mut c_void,
    /// `op.ciph.cipher` — erased; see `EvpPkeyCtx::op_ciph_cipher`.
    pub(crate) op_ciph_cipher: *mut c_void,
    /// `op.ciph.algctx`.
    pub(crate) op_ciph_algctx: *mut c_void,
    /// `op.encap.kem` — erased; see `EvpPkeyCtx::op_encap_kem`.
    pub(crate) op_encap_kem: *mut c_void,
    /// `op.encap.algctx`.
    pub(crate) op_encap_algctx: *mut c_void,
    /// `cached_parameters`.
    pub(crate) cached_parameters: CachedParameters,
    /// `void *app_data`.
    pub(crate) app_data: *mut c_void,
    /// `EVP_PKEY_gen_cb *pkey_gencb`.
    pub(crate) pkey_gencb: Option<EvpPkeyGenCb>,
    /// `int *keygen_info` — caller's array.
    pub(crate) keygen_info: *mut c_int,
    /// `int keygen_info_count`.
    pub(crate) keygen_info_count: c_int,
    /// `int legacy_keytype`.
    pub(crate) legacy_keytype: c_int,
    /// `const EVP_PKEY_METHOD *pmeth` — erased; see `EvpPkeyCtx::pmeth`.
    pub(crate) pmeth: *const c_void,
    /// `ENGINE *engine` — Phase 13's.
    #[allow(dead_code)]
    pub(crate) engine: *mut Engine,
    /// `EVP_PKEY *pkey` — holding a reference, or NULL.
    pub(crate) pkey: *mut EvpPkey,
    /// `EVP_PKEY *peerkey` — holding a reference, or NULL.
    pub(crate) peerkey: *mut EvpPkey,
    /// `void *data`.
    pub(crate) data: *mut c_void,
    /// `unsigned int flag_call_digest_custom : 1` — projected as four-byte storage.
    pub(crate) flag_call_digest_custom: c_int,
    /// `BIGNUM *rsa_pubexp` — owned, from `EVP_PKEY_CTX_set_rsa_keygen_pubexp`.
    pub(crate) rsa_pubexp: *mut BigNum,
}

// ---------------------------------------------------------------------------------------------
// Shared leaf definitions moved here so the exported ABI can name them without an
// `evp`/`bn`/`runtime`/`engine`/`params` implementation dependency. Their impls stay with
// their owner modules, which re-export the type under its original path.
// ---------------------------------------------------------------------------------------------

/// The authority's `BIGNUM`.
///
/// The definition lives here so `EVP_PKEY_get_bn_param`'s exported signature can name it;
/// `crate::bn::bignum` owns the representation invariants and re-exports it.
#[repr(C)]
pub struct BigNum {
    /// Little-endian magnitude with no trailing zero limbs.
    pub(crate) d: Vec<Limb>,
    /// Non-zero when the value is negative. Never set on zero.
    pub(crate) neg: c_int,
    /// The `BN_FLG_*` bits `BN_get_flags` reports.
    pub(crate) flags: c_int,
}

/// Opaque handle matching the C `OPENSSL_STACK *`.
#[repr(C)]
pub struct OpenSslStack {
    _private: [u8; 0],
}
// Pin the opaque representation the SSL tree already depends on: `OPENSSL_STACK`
// is defined inside the stack implementation, so a consumer only ever holds a
// pointer to it. The size/align are the zero-sized C handle's, not a capacity or
// order contract (that lives, privately, in `runtime::stack::Inner`).
const _: () = {
    assert!(core::mem::size_of::<OpenSslStack>() == 0);
    assert!(core::mem::align_of::<OpenSslStack>() == 1);
};

// ---------------------------------------------------------------------------------------------
// Opaque pointer targets for the exported EC accessor ABI.
//
// `crypto_abi` declares `EVP_PKEY_get0_EC_KEY`, `EC_KEY_get0_group` and
// `EC_GROUP_get_curve_name`, and `ec_abi` defines those symbols. Both sides name
// these handles, which keeps the `extern "C"` signatures FFI-safe (a zero-sized
// `[u8; 0]` pointee) while the concrete `EcKey`/`EcGroup` — whose fields reach the
// non-`repr(C)` `MontCtx` — stay inside the gated `ec` tree. Only the pointer
// crosses; no layout knowledge is asserted about either handle.
// ---------------------------------------------------------------------------------------------

/// Opaque handle matching the C `EC_KEY *`.
///
/// The exported definition (`crate::ec_abi`) casts it to `crate::ec::EcKey`
/// inside the boundary; a pointer-to-pointer cast asserts nothing about layout.
#[repr(C)]
pub struct EcKeyHandle {
    _opaque: [u8; 0],
}
const _: () = {
    assert!(core::mem::size_of::<EcKeyHandle>() == 0);
    assert!(core::mem::align_of::<EcKeyHandle>() == 1);
};

/// Opaque handle matching the C `EC_GROUP *`. See [`EcKeyHandle`].
#[repr(C)]
pub struct EcGroupHandle {
    _opaque: [u8; 0],
}
const _: () = {
    assert!(core::mem::size_of::<EcGroupHandle>() == 0);
    assert!(core::mem::align_of::<EcGroupHandle>() == 1);
};

/// Opaque handle matching the C `RSA *`.
///
/// `crypto_abi` declares the legacy-RSA entry points with this handle, and
/// `crate::rsa_abi` defines those symbols with the same handle, casting to
/// `crate::rsa::Rsa` only inside the boundary. A pointer-to-pointer cast asserts
/// nothing about layout, so `Rsa` (whose fields reach the non-`repr(C)` `MontCtx`
/// and `Vec`-backed contexts) stays private to the gated `rsa` tree.
#[repr(C)]
pub struct RsaHandle {
    _opaque: [u8; 0],
}
const _: () = {
    assert!(core::mem::size_of::<RsaHandle>() == 0);
    assert!(core::mem::align_of::<RsaHandle>() == 1);
};

/// Opaque handle matching the C `CRYPTO_RWLOCK *`.
///
/// The leaf structs store `*mut CryptoRwlockHandle`; the modules that own the
/// lock cast to `crate::runtime::thread::CryptoRwlock` at the lock/unlock
/// boundary. Only the pointer crosses, and a pointer-to-pointer cast asserts
/// nothing about `CryptoRwlock`'s layout, which stays private to the gated
/// `runtime` tree.
#[repr(C)]
pub struct CryptoRwlockHandle {
    _opaque: [u8; 0],
}
const _: () = {
    assert!(core::mem::size_of::<CryptoRwlockHandle>() == 0);
    assert!(core::mem::align_of::<CryptoRwlockHandle>() == 1);
};

/// The layout-compatible representation of C's `CRYPTO_EX_DATA`.
///
/// The struct is public and caller-allocated, so its field order and size are ABI.
#[repr(C)]
pub struct CryptoExData {
    /// `OSSL_LIB_CTX *ctx` — stored and copied verbatim.
    pub ctx: *mut c_void,
    /// `STACK_OF(void) *sk` — one slot per registered index, allocated lazily.
    pub sk: *mut OpenSslStack,
}

// ---------------------------------------------------------------------------------------------
// Fetched provider method objects for key exchange and signatures. They live here so
// `crypto_abi` and the SSL tree can name them without reaching into `evp::exchange` /
// `evp::signature`. Only `prov` names a non-leaf type (`OsslProvider`), so it is erased to
// `*mut c_void`; the typed accessors are `EvpKeyExch::provider` / `EvpSignature::provider` in
// those modules. Every other field is a function pointer over `void *`, scalars and `OsslParam`,
// all of which are leaf here.
// ---------------------------------------------------------------------------------------------

/// `OSSL_FUNC_keyexch_newctx_fn`.
pub(crate) type KeyexchNewctxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_keyexch_init_fn`.
pub(crate) type KeyexchInitFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_keyexch_set_peer_fn`.
pub(crate) type KeyexchSetPeerFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
/// `OSSL_FUNC_keyexch_derive_fn` — four arguments; the last is the caller's buffer length.
pub(crate) type KeyexchDeriveFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize) -> c_int;
/// `OSSL_FUNC_keyexch_freectx_fn`.
pub(crate) type KeyexchFreectxFn = unsafe extern "C" fn(*mut c_void);
/// `OSSL_FUNC_keyexch_dupctx_fn`.
pub(crate) type KeyexchDupctxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_keyexch_set_ctx_params_fn`.
pub(crate) type KeyexchSetCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_keyexch_settable_ctx_params_fn`.
pub(crate) type KeyexchSettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_keyexch_get_ctx_params_fn`.
pub(crate) type KeyexchGetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *mut OsslParam) -> c_int;
/// `OSSL_FUNC_keyexch_gettable_ctx_params_fn`.
pub(crate) type KeyexchGettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_keyexch_derive_skey_fn` — returns `void *`; the fourth parameter is the
/// `skeymgmt_import` pointer, spelled inline here so the leaf names no non-leaf alias.
pub(crate) type KeyexchDeriveSkeyFn = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut c_void,
    Option<unsafe extern "C" fn(*mut c_void, c_int, *const OsslParam) -> *mut c_void>,
    usize,
    *const OsslParam,
) -> *mut c_void;

/// `struct evp_keyexch_st` — `crypto/evp/evp_local.h`.
#[repr(C)]
pub struct EvpKeyExch {
    /// `int name_id`.
    pub(crate) name_id: c_int,
    /// `char *type_name` — the first alias, owned.
    pub(crate) type_name: *mut c_char,
    /// `const char *description` — the provider's own string, **not** owned.
    pub(crate) description: *const c_char,
    /// `OSSL_PROVIDER *prov` — erased to `void *`; see `EvpKeyExch::provider`.
    pub(crate) prov: *mut c_void,
    /// `CRYPTO_REF_COUNT refcnt`.
    pub(crate) refcnt: AtomicI32,
    /// `OSSL_FUNC_keyexch_newctx_fn *newctx`.
    pub(crate) newctx: Option<KeyexchNewctxFn>,
    /// `OSSL_FUNC_keyexch_init_fn *init`.
    pub(crate) init: Option<KeyexchInitFn>,
    /// `OSSL_FUNC_keyexch_set_peer_fn *set_peer`.
    pub(crate) set_peer: Option<KeyexchSetPeerFn>,
    /// `OSSL_FUNC_keyexch_derive_fn *derive`.
    pub(crate) derive: Option<KeyexchDeriveFn>,
    /// `OSSL_FUNC_keyexch_freectx_fn *freectx`.
    pub(crate) freectx: Option<KeyexchFreectxFn>,
    /// `OSSL_FUNC_keyexch_dupctx_fn *dupctx`.
    pub(crate) dupctx: Option<KeyexchDupctxFn>,
    /// `OSSL_FUNC_keyexch_set_ctx_params_fn *set_ctx_params`.
    pub(crate) set_ctx_params: Option<KeyexchSetCtxParamsFn>,
    /// `OSSL_FUNC_keyexch_settable_ctx_params_fn *settable_ctx_params`.
    pub(crate) settable_ctx_params: Option<KeyexchSettableCtxParamsFn>,
    /// `OSSL_FUNC_keyexch_get_ctx_params_fn *get_ctx_params`.
    pub(crate) get_ctx_params: Option<KeyexchGetCtxParamsFn>,
    /// `OSSL_FUNC_keyexch_gettable_ctx_params_fn *gettable_ctx_params`.
    pub(crate) gettable_ctx_params: Option<KeyexchGettableCtxParamsFn>,
    /// `OSSL_FUNC_keyexch_derive_skey_fn *derive_skey`.
    pub(crate) derive_skey: Option<KeyexchDeriveSkeyFn>,
}

/// `OSSL_FUNC_signature_newctx_fn`.
pub(crate) type SignatureNewctxFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
/// `OSSL_FUNC_signature_sign_init_fn`.
pub(crate) type SignatureSignInitFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_sign_fn`.
pub(crate) type SignatureSignFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_sign_message_init_fn`.
pub(crate) type SignatureSignMessageInitFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_sign_message_update_fn`.
pub(crate) type SignatureSignMessageUpdateFn =
    unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_sign_message_final_fn`.
pub(crate) type SignatureSignMessageFinalFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize) -> c_int;
/// `OSSL_FUNC_signature_verify_init_fn`.
pub(crate) type SignatureVerifyInitFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_verify_fn`.
pub(crate) type SignatureVerifyFn =
    unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_verify_message_init_fn`.
pub(crate) type SignatureVerifyMessageInitFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_verify_message_update_fn`.
pub(crate) type SignatureVerifyMessageUpdateFn =
    unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_verify_message_final_fn`.
pub(crate) type SignatureVerifyMessageFinalFn = unsafe extern "C" fn(*mut c_void) -> c_int;
/// `OSSL_FUNC_signature_verify_recover_init_fn`.
pub(crate) type SignatureVerifyRecoverInitFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_verify_recover_fn`.
pub(crate) type SignatureVerifyRecoverFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_digest_sign_init_fn`.
pub(crate) type SignatureDigestSignInitFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_digest_sign_update_fn`.
pub(crate) type SignatureDigestSignUpdateFn =
    unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_digest_sign_final_fn`.
pub(crate) type SignatureDigestSignFinalFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize) -> c_int;
/// `OSSL_FUNC_signature_digest_sign_fn`.
pub(crate) type SignatureDigestSignFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, usize, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_digest_verify_init_fn`.
pub(crate) type SignatureDigestVerifyInitFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_digest_verify_update_fn`.
pub(crate) type SignatureDigestVerifyUpdateFn =
    unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_digest_verify_final_fn`.
pub(crate) type SignatureDigestVerifyFinalFn =
    unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_digest_verify_fn`.
pub(crate) type SignatureDigestVerifyFn =
    unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize) -> c_int;
/// `OSSL_FUNC_signature_freectx_fn`.
pub(crate) type SignatureFreectxFn = unsafe extern "C" fn(*mut c_void);
/// `OSSL_FUNC_signature_dupctx_fn`.
pub(crate) type SignatureDupctxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_signature_get_ctx_params_fn`.
pub(crate) type SignatureGetCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut OsslParam) -> c_int;
/// `OSSL_FUNC_signature_gettable_ctx_params_fn`.
pub(crate) type SignatureGettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_signature_set_ctx_params_fn`.
pub(crate) type SignatureSetCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_settable_ctx_params_fn`.
pub(crate) type SignatureSettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_signature_get_ctx_md_params_fn`.
pub(crate) type SignatureGetCtxMdParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut OsslParam) -> c_int;
/// `OSSL_FUNC_signature_gettable_ctx_md_params_fn`.
pub(crate) type SignatureGettableCtxMdParamsFn =
    unsafe extern "C" fn(*mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_signature_set_ctx_md_params_fn`.
pub(crate) type SignatureSetCtxMdParamsFn =
    unsafe extern "C" fn(*mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_signature_settable_ctx_md_params_fn`.
pub(crate) type SignatureSettableCtxMdParamsFn =
    unsafe extern "C" fn(*mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_signature_query_key_types_fn`.
pub(crate) type SignatureQueryKeyTypesFn = unsafe extern "C" fn() -> *mut *const c_char;

/// `struct evp_signature_st` — `crypto/evp/evp_local.h`, in the header's field order.
#[repr(C)]
pub struct EvpSignature {
    /// `int name_id`.
    pub(crate) name_id: c_int,
    /// `char *type_name` — the first alias, owned.
    pub(crate) type_name: *mut c_char,
    /// `const char *description` — the provider's own string, **not** owned.
    pub(crate) description: *const c_char,
    /// `OSSL_PROVIDER *prov` — erased to `void *`; see `EvpSignature::provider`.
    pub(crate) prov: *mut c_void,
    /// `CRYPTO_REF_COUNT refcnt`.
    pub(crate) refcnt: AtomicI32,
    /// `OSSL_FUNC_signature_newctx_fn *newctx`.
    pub(crate) newctx: Option<SignatureNewctxFn>,
    /// `OSSL_FUNC_signature_sign_init_fn *sign_init`.
    pub(crate) sign_init: Option<SignatureSignInitFn>,
    /// `OSSL_FUNC_signature_sign_fn *sign`.
    pub(crate) sign: Option<SignatureSignFn>,
    /// `OSSL_FUNC_signature_sign_message_init_fn *sign_message_init`.
    pub(crate) sign_message_init: Option<SignatureSignMessageInitFn>,
    /// `OSSL_FUNC_signature_sign_message_update_fn *sign_message_update`.
    pub(crate) sign_message_update: Option<SignatureSignMessageUpdateFn>,
    /// `OSSL_FUNC_signature_sign_message_final_fn *sign_message_final`.
    pub(crate) sign_message_final: Option<SignatureSignMessageFinalFn>,
    /// `OSSL_FUNC_signature_verify_init_fn *verify_init`.
    pub(crate) verify_init: Option<SignatureVerifyInitFn>,
    /// `OSSL_FUNC_signature_verify_fn *verify`.
    pub(crate) verify: Option<SignatureVerifyFn>,
    /// `OSSL_FUNC_signature_verify_message_init_fn *verify_message_init`.
    pub(crate) verify_message_init: Option<SignatureVerifyMessageInitFn>,
    /// `OSSL_FUNC_signature_verify_message_update_fn *verify_message_update`.
    pub(crate) verify_message_update: Option<SignatureVerifyMessageUpdateFn>,
    /// `OSSL_FUNC_signature_verify_message_final_fn *verify_message_final`.
    pub(crate) verify_message_final: Option<SignatureVerifyMessageFinalFn>,
    /// `OSSL_FUNC_signature_verify_recover_init_fn *verify_recover_init`.
    pub(crate) verify_recover_init: Option<SignatureVerifyRecoverInitFn>,
    /// `OSSL_FUNC_signature_verify_recover_fn *verify_recover`.
    pub(crate) verify_recover: Option<SignatureVerifyRecoverFn>,
    /// `OSSL_FUNC_signature_digest_sign_init_fn *digest_sign_init`.
    pub(crate) digest_sign_init: Option<SignatureDigestSignInitFn>,
    /// `OSSL_FUNC_signature_digest_sign_update_fn *digest_sign_update`.
    pub(crate) digest_sign_update: Option<SignatureDigestSignUpdateFn>,
    /// `OSSL_FUNC_signature_digest_sign_final_fn *digest_sign_final`.
    pub(crate) digest_sign_final: Option<SignatureDigestSignFinalFn>,
    /// `OSSL_FUNC_signature_digest_sign_fn *digest_sign`.
    pub(crate) digest_sign: Option<SignatureDigestSignFn>,
    /// `OSSL_FUNC_signature_digest_verify_init_fn *digest_verify_init`.
    pub(crate) digest_verify_init: Option<SignatureDigestVerifyInitFn>,
    /// `OSSL_FUNC_signature_digest_verify_update_fn *digest_verify_update`.
    pub(crate) digest_verify_update: Option<SignatureDigestVerifyUpdateFn>,
    /// `OSSL_FUNC_signature_digest_verify_final_fn *digest_verify_final`.
    pub(crate) digest_verify_final: Option<SignatureDigestVerifyFinalFn>,
    /// `OSSL_FUNC_signature_digest_verify_fn *digest_verify`.
    pub(crate) digest_verify: Option<SignatureDigestVerifyFn>,
    /// `OSSL_FUNC_signature_freectx_fn *freectx`.
    pub(crate) freectx: Option<SignatureFreectxFn>,
    /// `OSSL_FUNC_signature_dupctx_fn *dupctx`.
    pub(crate) dupctx: Option<SignatureDupctxFn>,
    /// `OSSL_FUNC_signature_get_ctx_params_fn *get_ctx_params`.
    pub(crate) get_ctx_params: Option<SignatureGetCtxParamsFn>,
    /// `OSSL_FUNC_signature_gettable_ctx_params_fn *gettable_ctx_params`.
    pub(crate) gettable_ctx_params: Option<SignatureGettableCtxParamsFn>,
    /// `OSSL_FUNC_signature_set_ctx_params_fn *set_ctx_params`.
    pub(crate) set_ctx_params: Option<SignatureSetCtxParamsFn>,
    /// `OSSL_FUNC_signature_settable_ctx_params_fn *settable_ctx_params`.
    pub(crate) settable_ctx_params: Option<SignatureSettableCtxParamsFn>,
    /// `OSSL_FUNC_signature_get_ctx_md_params_fn *get_ctx_md_params`.
    pub(crate) get_ctx_md_params: Option<SignatureGetCtxMdParamsFn>,
    /// `OSSL_FUNC_signature_gettable_ctx_md_params_fn *gettable_ctx_md_params`.
    pub(crate) gettable_ctx_md_params: Option<SignatureGettableCtxMdParamsFn>,
    /// `OSSL_FUNC_signature_set_ctx_md_params_fn *set_ctx_md_params`.
    pub(crate) set_ctx_md_params: Option<SignatureSetCtxMdParamsFn>,
    /// `OSSL_FUNC_signature_settable_ctx_md_params_fn *settable_ctx_md_params`.
    pub(crate) settable_ctx_md_params: Option<SignatureSettableCtxMdParamsFn>,
    /// `OSSL_FUNC_signature_query_key_types_fn *query_key_types`.
    pub(crate) query_key_types: Option<SignatureQueryKeyTypesFn>,
}

/// The authority's `struct ossl_param_st` — `include/openssl/core.h`.
///
/// Every field is trivially copyable and the authority treats a descriptor as a value, which
/// is what `OSSL_PARAM_construct_*` returning one by value and `OSSL_PARAM_merge` copying
/// entries both rely on.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct OsslParam {
    /// The parameter's name, or NULL for the terminating entry.
    pub key: *const c_char,
    /// One of the `OSSL_PARAM_*` type constants, or `0` on the terminator.
    pub data_type: c_uint,
    /// The buffer the caller supplies, or NULL to ask how large one would need to be.
    pub data: *mut c_void,
    /// The size of `data`, or the size the parameter would occupy.
    pub data_size: usize,
    /// Written by whoever fills the parameter; `OSSL_PARAM_UNMODIFIED` until then.
    pub return_size: usize,
}

// SAFETY: a descriptor is a C value with no interior mutability the type system needs to see;
// the raw pointers either point at `'static` literals or at a caller-owned buffer, and every
// entry point that writes a descriptor's `data` does so through a caller-supplied pointer.
unsafe impl Sync for OsslParam {}

/// `OSSL_PARAM_END` — the all-zero terminating entry.
pub(crate) const OSSL_PARAM_END: OsslParam = OsslParam {
    key: core::ptr::null(),
    data_type: 0,
    data: core::ptr::null_mut(),
    data_size: 0,
    return_size: 0,
};

/// `ENGINE_GEN_INT_FUNC_PTR` — `int (*)(ENGINE *)`.
pub type EngineGenIntFuncPtr = unsafe extern "C" fn(*mut Engine) -> c_int;
/// `ENGINE_CTRL_FUNC_PTR` — `int (*)(ENGINE *, int, long, void *, void (*)(void))`.
pub type EngineCtrlFuncPtr = unsafe extern "C" fn(
    *mut Engine,
    c_int,
    c_long,
    *mut c_void,
    Option<unsafe extern "C" fn()>,
) -> c_int;
/// `ENGINE_LOAD_KEY_PTR` — the `EVP_PKEY *(*)(...)` key loader; the structured parameters are
/// opaque here.
pub type EngineLoadKeyPtr =
    unsafe extern "C" fn(*mut Engine, *const c_char, *mut c_void, *mut c_void) -> *mut c_void;
/// `ENGINE_SSL_CLIENT_CERT_PTR` — the seven-argument SSL client-certificate loader.
pub type EngineSslClientCertPtr = unsafe extern "C" fn(
    *mut Engine,
    *mut c_void,
    *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
    *mut c_void,
    *mut c_void,
) -> c_int;
/// `ENGINE_CIPHERS_PTR` — `int (*)(ENGINE *, const EVP_CIPHER **, const int **, int)`.
pub type EngineCiphersPtr =
    unsafe extern "C" fn(*mut Engine, *mut *const c_void, *mut *const c_int, c_int) -> c_int;
/// `ENGINE_DIGESTS_PTR` — `int (*)(ENGINE *, const EVP_MD **, const int **, int)`.
pub type EngineDigestsPtr =
    unsafe extern "C" fn(*mut Engine, *mut *const c_void, *mut *const c_int, c_int) -> c_int;
/// `ENGINE_PKEY_METHS_PTR` — `int (*)(ENGINE *, EVP_PKEY_METHOD **, const int **, int)`.
pub type EnginePkeyMethsPtr =
    unsafe extern "C" fn(*mut Engine, *mut *mut c_void, *mut *const c_int, c_int) -> c_int;
/// `ENGINE_PKEY_ASN1_METHS_PTR` — `int (*)(ENGINE *, EVP_PKEY_ASN1_METHOD **, const int **, int)`.
pub type EnginePkeyAsn1MethsPtr =
    unsafe extern "C" fn(*mut Engine, *mut *mut c_void, *mut *const c_int, c_int) -> c_int;

/// `ENGINE_CMD_DEFN` (`openssl/engine.h:257-262`) — a caller-supplied control-command definition.
#[repr(C)]
pub struct EngineCmdDefn {
    /// `unsigned int cmd_num` — the command number; zero marks the list's end.
    pub cmd_num: c_uint,
    /// `const char *cmd_name` — NULL marks the list's end.
    pub cmd_name: *const c_char,
    /// `const char *cmd_desc` — optional; `eng_ctrl.c` substitutes `""`.
    pub cmd_desc: *const c_char,
    /// `unsigned int cmd_flags` — one of `ENGINE_CMD_FLAG_*`.
    pub cmd_flags: c_uint,
}

/// `struct engine_st` (`crypto/engine/eng_local.h:111-155`) — the `ENGINE` object.
#[repr(C)]
pub struct Engine {
    /// `const char *id`
    pub(crate) id: *const c_char,
    /// `const char *name`
    pub(crate) name: *const c_char,
    /// `const RSA_METHOD *rsa_meth`
    pub(crate) rsa_meth: *const c_void,
    /// `const DSA_METHOD *dsa_meth`
    pub(crate) dsa_meth: *const c_void,
    /// `const DH_METHOD *dh_meth`
    pub(crate) dh_meth: *const c_void,
    /// `const EC_KEY_METHOD *ec_meth`
    pub(crate) ec_meth: *const c_void,
    /// `const RAND_METHOD *rand_meth`
    pub(crate) rand_meth: *const c_void,
    /// `ENGINE_CIPHERS_PTR ciphers`
    pub(crate) ciphers: Option<EngineCiphersPtr>,
    /// `ENGINE_DIGESTS_PTR digests`
    pub(crate) digests: Option<EngineDigestsPtr>,
    /// `ENGINE_PKEY_METHS_PTR pkey_meths`
    pub(crate) pkey_meths: Option<EnginePkeyMethsPtr>,
    /// `ENGINE_PKEY_ASN1_METHS_PTR pkey_asn1_meths`
    pub(crate) pkey_asn1_meths: Option<EnginePkeyAsn1MethsPtr>,
    /// `ENGINE_GEN_INT_FUNC_PTR destroy`
    pub(crate) destroy: Option<EngineGenIntFuncPtr>,
    /// `ENGINE_GEN_INT_FUNC_PTR init`
    pub(crate) init: Option<EngineGenIntFuncPtr>,
    /// `ENGINE_GEN_INT_FUNC_PTR finish`
    pub(crate) finish: Option<EngineGenIntFuncPtr>,
    /// `ENGINE_CTRL_FUNC_PTR ctrl`
    pub(crate) ctrl: Option<EngineCtrlFuncPtr>,
    /// `ENGINE_LOAD_KEY_PTR load_privkey`
    pub(crate) load_privkey: Option<EngineLoadKeyPtr>,
    /// `ENGINE_LOAD_KEY_PTR load_pubkey`
    pub(crate) load_pubkey: Option<EngineLoadKeyPtr>,
    /// `ENGINE_SSL_CLIENT_CERT_PTR load_ssl_client_cert`
    pub(crate) load_ssl_client_cert: Option<EngineSslClientCertPtr>,
    /// `const ENGINE_CMD_DEFN *cmd_defns`
    pub(crate) cmd_defns: *const EngineCmdDefn,
    /// `int flags`
    pub(crate) flags: c_int,
    /// `CRYPTO_REF_COUNT struct_ref` — the structural reference count.
    pub(crate) struct_ref: AtomicI32,
    /// `int funct_ref` — the functional reference count.
    pub(crate) funct_ref: c_int,
    /// `CRYPTO_EX_DATA ex_data` — the per-ENGINE data block.
    pub(crate) ex_data: CryptoExData,
    /// `ENGINE *prev` — the list's predecessor; not itself a reference.
    pub(crate) prev: *mut Engine,
    /// `ENGINE *next` — the list's successor; each non-NULL `next` is one reference.
    pub(crate) next: *mut Engine,
    /// `ENGINE *prev_dyn` — the dynamic-engine list's predecessor.
    pub(crate) prev_dyn: *mut Engine,
    /// `ENGINE *next_dyn` — the dynamic-engine list's successor.
    pub(crate) next_dyn: *mut Engine,
    /// `ENGINE_DYNAMIC_ID dynamic_id` — the dynamic engine's unload hook, or NULL.
    pub(crate) dynamic_id: Option<unsafe extern "C" fn()>,
}

/// `ASN1_PCTX` — the printing options `ASN1_item_print` takes.
///
/// Opaque in the installed headers, so this representation is ours; the five
/// accessors in `asn1.h` pair with the five fields. Moved here so the exported
/// `EVP_PKEY_print_public` signature can name it without an `asn1` dependency;
/// `crate::asn1::layout` re-exports it under its original path.
#[repr(C)]
pub struct Asn1Pctx {
    /// `ASN1_PCTX_FLAGS_*`.
    pub(crate) flags: c_ulong,
    /// Flags restricting name lookup.
    pub(crate) nm_flags: c_ulong,
    /// Flags restricting certificate printing.
    pub(crate) cert_flags: c_ulong,
    /// Flags restricting OID printing.
    pub(crate) oid_flags: c_ulong,
    /// Flags restricting string printing.
    pub(crate) str_flags: c_ulong,
}

/// `struct ffc_params_st` — `include/internal/ffc.h:90-123`.
///
/// Embedded **by value** in `struct dh_st`, so this definition has to travel with
/// [`Dh`]; `crate::ffc` re-exports it under its original path. Every field is a
/// leaf type (a [`BigNum`] pointer, integers, borrowed `const char *`).
#[repr(C)]
pub(crate) struct FfcParams {
    /// `p` — the prime modulus.
    pub p: *mut BigNum,
    /// `q` — the subgroup order. Optional for some DH groups.
    pub q: *mut BigNum,
    /// `g` — the generator.
    pub g: *mut BigNum,
    /// `j` — the DH X9.42 optional subgroup factor `j >= 2` where `p = j * q + 1`.
    pub j: *mut BigNum,
    /// `seed` — required for the FIPS 186-4 validation of `p`, `q` and optionally canonical `g`.
    pub seed: *mut u8,
    /// `seedlen` — if zero, the hash size is used as the seed length.
    pub seedlen: usize,
    /// `pcounter` — the counter `p` was found at. `-1` means "not set".
    pub pcounter: c_int,
    /// `nid` — the identity of a named group, or `NID_undef`.
    pub nid: c_int,
    /// `gindex` — required for canonical generation and validation of `g`; `-1` selects
    /// unverifiable `g`.
    pub gindex: c_int,
    /// `h` — the loop counter the unverifiable-`g` search finished at.
    pub h: c_int,
    /// `flags` — the `FFC_PARAM_FLAG_*` bit set.
    pub flags: c_uint,
    /// `mdname` — the digest to use for generation or validation, or NULL to choose one from `N`.
    pub mdname: *const c_char,
    /// `mdprops` — the property query for that digest.
    pub mdprops: *const c_char,
    /// `keylength` — the default key length for known named groups, from RFC 7919.
    pub keylength: c_int,
}

/// `struct dh_st` (`crypto/dh/dh_local.h:18-44`) — the `DH` object.
///
/// Moved here so the exported `EVP_PKEY_set1_DH` signature can name it; `crate::dh`
/// owns the representation invariants and re-exports it under its original path.
/// `method_mont_p` and `meth` name types that are not leaf-clean, so they are
/// erased to raw pointers and reached through typed accessors in `crate::dh`.
#[repr(C)]
pub struct Dh {
    /// `int pad` — the first of the two `EVP_PKEY` type-check words.
    pub(crate) pad: c_int,
    /// `int version`.
    pub(crate) version: c_int,
    /// `FFC_PARAMS params` — the domain parameters, embedded by value.
    pub(crate) params: FfcParams,
    /// `int32_t length` — the maximum generated private-key length; may be less than `len(q)`.
    pub(crate) length: i32,
    /// The private key's normalised limb count, captured once at ingestion; `0` means
    /// "no private key". Occupies the authority's padding at 108..112.
    pub(crate) priv_limbs: u32,
    /// `BIGNUM *pub_key` — `g^x mod p`.
    pub(crate) pub_key: *mut BigNum,
    /// `BIGNUM *priv_key` — `x`.
    pub(crate) priv_key: *mut BigNum,
    /// `int flags` — the `DH_FLAG_*` bit set.
    pub(crate) flags: c_int,
    /// `BN_MONT_CTX *method_mont_p` — erased; see `crate::dh::Dh::method_mont_p`.
    pub(crate) method_mont_p: *mut c_void,
    /// `CRYPTO_REF_COUNT references` — `_Atomic int` in this profile.
    pub(crate) references: AtomicI32,
    /// `CRYPTO_EX_DATA ex_data` — inside `#ifndef FIPS_MODULE`.
    pub(crate) ex_data: CryptoExData,
    /// `ENGINE *engine` — inside `#ifndef FIPS_MODULE`. NULL on every object this crate can build.
    pub(crate) engine: *mut Engine,
    /// `OSSL_LIB_CTX *libctx`.
    pub(crate) libctx: *mut c_void,
    /// `const DH_METHOD *meth` — erased; see `crate::dh::Dh::meth`.
    pub(crate) meth: *const c_void,
    /// `CRYPTO_RWLOCK *lock` — guards `method_mont_p`; opaque, see [`CryptoRwlockHandle`].
    pub(crate) lock: *mut CryptoRwlockHandle,
    /// `size_t dirty_cnt` — bumped by every mutator so provider caches are discarded.
    pub(crate) dirty_cnt: usize,
}

// ---------------------------------------------------------------------------------------------
// BIO definitions. `Bio` names its vtable (`BioMethod`) and its callback slots, so
// that whole cluster moves with it; every member is a pointer, an integer, a function
// pointer or the leaf `CryptoExData`. `crate::runtime::bio` re-exports the names and
// keeps the `impl` blocks.
// ---------------------------------------------------------------------------------------------

/// `BIO_MSG` (`bio.h`) — one message for the `sendmmsg`/`recvmmsg` methods.
#[repr(C)]
pub struct BioMsg {
    /// Payload pointer.
    pub data: *mut c_void,
    /// Payload length.
    pub data_len: usize,
    /// Peer address.
    pub peer: *mut c_void,
    /// Local address.
    pub local: *mut c_void,
    /// Per-message flags.
    pub flags: u64,
}

/// The `bio_info_cb` callback type: `int (*)(BIO *, int, int)`.
pub type BioInfoCb = unsafe extern "C" fn(*mut Bio, c_int, c_int) -> c_int;

/// The deprecated `BIO_callback_fn`.
pub type BioCallbackFn =
    unsafe extern "C" fn(*mut Bio, c_int, *const c_char, c_int, c_long, c_long) -> c_long;

/// The modern `BIO_callback_fn_ex`.
#[allow(clippy::type_complexity)]
pub type BioCallbackExFn = unsafe extern "C" fn(
    *mut Bio,
    c_int,
    *const c_char,
    usize,
    c_int,
    c_long,
    c_int,
    *mut usize,
) -> c_long;

/// `int (*)(BIO *, const char *, int)` — `BIO_meth_set_write`.
pub type BioWriteFn = unsafe extern "C" fn(*mut Bio, *const c_char, c_int) -> c_int;
/// `int (*)(BIO *, const char *, size_t, size_t *)` — `BIO_meth_set_write_ex`.
pub type BioWriteExFn = unsafe extern "C" fn(*mut Bio, *const c_char, usize, *mut usize) -> c_int;
/// `int (*)(BIO *, char *, int)` — `BIO_meth_set_read`.
pub type BioReadFn = unsafe extern "C" fn(*mut Bio, *mut c_char, c_int) -> c_int;
/// `int (*)(BIO *, char *, size_t, size_t *)` — `BIO_meth_set_read_ex`.
pub type BioReadExFn = unsafe extern "C" fn(*mut Bio, *mut c_char, usize, *mut usize) -> c_int;
/// `int (*)(BIO *, const char *)` — `BIO_meth_set_puts`.
pub type BioPutsFn = unsafe extern "C" fn(*mut Bio, *const c_char) -> c_int;
/// `int (*)(BIO *, char *, int)` — `BIO_meth_set_gets`.
pub type BioGetsFn = unsafe extern "C" fn(*mut Bio, *mut c_char, c_int) -> c_int;
/// `long (*)(BIO *, int, long, void *)` — `BIO_meth_set_ctrl`.
pub type BioCtrlFn = unsafe extern "C" fn(*mut Bio, c_int, c_long, *mut c_void) -> c_long;
/// `int (*)(BIO *)` — `BIO_meth_set_create`.
pub type BioCreateFn = unsafe extern "C" fn(*mut Bio) -> c_int;
/// `int (*)(BIO *)` — `BIO_meth_set_destroy`.
pub type BioDestroyFn = unsafe extern "C" fn(*mut Bio) -> c_int;
/// `long (*)(BIO *, int, BIO_info_cb *)` — `BIO_meth_set_callback_ctrl`. The
/// `BIO_info_cb *` argument is a pointer to a function *type*, which in C is the
/// function pointer itself, so it is one level here rather than two.
pub type BioCallbackCtrlFn = unsafe extern "C" fn(*mut Bio, c_int, Option<BioInfoCb>) -> c_long;
/// `int (*)(BIO *, BIO_MSG *, size_t, size_t, uint64_t, size_t *)` — `BIO_meth_set_sendmmsg`.
#[allow(clippy::type_complexity)]
pub type BioSendmmsgFn =
    unsafe extern "C" fn(*mut Bio, *mut BioMsg, usize, usize, u64, *mut usize) -> c_int;
/// `int (*)(BIO *, BIO_MSG *, size_t, size_t, uint64_t, size_t *)` — `BIO_meth_set_recvmmsg`.
pub type BioRecvmmsgFn = BioSendmmsgFn;

/// A `BIO_METHOD`, the vtable every BIO instance points at.
///
/// Opaque to callers (`bio.h` only forward-declares `struct bio_method_st`), so
/// the field order is ours. Moved here with [`Bio`]; `crate::runtime::bio` keeps
/// the `impl` and `unsafe impl Sync` blocks.
#[repr(C)]
pub struct BioMethod {
    /// The `BIO_TYPE_*` value, including the class bits.
    pub type_: c_int,
    /// The human-readable method name returned by `BIO_method_name`.
    pub name: *const c_char,
    /// Modern write: `int (*)(BIO *, const char *, size_t, size_t *)`.
    pub bwrite: Option<BioWriteExFn>,
    /// Legacy write, installed by `BIO_meth_set_write`.
    pub bwrite_old: Option<BioWriteFn>,
    /// Modern read: `int (*)(BIO *, char *, size_t, size_t *)`.
    pub bread: Option<BioReadExFn>,
    /// Legacy read, installed by `BIO_meth_set_read`.
    pub bread_old: Option<BioReadFn>,
    /// `BIO_puts`.
    pub bputs: Option<BioPutsFn>,
    /// `BIO_gets`.
    pub bgets: Option<BioGetsFn>,
    /// `BIO_ctrl`.
    pub ctrl: Option<BioCtrlFn>,
    /// Called by `BIO_new` after allocation.
    pub create: Option<BioCreateFn>,
    /// Called by `BIO_free` before `ex_data` is torn down.
    pub destroy: Option<BioDestroyFn>,
    /// `BIO_callback_ctrl`.
    pub callback_ctrl: Option<BioCallbackCtrlFn>,
    /// `BIO_sendmmsg`.
    pub sendmmsg: Option<BioSendmmsgFn>,
    /// `BIO_recvmmsg`.
    pub recvmmsg: Option<BioRecvmmsgFn>,
}

// --- ABI-named handle types relocated from gated modules ---------------------
//
// These `#[repr(C)]` records are not ABI in themselves (their C counterparts are
// opaque in the installed headers), but exported `crypto_abi` declarations must
// name them, and a declaration may not reach into a module the SSL-artifact build
// gates out. They live here, in the shared leaf, and their original gated modules
// re-export them and keep their `impl` blocks — the same arrangement as `Bio`.
// Every field is a C integer, a raw pointer or an `extern "C"` fn pointer, so the
// records are `improper_ctypes`-clean and can appear in the declarations below.

/// `struct comp_method_st`, from the authority's `crypto/comp/comp_local.h`.
///
/// `COMP_METHOD` is opaque in the installed headers (`types.h` forward-declares
/// it), so this layout is not public ABI — but it *is* the layout the authority's
/// own translation units pass to `COMP_CTX_new`, and getting a field order wrong
/// would produce a method whose `compress` slot is really its `name`. Transcribed
/// field for field, in order, for that reason. Moved here from the gated
/// `runtime::bio::comp` so the exported `COMP_get_name`/`COMP_get_type`
/// declarations can name it.
///
/// `ossl_ssize_t` is `ssize_t`, i.e. `isize` on this profile.
#[repr(C)]
pub struct CompMethod {
    /// `int type` — the `NID_*` of the compression library.
    pub type_: c_int,
    /// `const char *name` — a text name for the library.
    pub name: *const c_char,
    /// `int (*init)(COMP_CTX *)`
    pub init: Option<unsafe extern "C" fn(*mut CompCtx) -> c_int>,
    /// `void (*finish)(COMP_CTX *)`
    pub finish: Option<unsafe extern "C" fn(*mut CompCtx)>,
    /// `ossl_ssize_t (*compress)(COMP_CTX *, unsigned char *, size_t,
    /// unsigned char *, size_t)`
    pub compress: Option<
        unsafe extern "C" fn(*mut CompCtx, *mut c_uchar, usize, *mut c_uchar, usize) -> isize,
    >,
    /// `ossl_ssize_t (*expand)(COMP_CTX *, unsigned char *, size_t,
    /// unsigned char *, size_t)`
    pub expand: Option<
        unsafe extern "C" fn(*mut CompCtx, *mut c_uchar, usize, *mut c_uchar, usize) -> isize,
    >,
}

/// `struct comp_ctx_st`, from the same header. The four running totals are the
/// only state the object holds besides a pointer to its method, and they are what
/// `COMP_compress_block`/`COMP_expand_block` update — but only on a *positive*
/// result, which is why a failed block does not move them.
#[repr(C)]
pub struct CompCtx {
    /// `struct comp_method_st *meth`
    pub meth: *mut CompMethod,
    /// `unsigned long compress_in`
    pub compress_in: c_ulong,
    /// `unsigned long compress_out`
    pub compress_out: c_ulong,
    /// `unsigned long expand_in`
    pub expand_in: c_ulong,
    /// `unsigned long expand_out`
    pub expand_out: c_ulong,
    /// `void *data` — for the method's own use.
    pub data: *mut c_void,
}

/// The union inside the C `BIO_POLL_DESCRIPTOR`.
///
/// `repr(C)` union, matching the header's `union { int fd; void *custom;
/// uintptr_t custom_ui; SSL *ssl; }`.
#[repr(C)]
pub union BioPollValue {
    /// A socket descriptor.
    pub fd: c_int,
    /// A custom descriptor.
    pub custom: *mut c_void,
    /// A custom descriptor as an integer.
    pub custom_ui: usize,
    /// An `SSL *`, for the SSL BIO.
    pub ssl: *mut c_void,
}

/// The C `BIO_POLL_DESCRIPTOR` structure (`bio.h`).
///
/// The `value` union is 8-byte aligned in C, so it sits at offset 8 rather than
/// 4; that is why this is a real union and not a byte array. Moved here from the
/// gated `runtime::bio` so the exported `BIO_get_rpoll_descriptor`/
/// `BIO_get_wpoll_descriptor` declarations can name it.
#[repr(C)]
pub struct BioPollDescriptor {
    /// One of the `BIO_POLL_DESCRIPTOR_TYPE_*` values.
    pub r#type: u32,
    /// The descriptor.
    pub value: BioPollValue,
}

/// A `BIO`.
///
/// Opaque to callers (`bio.h` forward-declares `struct bio_st`), so this layout
/// is not ABI. Moved here so the exported `EVP_PKEY_print_public` signature can
/// name it; `crate::runtime::bio` re-exports it and keeps the `impl` blocks.
#[repr(C)]
pub struct Bio {
    /// The method this BIO dispatches to.
    pub method: *const BioMethod,
    /// The library context this BIO was created on, or NULL for the default one.
    pub libctx: *mut c_void,
    /// `BIO_set_callback_ex` handler.
    pub callback_ex: Option<BioCallbackExFn>,
    /// `BIO_set_callback` handler (deprecated).
    pub callback: Option<BioCallbackFn>,
    /// `BIO_set_callback_arg` payload.
    pub cb_arg: *mut c_char,
    /// Set by a method's `create`; `BIO_get_init`/`BIO_set_init`.
    pub init: c_int,
    /// Whether `BIO_free` should close the underlying resource.
    pub shutdown: c_int,
    /// The `BIO_FLAGS_*` word.
    pub flags: c_int,
    /// The `BIO_RR_*` reason for an I/O-special retry.
    pub retry_reason: c_int,
    /// The method's `int` slot (file descriptor, socket, …).
    pub num: c_int,
    /// The method's private data.
    pub ptr: *mut c_void,
    /// The next BIO in the chain.
    pub next_bio: *mut Bio,
    /// The previous BIO in the chain.
    pub prev_bio: *mut Bio,
    /// Reference count.
    pub references: AtomicI32,
    /// Bytes read through this BIO.
    pub num_read: u64,
    /// Bytes written through this BIO.
    pub num_write: u64,
    /// Per-object extension data.
    pub ex_data: CryptoExData,
}

// ---------------------------------------------------------------------------------------------
// KDF (`EVP_KDF`, `EVP_KDF_CTX`) and MAC (`EVP_MAC`, `EVP_MAC_CTX`). `OsslParam` is a leaf
// definition (below), so every callback type stays typed; only the provider cross-link and the one
// callback that names `evp::keymgmt`'s `SkeymgmtImportFn` are erased to `void *`.
// ---------------------------------------------------------------------------------------------

/// `OSSL_FUNC_kdf_newctx_fn`.
pub(crate) type KdfNewCtxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_kdf_dupctx_fn`.
pub(crate) type KdfDupCtxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_kdf_freectx_fn`.
pub(crate) type KdfFreeCtxFn = unsafe extern "C" fn(*mut c_void);
/// `OSSL_FUNC_kdf_reset_fn`.
pub(crate) type KdfResetFn = unsafe extern "C" fn(*mut c_void);
/// `OSSL_FUNC_kdf_derive_fn`.
pub(crate) type KdfDeriveFn =
    unsafe extern "C" fn(*mut c_void, *mut c_uchar, usize, *const OsslParam) -> c_int;
/// `OSSL_FUNC_kdf_gettable_params_fn`.
pub(crate) type KdfGettableParamsFn = unsafe extern "C" fn(*mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_kdf_gettable_ctx_params_fn`.
pub(crate) type KdfGettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_kdf_settable_ctx_params_fn`.
pub(crate) type KdfSettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_kdf_get_params_fn`.
pub(crate) type KdfGetParamsFn = unsafe extern "C" fn(*mut OsslParam) -> c_int;
/// `OSSL_FUNC_kdf_get_ctx_params_fn`.
pub(crate) type KdfGetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *mut OsslParam) -> c_int;
/// `OSSL_FUNC_kdf_set_ctx_params_fn`.
pub(crate) type KdfSetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_kdf_set_skey_fn`.
pub(crate) type KdfSetSkeyFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> c_int;

/// `struct evp_kdf_st` — `EVP_KDF`, from `include/crypto/evp.h`.
///
/// The authority's field order. `prov` is erased to `void *`; the typed accessor lives in
/// `evp::kdf`. `derive_skey` is the one callback aliasing `evp::keymgmt`'s `SkeymgmtImportFn`, so
/// its slot is erased too; every other callback names only leaf types. `Option<fn>` and
/// `*mut c_void` are both pointer-width with the null niche, so the layout is unchanged.
#[repr(C)]
pub struct EvpKdf {
    /// `OSSL_PROVIDER *prov` — erased; see `evp::kdf`'s `EvpKdf::provider`.
    pub(crate) prov: *mut c_void,
    /// `int name_id`.
    pub(crate) name_id: c_int,
    /// `char *type_name` — the first alias, owned.
    pub(crate) type_name: *mut c_char,
    /// `const char *description` — the provider's own string, not owned.
    pub(crate) description: *const c_char,
    /// `CRYPTO_REF_COUNT refcnt`.
    pub(crate) refcnt: AtomicI32,
    /// `OSSL_FUNC_kdf_newctx_fn *newctx`.
    pub(crate) newctx: Option<KdfNewCtxFn>,
    /// `OSSL_FUNC_kdf_dupctx_fn *dupctx`.
    pub(crate) dupctx: Option<KdfDupCtxFn>,
    /// `OSSL_FUNC_kdf_freectx_fn *freectx`.
    pub(crate) freectx: Option<KdfFreeCtxFn>,
    /// `OSSL_FUNC_kdf_reset_fn *reset`.
    pub(crate) reset: Option<KdfResetFn>,
    /// `OSSL_FUNC_kdf_derive_fn *derive`.
    pub(crate) derive: Option<KdfDeriveFn>,
    /// `OSSL_FUNC_kdf_gettable_params_fn *gettable_params`.
    pub(crate) gettable_params: Option<KdfGettableParamsFn>,
    /// `OSSL_FUNC_kdf_gettable_ctx_params_fn *gettable_ctx_params`.
    pub(crate) gettable_ctx_params: Option<KdfGettableCtxParamsFn>,
    /// `OSSL_FUNC_kdf_settable_ctx_params_fn *settable_ctx_params`.
    pub(crate) settable_ctx_params: Option<KdfSettableCtxParamsFn>,
    /// `OSSL_FUNC_kdf_get_params_fn *get_params`.
    pub(crate) get_params: Option<KdfGetParamsFn>,
    /// `OSSL_FUNC_kdf_get_ctx_params_fn *get_ctx_params`.
    pub(crate) get_ctx_params: Option<KdfGetCtxParamsFn>,
    /// `OSSL_FUNC_kdf_set_ctx_params_fn *set_ctx_params`.
    pub(crate) set_ctx_params: Option<KdfSetCtxParamsFn>,
    /// `OSSL_FUNC_kdf_set_skey_fn *set_skey`.
    pub(crate) set_skey: Option<KdfSetSkeyFn>,
    /// `OSSL_FUNC_kdf_derive_skey_fn *derive_skey` — erased; see `evp::kdf`'s accessor.
    pub(crate) derive_skey: *mut c_void,
}

/// `struct evp_kdf_ctx_st` — `EVP_KDF_CTX`, from `crypto/evp/evp_local.h`.
#[repr(C)]
pub struct EvpKdfCtx {
    /// `EVP_KDF *meth` — the method, holding a reference of this context's own.
    pub(crate) meth: *mut EvpKdf,
    /// `void *algctx` — the provider's context, from `newctx`.
    pub(crate) algctx: *mut c_void,
}

/// `OSSL_FUNC_mac_newctx_fn`.
pub(crate) type MacNewCtxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_mac_dupctx_fn`.
pub(crate) type MacDupCtxFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// `OSSL_FUNC_mac_freectx_fn`.
pub(crate) type MacFreeCtxFn = unsafe extern "C" fn(*mut c_void);
/// `OSSL_FUNC_mac_init_fn`.
pub(crate) type MacInitFn =
    unsafe extern "C" fn(*mut c_void, *const c_uchar, usize, *const OsslParam) -> c_int;
/// `OSSL_FUNC_mac_update_fn`.
pub(crate) type MacUpdateFn = unsafe extern "C" fn(*mut c_void, *const c_uchar, usize) -> c_int;
/// `OSSL_FUNC_mac_final_fn`.
pub(crate) type MacFinalFn =
    unsafe extern "C" fn(*mut c_void, *mut c_uchar, *mut usize, usize) -> c_int;
/// `OSSL_FUNC_mac_gettable_params_fn`.
pub(crate) type MacGettableParamsFn = unsafe extern "C" fn(*mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_mac_gettable_ctx_params_fn`.
pub(crate) type MacGettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_mac_settable_ctx_params_fn`.
pub(crate) type MacSettableCtxParamsFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const OsslParam;
/// `OSSL_FUNC_mac_get_params_fn`.
pub(crate) type MacGetParamsFn = unsafe extern "C" fn(*mut OsslParam) -> c_int;
/// `OSSL_FUNC_mac_get_ctx_params_fn`.
pub(crate) type MacGetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *mut OsslParam) -> c_int;
/// `OSSL_FUNC_mac_set_ctx_params_fn`.
pub(crate) type MacSetCtxParamsFn = unsafe extern "C" fn(*mut c_void, *const OsslParam) -> c_int;
/// `OSSL_FUNC_mac_init_skey_fn`.
pub(crate) type MacInitSkeyFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const OsslParam) -> c_int;

/// `struct evp_mac_st` — `EVP_MAC`, from `include/crypto/evp.h`.
///
/// The authority's field order. Only `prov` is erased to `void *`; every callback names leaf
/// types (`OsslParam` is a leaf definition), so each stays typed. `Option<fn>` and `*mut c_void`
/// are both pointer-width with the null niche, so the layout is unchanged.
#[repr(C)]
pub struct EvpMac {
    /// `OSSL_PROVIDER *prov` — erased; see `evp::mac`'s `EvpMac::provider`.
    pub(crate) prov: *mut c_void,
    /// `int name_id`.
    pub(crate) name_id: c_int,
    /// `char *type_name` — the first alias, owned.
    pub(crate) type_name: *mut c_char,
    /// `const char *description` — the provider's own string, not owned.
    pub(crate) description: *const c_char,
    /// `CRYPTO_REF_COUNT refcnt`.
    pub(crate) refcnt: AtomicI32,
    /// `OSSL_FUNC_mac_newctx_fn *newctx`.
    pub(crate) newctx: Option<MacNewCtxFn>,
    /// `OSSL_FUNC_mac_dupctx_fn *dupctx`.
    pub(crate) dupctx: Option<MacDupCtxFn>,
    /// `OSSL_FUNC_mac_freectx_fn *freectx`.
    pub(crate) freectx: Option<MacFreeCtxFn>,
    /// `OSSL_FUNC_mac_init_fn *init`.
    pub(crate) init: Option<MacInitFn>,
    /// `OSSL_FUNC_mac_update_fn *update`.
    pub(crate) update: Option<MacUpdateFn>,
    /// `OSSL_FUNC_mac_final_fn *final`.
    pub(crate) final_: Option<MacFinalFn>,
    /// `OSSL_FUNC_mac_gettable_params_fn *gettable_params`.
    pub(crate) gettable_params: Option<MacGettableParamsFn>,
    /// `OSSL_FUNC_mac_gettable_ctx_params_fn *gettable_ctx_params`.
    pub(crate) gettable_ctx_params: Option<MacGettableCtxParamsFn>,
    /// `OSSL_FUNC_mac_settable_ctx_params_fn *settable_ctx_params`.
    pub(crate) settable_ctx_params: Option<MacSettableCtxParamsFn>,
    /// `OSSL_FUNC_mac_get_params_fn *get_params`.
    pub(crate) get_params: Option<MacGetParamsFn>,
    /// `OSSL_FUNC_mac_get_ctx_params_fn *get_ctx_params`.
    pub(crate) get_ctx_params: Option<MacGetCtxParamsFn>,
    /// `OSSL_FUNC_mac_set_ctx_params_fn *set_ctx_params`.
    pub(crate) set_ctx_params: Option<MacSetCtxParamsFn>,
    /// `OSSL_FUNC_mac_init_skey_fn *init_skey`.
    pub(crate) init_skey: Option<MacInitSkeyFn>,
}

/// `struct evp_mac_ctx_st` — `EVP_MAC_CTX`, from `crypto/evp/evp_local.h`.
#[repr(C)]
pub struct EvpMacCtx {
    /// `EVP_MAC *meth` — the method, holding a reference of this context's own.
    pub(crate) meth: *mut EvpMac,
    /// `void *algctx` — the provider's context, from `newctx`.
    pub(crate) algctx: *mut c_void,
}

// The `CRYPTO_EX_INDEX_*` class numbers the SSL artifact names. They live beside
// `CryptoExData` so a leaf that already holds the struct also holds its class
// constants; `runtime::ex_data` re-exports them for existing paths. Values are the
// authority's (`crypto.h`).
/// `CRYPTO_EX_INDEX_SSL`
pub const CRYPTO_EX_INDEX_SSL: c_int = 0;
/// `CRYPTO_EX_INDEX_SSL_CTX`
pub const CRYPTO_EX_INDEX_SSL_CTX: c_int = 1;
/// `CRYPTO_EX_INDEX_SSL_SESSION`
pub const CRYPTO_EX_INDEX_SSL_SESSION: c_int = 2;
/// `CRYPTO_EX_INDEX_X509_STORE_CTX`
pub const CRYPTO_EX_INDEX_X509_STORE_CTX: c_int = 5;

// SAFETY: a `BioMethod` is fully initialised before it is published through a
// `*const BioMethod` and is never mutated afterwards; its fields are an integer,
// a pointer to a `'static` name, and function pointers, all of which are
// `Send + Sync`. Sharing `&BioMethod` across threads therefore introduces no
// data race. The impl lives beside the type, in the shared leaf, so an artifact
// that names `BioMethod` also carries its `Sync` claim.
unsafe impl Sync for BioMethod {}
