//! Phase 8.2 — the cipher half of the default provider.
//!
//! `EVP_CIPHER_fetch(NULL, "AES-128-CBC", NULL)` resolves through the default library context,
//! the default provider's `OSSL_OP_CIPHER` query, and `evp_cipher_from_algorithm`'s dispatch
//! walk, and the object it returns drives `EVP_EncryptInit_ex`/`_Update`/`_Final_ex` through
//! `src/evp/cipher_ctx.rs`. This module is the `OSSL_OP_CIPHER` half of `providers/defltprov.c`.
//!
//! ## What this lands, and what it deliberately does not
//!
//! This is the **cipher half** of `providers/defltprov.c` for the families this crate has a
//! construction for:
//!
//! * `providers/implementations/ciphers/ciphercommon.c.in`'s generic block/stream engine
//!   (`ossl_cipher_generic_*`), `ciphercommon_block.c`'s block buffering and PKCS#7 padding, and
//!   `ciphercommon_hw.c`'s generic mode functions;
//! * the `IMPLEMENT_generic_cipher`/`IMPLEMENT_tdes_cipher` dispatch shape, one table per row,
//!   with the per-algorithm `*_initkey` (`cipher_aes_hw.c`, `cipher_camellia_hw.c`,
//!   `cipher_tdes_hw.c`, `cipher_tdes_default_hw.c`) and `cipher_null.c` whole;
//! * `deflt_ciphers[]`'s rows for AES (including the CTS, XTS, OCB, CCM and key-wrap spellings),
//!   Camellia, 3DES and the `NULL` cipher, with each row's alias string taken verbatim from
//!   `providers/implementations/include/prov/names.h` and each row's provider checked against
//!   `providers/defltprov.c` (**not** `legacyprov.c`): AES, Camellia and 3DES are the default
//!   provider's (`defltprov.c:163-186`, `:275-300`, `:301-313`), while **single** DES, RC2, RC4,
//!   Blowfish, CAST5, IDEA and SEED are the legacy provider's (`legacyprov.c:108-159`) and get no
//!   row here. That per-row check is the defect D206 found for MD4 and D213 for RC4, restated for
//!   ciphers.
//! * the AEAD engines the rows select: `cipher_aes_xts.c`, `cipher_aes_ocb.c`,
//!   `cipher_aes_ccm.c` + `ciphercommon_ccm.c`, `cipher_aes_wrp.c` and `cipher_cts.c`;
//! * the `OSSL_OP_CIPHER` arm of `deflt_query`.
//!
//! What is **absent by design**: the `base`/`null` *providers* -- `forensics/atlas/provider-algorithms.json`'s
//! `projection` block gives their 319 rows `owning_phase` 10 (318) and 9 (1), so no Phase 8 ledger
//! claims them; and the `AES-*-GCM` three (`defltprov.c:202-204`), deferred to Phase 9 on
//! `RAND_bytes_ex` (D234, D237). The four published `AES-*-CBC-HMAC-*` rows' multiblock *encrypt*
//! parameter is **landed**: `tls1_multiblock_encrypt` is written from the authority's
//! `tls1_multi_block_encrypt` and draws its per-record explicit IVs through the crate's own
//! `RAND_bytes_ex`, so `D-CBCHMAC-MULTIBLOCK-ENC-1` is closed. Everything
//! else in `deflt_ciphers[]` that this profile compiles is here: the thirteen CBC-HMAC rows (the
//! four the AES-NI bit publishes with their whole record construction, and the nine ETM rows as the
//! capability filter's rows with empty dispatch tables, which is what this profile's
//! `AES_CBC_HMAC_SHA_ETM_CAPABLE` makes them -- D276), and the `AES-*-GCM-SIV` three with their
//! whole construction (D278). `deflt_ciphers[]` in the authority carries those rows too; this half
//! carries the subset the crate can back, and `forensics/atlas/provider-algorithms.json` (D237) is
//! the census that says so row by row.
//!
//! Two arms the authority has are not transcribed because they are unreachable for these rows
//! without a caller setting the corresponding context parameter, and each is named rather than
//! silently dropped: the TLS-record arm of `ossl_cipher_generic_block_update`/`_final`
//! (`ctx->tlsversion > 0`, `ciphercommon.c.in:297-370`), and the `randkey` arm of
//! `des_get_ctx_params`/`ossl_tdes_get_ctx_params`, whose body is `RAND_priv_bytes_ex` —
//! `rand.h` is Phase 9's.
//!
//! ## The generic engine is a macro here for the same reason the digest half's is
//!
//! `IMPLEMENT_generic_cipher` is itself a macro: one body, many instantiations differing only in
//! the row's parameters and its `ossl_prov_cipher_hw_*` selector. A Rust macro is that macro's
//! transcription, and its output is ordinary `pub(crate)` function items and `'static` dispatch
//! tables — **no exported symbol**, so the project's ban on `macro_rules!`-generated exports is
//! not engaged.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void};
use core::ptr;

use crate::aes::{
    AES_cbc_encrypt, AES_decrypt, AES_encrypt, AES_set_decrypt_key, AES_set_encrypt_key, AesKey,
    AES_BLOCK_SIZE,
};
use crate::camellia::{CamelliaKey, Camellia_set_key};
use crate::context::dispatch::{OsslDispatch, OSSL_DISPATCH_END};
use crate::crypto_abi::{
    CRYPTO_clear_free, CRYPTO_free, CRYPTO_malloc, CRYPTO_memcmp, CRYPTO_memdup, CRYPTO_zalloc,
    OPENSSL_cleanse,
};
use crate::des::{
    DES_ecb3_encrypt, DES_ede3_cbc_encrypt, DES_ede3_cfb64_encrypt, DES_ede3_cfb_encrypt,
    DES_ede3_ofb64_encrypt, DES_set_key_unchecked, DesKeySchedule,
};
use crate::evp::cipher::{EVP_CIPHER_fetch, EVP_CIPHER_free, EVP_CIPHER_up_ref, EvpCipher};
use crate::evp::cipher::{
    OSSL_FUNC_CIPHER_CIPHER, OSSL_FUNC_CIPHER_DECRYPT_INIT, OSSL_FUNC_CIPHER_DECRYPT_SKEY_INIT,
    OSSL_FUNC_CIPHER_DUPCTX, OSSL_FUNC_CIPHER_ENCRYPT_INIT, OSSL_FUNC_CIPHER_ENCRYPT_SKEY_INIT,
    OSSL_FUNC_CIPHER_FINAL, OSSL_FUNC_CIPHER_FREECTX, OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
    OSSL_FUNC_CIPHER_GETTABLE_PARAMS, OSSL_FUNC_CIPHER_GET_CTX_PARAMS, OSSL_FUNC_CIPHER_GET_PARAMS,
    OSSL_FUNC_CIPHER_NEWCTX, OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
    OSSL_FUNC_CIPHER_UPDATE,
};
use crate::evp::mac::EVP_MAC_CTX_free;
use crate::modes::ccm::{
    CRYPTO_ccm128_aad, CRYPTO_ccm128_decrypt, CRYPTO_ccm128_encrypt, CRYPTO_ccm128_init,
    CRYPTO_ccm128_setiv, CRYPTO_ccm128_tag, CcmCtx,
};
use crate::modes::ocb::{
    CRYPTO_ocb128_aad, CRYPTO_ocb128_cleanup, CRYPTO_ocb128_copy_ctx, CRYPTO_ocb128_decrypt,
    CRYPTO_ocb128_encrypt, CRYPTO_ocb128_finish, CRYPTO_ocb128_init, CRYPTO_ocb128_setiv,
    CRYPTO_ocb128_tag, OcbCtx,
};
use crate::modes::siv128::{
    ossl_siv128_aad, ossl_siv128_cleanup, ossl_siv128_copy_ctx, ossl_siv128_decrypt,
    ossl_siv128_encrypt, ossl_siv128_finish, ossl_siv128_init, ossl_siv128_set_tag,
    ossl_siv128_speed, Siv128Context, SIV_LEN,
};
use crate::modes::wrap::{
    CRYPTO_128_unwrap, CRYPTO_128_unwrap_pad, CRYPTO_128_wrap, CRYPTO_128_wrap_pad,
};
use crate::modes::xts::{CRYPTO_xts128_encrypt, XtsCtx};
use crate::modes::{
    Block128F, CRYPTO_cbc128_decrypt, CRYPTO_cbc128_encrypt, CRYPTO_cfb128_1_encrypt,
    CRYPTO_cfb128_8_encrypt, CRYPTO_cfb128_encrypt, CRYPTO_ctr128_encrypt, CRYPTO_ofb128_encrypt,
    Cbc128F,
};
use crate::params::{
    OsslParam, END, OSSL_PARAM_INTEGER, OSSL_PARAM_OCTET_PTR, OSSL_PARAM_OCTET_STRING,
    OSSL_PARAM_UNMODIFIED, OSSL_PARAM_UNSIGNED_INTEGER, OSSL_PARAM_UTF8_PTR,
    OSSL_PARAM_UTF8_STRING,
};
use crate::provider::activate::{
    ossl_prov_cache_exported_algorithms, AlgorithmCapability, OsslAlgorithm, OsslAlgorithmCapable,
};
use crate::provider::cipher_gcm;
use crate::provider::cipher_tdes_wrap;
use crate::runtime::err::{err_sites, raise_site};

/// The authority translation unit whose bodies reach `ossl_cipher_generic_reset_ctx`'s one
/// allocation, for the allocation-tracking `file` argument.
///
/// **Not the general cipher `file`, and deliberately without the source-tree prefix.**
/// `courts/layout/oracle-mem-file.c` installs `CRYPTO_set_mem_functions` and prints every `file`
/// the authority hands a caller-installed allocator: `providers/implementations/ciphers/ciphercommon.c`
/// is what `ciphercommon.c.in` compiles to, a `.c.in` template the build expands **into the build
/// tree**, so its `__FILE__` carries no `../../src/openssl-3.6.4/` prefix where every source-tree
/// sibling's does. The same program shows this TU is reached by exactly one of the crate's
/// allocation sites -- the `tlsmac` release below -- and by no *row's* `newctx`, which is why each
/// row now carries its own constant.
const FILE_CIPHERCOMMON: *const c_char =
    c"providers/implementations/ciphers/ciphercommon.c".as_ptr();

/// The authority translation units the per-row allocations belong to, measured by the same
/// program.
///
/// **A row's `newctx` is not in `ciphercommon.c`.** The generic rows' context constructors are
/// generated by the `IMPLEMENT_generic_cipher` macro, which
/// `providers/implementations/include/prov/ciphercommon.h:194-225` *defines* but
/// `cipher_aes.c`, `cipher_camellia.c`, `cipher_tdes_common.c`, `cipher_sm4.c`, `cipher_aria.c`
/// and `cipher_idea.c` each *invoke* -- so `__FILE__` inside an expanded body is the invoking
/// file, not the header's and not the header-only engine's. One constant naming `ciphercommon.c`
/// was therefore wrong for every one of the crate's former sites, and `file` is part of
/// `CRYPTO_set_mem_functions`'s published contract, so the string reaches an application.
///
/// The CTS rows are the exception that proves the rule about `.inc` files: their dispatch tables
/// are embedded into `cipher_aes.c` and `cipher_camellia.c` too (`cipher_cts.c`'s own comment says
/// so, and `cipher_cts.c`'s object contains no allocator `file` at all), so they share these two
/// constants rather than having a `FILE_CTS`.
const FILE_AES: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aes.c".as_ptr();
const FILE_CAMELLIA: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_camellia.c".as_ptr();
pub(crate) const FILE_TDES: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_tdes_common.c".as_ptr();
const FILE_AES_WRAP: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aes_wrp.c".as_ptr();
const FILE_AES_XTS: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aes_xts.c".as_ptr();
const FILE_AES_OCB: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aes_ocb.c".as_ptr();
const FILE_NULL: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_null.c".as_ptr();
/// `__LINE__`, inert under `OPENSSL_NO_CRYPTO_MDEBUG`.
pub(crate) const LINE: c_int = 0;

/// `OSSL_OP_CIPHER` — `include/openssl/core_dispatch.h`.
pub(crate) const OSSL_OP_CIPHER: c_int = 2;

/// `ecb128_f` — `include/openssl/modes.h:32-34`.
type Ecb128F = unsafe extern "C" fn(*const u8, *mut u8, usize, *const c_void, c_int);

// ---------------------------------------------------------------------------------------------
// Flags and parameter names
// ---------------------------------------------------------------------------------------------

/// `PROV_CIPHER_FLAG_CUSTOM_IV`.
pub(crate) const PROV_CIPHER_FLAG_CUSTOM_IV: u64 = 0x0002;
/// `PROV_CIPHER_FLAG_CTS`.
const PROV_CIPHER_FLAG_CTS: u64 = 0x0004;
/// `PROV_CIPHER_FLAG_TLS1_MULTIBLOCK`.
const PROV_CIPHER_FLAG_TLS1_MULTIBLOCK: u64 = 0x0008;
/// `PROV_CIPHER_FLAG_RAND_KEY`.
pub(crate) const PROV_CIPHER_FLAG_RAND_KEY: u64 = 0x0010;
/// `PROV_CIPHER_FLAG_VARIABLE_LENGTH`.
const PROV_CIPHER_FLAG_VARIABLE_LENGTH: u64 = 0x0100;
/// `PROV_CIPHER_FLAG_INVERSE_CIPHER`.
const PROV_CIPHER_FLAG_INVERSE_CIPHER: u64 = 0x0200;
/// `PROV_CIPHER_FLAG_AEAD`.
const PROV_CIPHER_FLAG_AEAD: u64 = 0x0001;
/// `EVP_CIPH_FLAG_ENC_THEN_MAC` — `include/openssl/evp.h:368`.
const EVP_CIPH_FLAG_ENC_THEN_MAC: u64 = 0x10000000;
/// `DES_FLAGS`/`TDES_FLAGS` — `cipher_des.c:23`, `cipher_tdes.h:20`.
const TDES_FLAGS: u64 = PROV_CIPHER_FLAG_RAND_KEY;

/// `EVP_CIPH_ECB_MODE` — `include/openssl/evp.h:311`.
const EVP_CIPH_ECB_MODE: c_uint = 0x1;
/// `EVP_CIPH_CBC_MODE` — `include/openssl/evp.h:312`.
const EVP_CIPH_CBC_MODE: c_uint = 0x2;
/// `EVP_CIPH_WRAP_MODE` — `include/openssl/evp.h:319`.
pub(crate) const EVP_CIPH_WRAP_MODE: c_uint = 0x10002;
/// `EVP_CIPH_CFB_MODE` — `include/openssl/evp.h:313`.
const EVP_CIPH_CFB_MODE: c_uint = 0x3;
/// `EVP_CIPH_OFB_MODE` — `include/openssl/evp.h:314`.
const EVP_CIPH_OFB_MODE: c_uint = 0x4;
/// `EVP_CIPH_CTR_MODE` — `include/openssl/evp.h:315`.
const EVP_CIPH_CTR_MODE: c_uint = 0x5;

/// `GENERIC_BLOCK_SIZE` — `prov/ciphercommon.h:24`.
const GENERIC_BLOCK_SIZE: usize = 16;
/// `MAXCHUNK` — `prov/ciphercommon.h:21`.
const MAXCHUNK: usize = 1 << 30;
/// `MAXBITCHUNK` — `prov/ciphercommon.h:22`.
const MAXBITCHUNK: usize = 1usize << (usize::BITS as usize - 4);

/// `OSSL_CIPHER_PARAM_MODE` — `include/openssl/core_names.h:201`.
const OSSL_CIPHER_PARAM_MODE: *const c_char = c"mode".as_ptr();
/// `OSSL_CIPHER_PARAM_KEYLEN` — `core_names.h:200`.
const OSSL_CIPHER_PARAM_KEYLEN: *const c_char = c"keylen".as_ptr();
/// `OSSL_CIPHER_PARAM_IVLEN` — `core_names.h:199`.
const OSSL_CIPHER_PARAM_IVLEN: *const c_char = c"ivlen".as_ptr();
/// `OSSL_CIPHER_PARAM_BLOCK_SIZE` — `core_names.h:189`.
const OSSL_CIPHER_PARAM_BLOCK_SIZE: *const c_char = c"blocksize".as_ptr();
/// `OSSL_CIPHER_PARAM_AEAD` — `core_names.h:175`.
const OSSL_CIPHER_PARAM_AEAD: *const c_char = c"aead".as_ptr();
/// `OSSL_CIPHER_PARAM_CUSTOM_IV` — `core_names.h:192`.
const OSSL_CIPHER_PARAM_CUSTOM_IV: *const c_char = c"custom-iv".as_ptr();
/// `OSSL_CIPHER_PARAM_CTS` — `core_names.h:190`.
const OSSL_CIPHER_PARAM_CTS: *const c_char = c"cts".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK` — `core_names.h:209`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK: *const c_char = c"tls-multi".as_ptr();
/// `OSSL_CIPHER_PARAM_HAS_RAND_KEY` — `core_names.h:197`.
const OSSL_CIPHER_PARAM_HAS_RAND_KEY: *const c_char = c"has-randkey".as_ptr();
/// `OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC` — `core_names.h:194`.
const OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC: *const c_char = c"encrypt-then-mac".as_ptr();
/// `OSSL_CIPHER_PARAM_PADDING` — `core_names.h:203`.
const OSSL_CIPHER_PARAM_PADDING: *const c_char = c"padding".as_ptr();
/// `OSSL_CIPHER_PARAM_NUM` — `core_names.h:202`.
const OSSL_CIPHER_PARAM_NUM: *const c_char = c"num".as_ptr();
/// `OSSL_CIPHER_PARAM_IV` — `core_names.h:198`.
const OSSL_CIPHER_PARAM_IV: *const c_char = c"iv".as_ptr();
/// `OSSL_CIPHER_PARAM_UPDATED_IV` — `core_names.h:221`.
const OSSL_CIPHER_PARAM_UPDATED_IV: *const c_char = c"updated-iv".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS_MAC` — `core_names.h:218`.
const OSSL_CIPHER_PARAM_TLS_MAC: *const c_char = c"tls-mac".as_ptr();
/// `OSSL_CIPHER_PARAM_USE_BITS` — `core_names.h:222`.
const OSSL_CIPHER_PARAM_USE_BITS: *const c_char = c"use-bits".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS_VERSION` — `core_names.h:220`.
const OSSL_CIPHER_PARAM_TLS_VERSION: *const c_char = c"tls-version".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS_MAC_SIZE` — `core_names.h:219`.
const OSSL_CIPHER_PARAM_TLS_MAC_SIZE: *const c_char = c"tls-mac-size".as_ptr();
/// `OSSL_CIPHER_PARAM_RANDOM_KEY` — `core_names.h:205`.
const OSSL_CIPHER_PARAM_RANDOM_KEY: *const c_char = c"randkey".as_ptr();
/// `OSSL_CIPHER_PARAM_DECRYPT_ONLY` — `core_names.h:193`.
const OSSL_CIPHER_PARAM_DECRYPT_ONLY: *const c_char = c"decrypt-only".as_ptr();

// The `PROV_CIPHER_CTX` bitfield order, `prov/ciphercommon.h:69-76`.
pub(crate) const CTX_PAD: c_uint = 1 << 0;
pub(crate) const CTX_ENC: c_uint = 1 << 1;
const CTX_IV_SET: c_uint = 1 << 2;
const CTX_KEY_SET: c_uint = 1 << 3;
const CTX_UPDATED: c_uint = 1 << 4;
const CTX_VARIABLE_KEYLENGTH: c_uint = 1 << 5;
const CTX_INVERSE_CIPHER: c_uint = 1 << 6;
const CTX_USE_BITS: c_uint = 1 << 7;

// ---------------------------------------------------------------------------------------------
// `prov/ciphercommon.h`'s structures
// ---------------------------------------------------------------------------------------------

/// `union { cbc128_f cbc; ctr128_f ctr; ecb128_f ecb; } stream` — `prov/ciphercommon.h:75-79`.
///
/// A union rather than three fields because **its width is contract**: see `ProvCipherCtx::stream`.
/// Each member is an `Option` because the authority's pointers can be NULL and every reader tests
/// for it; reading a member is `unsafe` and writing one is not, exactly as `union` requires.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) union ProvCipherStream {
    /// `cbc128_f cbc`.
    pub cbc: Option<Cbc128F>,
    /// `ctr128_f ctr`.
    pub ctr: Option<crate::modes::Ctr128F>,
    /// `ecb128_f ecb`.
    pub ecb: Option<Ecb128F>,
}

/// `struct prov_cipher_ctx_st` — `prov/ciphercommon.h:48-100`. The C bitfields are one
/// `unsigned int` here, addressed by the `CTX_*` masks.
#[repr(C)]
pub(crate) struct ProvCipherCtx {
    /// `unsigned char oiv[GENERIC_BLOCK_SIZE]`.
    pub oiv: [c_uchar; GENERIC_BLOCK_SIZE],
    /// `unsigned char buf[GENERIC_BLOCK_SIZE]`.
    pub buf: [c_uchar; GENERIC_BLOCK_SIZE],
    /// `unsigned char iv[GENERIC_BLOCK_SIZE]`.
    pub iv: [c_uchar; GENERIC_BLOCK_SIZE],
    /// `block128_f block`.
    pub block: Option<Block128F>,
    /// `union { cbc128_f cbc; ctr128_f ctr; ecb128_f ecb; } stream` — a **union**, because its
    /// width is observable.
    ///
    /// Three separate fields would be behaviourally identical and sixteen bytes larger, and the
    /// difference reaches an application: the provider allocates `sizeof(*ctx)` for the row's own
    /// context and `CRYPTO_set_mem_functions` hands that `num` to a caller's allocator. It was
    /// modelled as three fields until the `ChaCha20` row's size assertion measured
    /// `sizeof(PROV_CIPHER_CTX)` at 192 against this struct's 208 (D262). Only the mode's own hw
    /// function ever reads its member, which is the aliasing the authority relies on.
    pub stream: ProvCipherStream,
    /// `unsigned int mode`.
    pub mode: c_uint,
    /// `size_t keylen`.
    pub keylen: usize,
    /// `size_t ivlen`.
    pub ivlen: usize,
    /// `size_t blocksize`.
    pub blocksize: usize,
    /// `size_t bufsz`.
    pub bufsz: usize,
    /// `unsigned int cts_mode`.
    pub cts_mode: c_uint,
    /// The `pad`/`enc`/`iv_set`/… bitfields.
    pub bits: c_uint,
    /// `unsigned int tlsversion`.
    pub tlsversion: c_uint,
    /// `unsigned char *tlsmac`.
    pub tlsmac: *mut c_uchar,
    /// `int alloced`.
    pub alloced: c_int,
    /// `size_t tlsmacsize`.
    pub tlsmacsize: usize,
    /// `int removetlspad`.
    pub removetlspad: c_int,
    /// `size_t removetlsfixed`.
    pub removetlsfixed: usize,
    /// `unsigned int num`.
    pub num: c_uint,
    /// `const PROV_CIPHER_HW *hw`.
    pub hw: *const ProvCipherHw,
    /// `const void *ks`.
    pub ks: *const c_void,
    /// `OSSL_LIB_CTX *libctx`.
    pub libctx: *mut c_void,
}

/// `struct prov_cipher_hw_st` — `prov/ciphercommon.h:102-106`.
#[repr(C)]
pub(crate) struct ProvCipherHw {
    /// `int (*init)(PROV_CIPHER_CTX *, const uint8_t *, size_t)`.
    pub init: unsafe extern "C" fn(*mut ProvCipherCtx, *const c_uchar, usize) -> c_int,
    /// `PROV_CIPHER_HW_FN *cipher`.
    pub cipher:
        unsafe extern "C" fn(*mut ProvCipherCtx, *mut c_uchar, *const c_uchar, usize) -> c_int,
    /// `void (*copyctx)(PROV_CIPHER_CTX *, const PROV_CIPHER_CTX *)`.
    ///
    /// **`Option`, because the authority's field really can be NULL.** `cipher_chacha20_hw.c`'s
    /// `chacha20_hw` initialises only `{ { chacha20_initkey, chacha20_cipher }, chacha20_initiv }`,
    /// so its `base.copyctx` is a null pointer, and `cipher_chacha20.c`'s `chacha20_dupctx` does not
    /// consult it (it is `OPENSSL_memdup` of the whole context). A non-nullable field would have made
    /// that row's hw unrepresentable and forced a fabricated pointer into a transcription, which is
    /// the kind of convenience this crate records instead of taking.
    pub copyctx: Option<unsafe extern "C" fn(*mut ProvCipherCtx, *const ProvCipherCtx)>,
}

/// `struct prov_skey_st` — `include/internal/skey.h:17-30`, for the two `*_skey_*` arms.
#[repr(C)]
struct ProvSkey {
    /// `OSSL_LIB_CTX *libctx`.
    libctx: *mut c_void,
    /// `int type`.
    type_: c_int,
    /// `unsigned char *data`.
    data: *mut c_uchar,
    /// `size_t length`.
    length: usize,
}

/// The `bits` lane, read.
///
/// # Safety
/// `ctx` is a live, aligned `ProvCipherCtx` that this call may read for the duration of the
/// borrow. The token/context owner must keep it alive and must not mutate it concurrently.
#[inline]
unsafe fn bits(ctx: *const ProvCipherCtx) -> c_uint {
    // SAFETY: the caller's contract.
    unsafe { (*ctx).bits }
}

/// The `bits` lane, written.
///
/// # Safety
/// `ctx` is a live, aligned `ProvCipherCtx` that this call may exclusively borrow for the
/// duration of the call; no other reference may alias it while the write happens.
#[inline]
unsafe fn bits_set(ctx: *mut ProvCipherCtx, mask: c_uint, on: bool) {
    // SAFETY: the caller's contract.
    unsafe {
        if on {
            (*ctx).bits |= mask;
        } else {
            (*ctx).bits &= !mask;
        }
    }
}

impl ProvCipherCtx {
    /// The `enc` bit as the low-level functions' `int`.
    #[inline]
    fn enc_int(&self) -> c_int {
        if self.bits & CTX_ENC != 0 {
            1
        } else {
            0
        }
    }
}

/// `ossl_prov_is_running` — `providers/prov_running.c`. The default provider is always in a
/// happy state on this build.
#[inline]
fn is_running() -> c_int {
    1
}

/// Every failure arm whose authority counterpart returns `0` **without** raising: the
/// propagation arms (an inner function already queued the error), the `ossl_prov_is_running`
/// refusals, and the arms the authority reaches only through a `NULL` function pointer, which
/// no correct transcription arrives at.
#[inline]
fn fail() -> c_int {
    0
}

// ---------------------------------------------------------------------------------------------
// Ownership of a context block
// ---------------------------------------------------------------------------------------------

/// The `__FILE__` a cipher unit's context block names, and its whole context destructor.
///
/// `destroy_body` is the authority's `*_freectx` body *minus* the block release -- the member
/// releases (`ossl_cipher_generic_reset_ctx`'s TLS MAC, `CRYPTO_ocb128_cleanup`'s L-table, the
/// SIV `cleanup` and GCM-SIV `clean_ctx` hardware teardowns and the GCM-SIV AAD) -- and `FILE` is
/// the `__FILE__` the block's own release records. Implementing the trait on each `#[repr(C)]`
/// context lets [`OwnedCtx`] run the right destructor from `Drop` without a `CRYPTO_clear_free`
/// written at any call site.
///
/// # Safety
///
/// An implementer takes on both halves of the contract, because the safe [`OwnedCtx::new`] builds
/// the owner and its `Drop` runs the implementer's body through a safe interface:
///
/// * (a) **destructor** -- `destroy_body(ptr)` runs the authority's `*_freectx` member body
///   **exactly once** for that object; it releases **exactly** the members the object owns (every
///   releaser is the authority's own and accepts the not-yet-set NULL/zero state) and **never**
///   releases the enclosing block, which [`OwnedCtx`]'s `Drop` releases; and
/// * (b) **zero-validity** -- an all-zero block of `Self` is a valid `Self` for which `destroy_body`
///   and every operation the owner performs are sound. This is the obligation the safe
///   [`OwnedCtx::new`] leans on: it validates a `CRYPTO_zalloc` block with no caller assertion.
///
/// [`OwnedRaw`] is the partial-construction counterpart: its `Drop` runs only the block's plain
/// `CRYPTO_free` and **never** `destroy_body`, because a duplicate that has not yet repaired every
/// member may still alias its source; only a fully built object owned by [`OwnedCtx`] satisfies the
/// (a) precondition.
///
/// Breaking (a) lets safe Rust double-release or release the enclosing block; breaking (b) runs
/// `destroy_body` on a value that is not a valid `Self`.
pub(crate) unsafe trait CipherDestroy: Sized {
    /// `__FILE__` for this unit's `CRYPTO_*` calls.
    const FILE: *const c_char;

    /// The authority's `*_freectx` body, without the block release [`OwnedCtx`]'s `Drop` performs.
    ///
    /// # Safety
    /// `ptr` is a live context this unit allocated and has not released.
    unsafe fn destroy_body(ptr: *mut Self);
}

/// An owned cipher context block.
///
/// The block keeps the authority's `#[repr(C)]` layout and its stable address (the dispatch hands
/// it out as `*mut c_void` and takes it back in `*_freectx`), but its *ownership* is this type:
/// `new` allocates it through the crate's allocator seam and `Drop` is its single release. The
/// block stays a `CRYPTO_zalloc` at `size_of::<T>()` and is released with `CRYPTO_clear_free` at
/// the authority's own size rather than a Rust `Box` on purpose -- a caller-installed
/// `CRYPTO_set_mem_functions` hook observes the allocation, its size and the cleansing release
/// exactly as it observes the authority's, which a Rust global allocation would hide.
pub(crate) struct OwnedCtx<T: CipherDestroy> {
    ptr: ptr::NonNull<T>,
}

impl<T: CipherDestroy> OwnedCtx<T> {
    /// Allocate a fresh, zeroed block of `T`'s size through the installed allocator, or `None`
    /// when it answers NULL (the authority's refused `CRYPTO_zalloc`).
    pub(crate) fn new() -> Option<OwnedCtx<T>> {
        // `CRYPTO_zalloc` is a safe function: it answers NULL or a fresh, zeroed, writable block of
        // `size_of::<T>()` bytes, which is exactly `T`'s layout.
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_zalloc(core::mem::size_of::<T>(), T::FILE, LINE)
        }
        .cast::<T>();
        ptr::NonNull::new(raw).map(|ptr| OwnedCtx { ptr })
    }

    /// The stable address the dispatch hands out and `*_freectx` takes back.
    pub(crate) fn as_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Give up ownership of the block to the C caller's context pointer.
    pub(crate) fn into_raw(self) -> *mut T {
        let p = self.ptr.as_ptr();
        core::mem::forget(self);
        p
    }

    /// Reclaim a block a previous `into_raw` handed to the C caller, for release by `Drop`.
    ///
    /// # Safety
    /// `ptr` is NULL or a live block a previous `into_raw` gave up and `Drop` has not released.
    unsafe fn from_raw(ptr: *mut T) -> Option<OwnedCtx<T>> {
        ptr::NonNull::new(ptr).map(|ptr| OwnedCtx { ptr })
    }
}

impl<T: CipherDestroy> Drop for OwnedCtx<T> {
    /// The context destructor: the authority's `*_freectx` body ([`Self::destroy_body`]) followed
    /// by the block's cleansing release, through the same allocator seam the block was allocated
    /// on.
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is the block `new` allocated (or `from_raw` reclaimed) and this is its
        // single release; `Drop` runs once, and `destroy_body` is the authority's own `*_freectx`
        // body.
        unsafe {
            T::destroy_body(self.ptr.as_ptr());
            CRYPTO_clear_free(
                self.ptr.as_ptr().cast::<c_void>(),
                core::mem::size_of::<T>(),
                T::FILE,
                LINE,
            );
        }
    }
}

/// An owned block whose single release is the authority's **plain** (non-cleansing) `CRYPTO_free`.
///
/// This is the release a row's `*_dupctx` performs on a *partially built copy*: the copy's members
/// may still alias the source's (for instance `aes_wrap_dupctx`'s failed TLS-MAC `CRYPTO_memdup`
/// leaves `tlsmac` pointing at the source's own buffer), so the context destructor must not run and
/// the block is not cleansed. The block stays a `CRYPTO_malloc`/`CRYPTO_memdup` at `size_of::<T>()`
/// on the seam, so a caller's `CRYPTO_set_mem_functions` hook observes the allocation and its size
/// exactly as it observes the authority's; only its error-path *release* is this handle's `Drop`.
/// A copy that succeeds is handed back out through [`Self::into_raw`] and is released, later, by the
/// row's `*_freectx` (an [`OwnedCtx`]).
struct OwnedRaw<T: CipherDestroy> {
    ptr: ptr::NonNull<T>,
}

impl<T: CipherDestroy> OwnedRaw<T> {
    /// Adopt a block `CRYPTO_malloc`/`CRYPTO_memdup` answered, or `None` for NULL.
    ///
    /// # Safety
    /// `raw` is NULL or a live block the crate's `CRYPTO_malloc`/`CRYPTO_memdup` seam allocated in
    /// full at `size_of::<T>()` (not a sub-range) and aligned for `T`; this frame exclusively owns it
    /// and has not released it. The block may be a *partially built* copy whose members still alias
    /// the source's (for instance a failed TLS-MAC `CRYPTO_memdup`), so only its single plain
    /// `CRYPTO_free` release may run on it -- never `T`'s full destructor -- until the duplicate has
    /// repaired every member.
    unsafe fn adopt(raw: *mut T) -> Option<OwnedRaw<T>> {
        ptr::NonNull::new(raw).map(|ptr| OwnedRaw { ptr })
    }

    /// The block's address, for the copy the duplicate makes.
    fn as_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Give up ownership of the block to the C caller: the duplicate succeeded.
    fn into_raw(self) -> *mut T {
        let p = self.ptr.as_ptr();
        core::mem::forget(self);
        p
    }
}

impl<T: CipherDestroy> Drop for OwnedRaw<T> {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` is the block the row's `*_dupctx` allocated and has not handed out; its
        // single release is the authority's own plain `CRYPTO_free`.
        unsafe { CRYPTO_free(self.ptr.as_ptr().cast::<c_void>(), T::FILE, LINE) };
    }
}

// The per-context destructors: each is exactly what its `*_freectx` performed by hand, minus the
// block release `OwnedCtx`'s `Drop` now owns. The member releases stay the authority's own
// calls, relocated to the context's `Drop`.

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesCtx {
    const FILE: *const c_char = FILE_AES;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesCtx` at `size_of::<ProvAesCtx>()`, owned
    /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it frees
    /// the context's TLS MAC (if installed) and zeroes the reusable AES state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block (`OwnedCtx::drop` does).
    unsafe fn destroy_body(ptr: *mut ProvAesCtx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvCamelliaCtx {
    const FILE: *const c_char = FILE_CAMELLIA;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvCamelliaCtx` at `size_of::<ProvCamelliaCtx>()`,
    /// owned exclusively by the caller. The body runs this unit's `*_freectx` member release: it
    /// frees the TLS MAC (if installed) and zeroes the reusable Camellia state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvCamelliaCtx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvTdesCtx {
    const FILE: *const c_char = FILE_TDES;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvTdesCtx` at `size_of::<ProvTdesCtx>()`, owned
    /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it frees
    /// the TLS MAC (if installed) and zeroes the reusable 3DES state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvTdesCtx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesWrapCtx {
    const FILE: *const c_char = FILE_AES_WRAP;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesWrapCtx` at `size_of::<ProvAesWrapCtx>()`, owned
    /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it frees
    /// the TLS MAC (if installed) and zeroes the reusable AES-wrap state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvAesWrapCtx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesXtsCtx {
    const FILE: *const c_char = FILE_AES_XTS;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesXtsCtx` at `size_of::<ProvAesXtsCtx>()`, owned
    /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it frees
    /// the TLS MAC (if installed) and zeroes the reusable AES-XTS state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvAesXtsCtx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvSm4XtsCtx {
    const FILE: *const c_char = FILE_SM4_XTS;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvSm4XtsCtx` at `size_of::<ProvSm4XtsCtx>()`, owned
    /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it frees
    /// the TLS MAC (if installed) and zeroes the reusable SM4-XTS state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvSm4XtsCtx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesOcbCtx {
    const FILE: *const c_char = FILE_AES_OCB;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesOcbCtx` at `size_of::<ProvAesOcbCtx>()`, owned
    /// exclusively by the caller. The body releases the OCB L-table through
    /// `CRYPTO_ocb128_cleanup` and then runs the generic TLS-MAC/state reset; it never frees the
    /// enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvAesOcbCtx) {
        // SAFETY: `ptr` is a live context per the trait contract; `aes_ocb_freectx` releases the
        // OCB L-table before the generic reset.
        unsafe {
            CRYPTO_ocb128_cleanup(ptr::addr_of_mut!((*ptr).ocb));
            ossl_cipher_generic_reset_ctx(ptr.cast());
        }
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// this context owns no member released separately, and it never releases the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesCcmCtx {
    const FILE: *const c_char = FILE_CCM;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesCcmCtx` at `size_of::<ProvAesCcmCtx>()`, owned
    /// exclusively by the caller. This unit's `*_freectx` releases only the block, so the body has
    /// no member to release and must not dereference `ptr`; `OwnedCtx::drop` frees the block.
    unsafe fn destroy_body(_ptr: *mut ProvAesCcmCtx) {
        // `aes_ccm_freectx` releases the block alone; there is no member to release.
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// this context owns no member released separately, and it never releases the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAriaCcmCtx {
    const FILE: *const c_char = FILE_ARIA_CCM;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAriaCcmCtx` at `size_of::<ProvAriaCcmCtx>()`, owned
    /// exclusively by the caller. This unit's `*_freectx` releases only the block, so the body has
    /// no member to release and must not dereference `ptr`; `OwnedCtx::drop` frees the block.
    unsafe fn destroy_body(_ptr: *mut ProvAriaCcmCtx) {
        // `aria_ccm_freectx` releases the block alone; there is no member to release.
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// this context owns no member released separately, and it never releases the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvSm4CcmCtx {
    const FILE: *const c_char = FILE_SM4_CCM;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvSm4CcmCtx` at `size_of::<ProvSm4CcmCtx>()`, owned
    /// exclusively by the caller. This unit's `*_freectx` releases only the block, so the body has
    /// no member to release and must not dereference `ptr`; `OwnedCtx::drop` frees the block.
    unsafe fn destroy_body(_ptr: *mut ProvSm4CcmCtx) {
        // `sm4_ccm_freectx` releases the block alone; there is no member to release.
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesSivCtx {
    const FILE: *const c_char = FILE_SIV;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesSivCtx` at `size_of::<ProvAesSivCtx>()`, owned
    /// exclusively by the caller; `hw` is NULL only for the zeroed block that `OwnedCtx` may drop
    /// before `aes_siv_newctx` installs it. The body calls `hw->cleanup(ptr)` exactly once when
    /// `hw` is set; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvAesSivCtx) {
        // SAFETY: `ptr` is a live context per the trait contract. A constructed context always has
        // `hw` installed by `aes_siv_newctx`; the NULL test covers the all-zero block that the safe
        // `OwnedCtx::new` can drop before installation. `aes_siv_freectx` dereferences `ctx->hw`
        // unconditionally, but it never sees that state because `aes_siv_newctx` installs `hw`
        // before returning -- this is a failure-path safety improvement, not a constructed-path
        // change. The constructed event order (`hw->cleanup(ctx)` then the block release) is kept.
        unsafe {
            if !(*ptr).hw.is_null() {
                ((*(*ptr).hw).cleanup)(ptr.cast());
            }
        }
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// this context owns no member released separately, and it never releases the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvNullCtx {
    const FILE: *const c_char = FILE_NULL;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvNullCtx` at `size_of::<ProvNullCtx>()`, owned
    /// exclusively by the caller. This unit's `*_freectx` releases only the block, so the body has
    /// no member to release and must not dereference `ptr`; `OwnedCtx::drop` frees the block.
    unsafe fn destroy_body(_ptr: *mut ProvNullCtx) {
        // `null_freectx` releases the block alone; there is no member to release.
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesHmacSha1Ctx {
    const FILE: *const c_char = FILE_CBC_HMAC;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesHmacSha1Ctx` at
    /// `size_of::<ProvAesHmacSha1Ctx>()`, owned exclusively by the caller. The body runs this
    /// unit's `*_freectx` member release: it frees the TLS MAC (if installed) and zeroes the
    /// reusable AES-CBC-HMAC-SHA1 state through `ossl_cipher_generic_reset_ctx`; it never frees the
    /// enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvAesHmacSha1Ctx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesHmacSha256Ctx {
    const FILE: *const c_char = FILE_CBC_HMAC;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesHmacSha256Ctx` at
    /// `size_of::<ProvAesHmacSha256Ctx>()`, owned exclusively by the caller. The body runs this
    /// unit's `*_freectx` member release: it frees the TLS MAC (if installed) and zeroes the
    /// reusable AES-CBC-HMAC-SHA256 state through `ossl_cipher_generic_reset_ctx`; it never frees
    /// the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvAesHmacSha256Ctx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAesGcmSivCtx {
    const FILE: *const c_char = FILE_GCM_SIV;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAesGcmSivCtx` at `size_of::<ProvAesGcmSivCtx>()`,
    /// owned exclusively by the caller; `aad`/`aad_len` are the AAD allocation and its used length,
    /// and `hw` is NULL only for the zeroed block dropped before the constructor installs it. The
    /// body clear-frees the AAD and then calls `hw->clean_ctx(ptr)` exactly once when `hw` is set;
    /// it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvAesGcmSivCtx) {
        // SAFETY: `ptr` is a live context per the trait contract; `ossl_aes_gcm_siv_freectx`
        // releases the AAD (over `aad_len`, the used length) and then the hardware context. The
        // AAD release already accepts the all-zero state; the NULL test on `hw` covers the block
        // that the safe `OwnedCtx::new` can drop before `ossl_aes_gcm_siv_newctx` installs it. The
        // authority's `ossl_aes_gcm_siv_freectx` dereferences `ctx->hw` unconditionally, but its
        // constructor installs `hw` before returning and so never drops that state -- this is a
        // failure-path safety improvement, not a constructed-path change. The constructed event
        // order (AAD release, `hw->clean_ctx`, then the block release) is kept.
        unsafe {
            CRYPTO_clear_free((*ptr).aad.cast(), (*ptr).aad_len, FILE_GCM_SIV, LINE);
            if !(*ptr).hw.is_null() {
                ((*(*ptr).hw).clean_ctx)(ptr.cast());
            }
        }
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvChacha20Ctx {
    const FILE: *const c_char = FILE_CHACHA20;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvChacha20Ctx` at `size_of::<ProvChacha20Ctx>()`,
    /// owned exclusively by the caller. The body runs this unit's `*_freectx` member release: it
    /// frees the TLS MAC (if installed) and zeroes the reusable ChaCha20 state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvChacha20Ctx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvChacha20Poly1305Ctx {
    const FILE: *const c_char = FILE_CHACHA20_POLY1305;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvChacha20Poly1305Ctx` at
    /// `size_of::<ProvChacha20Poly1305Ctx>()`, owned exclusively by the caller. The body runs this
    /// unit's `*_freectx` member release: it frees the TLS MAC (if installed) and zeroes the
    /// reusable ChaCha20-Poly1305 state through `ossl_cipher_generic_reset_ctx`; it never frees the
    /// enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvChacha20Poly1305Ctx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvSm4Ctx {
    const FILE: *const c_char = FILE_SM4;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvSm4Ctx` at `size_of::<ProvSm4Ctx>()`, owned
    /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it frees
    /// the TLS MAC (if installed) and zeroes the reusable SM4 state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvSm4Ctx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

// SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
// exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
// (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
unsafe impl CipherDestroy for ProvAriaCtx {
    const FILE: *const c_char = FILE_ARIA;
    /// # Safety
    /// `ptr` is a live, fully constructed `ProvAriaCtx` at `size_of::<ProvAriaCtx>()`, owned
    /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it frees
    /// the TLS MAC (if installed) and zeroes the reusable ARIA state through
    /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
    unsafe fn destroy_body(ptr: *mut ProvAriaCtx) {
        // SAFETY: `ptr` is a live context per the trait contract.
        unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
    }
}

/// `ERR_raise(lib, reason)` at a recorded authority site, for a refusal whose value is not `0`.
///
/// The coordinate is generated (`forensics/tools/gen_err_raise_sites.py`) from the pinned
/// source, so the file, line and function a caller reads back through `ERR_get_error_all` are
/// the authority's rather than a plausible spelling.
#[inline]
fn raise_prov(site: &err_sites::ErrSite) {
    // SAFETY: `site` is a generated compile-time constant whose three string pointers are
    // `'static`; no caller state is touched.
    unsafe { raise_site(site) };
}

/// The authority's `ERR_raise(...); return 0;` pair: the refusal *and* the queued error.
///
/// A path where the authority raises and this crate does not is an `ERROR_PASS` failure
/// (`docs/PARITY_MODEL.md` §3.5), not a harmless omission -- which is exactly why `RT-CIPHER`
/// now drains and compares the queue.
#[inline]
fn fail_at(site: &err_sites::ErrSite) -> c_int {
    raise_prov(site);
    0
}

/// `produce_param_decoder`'s repeated-key refusal, in one place.
///
/// The authority's generated decoders walk the caller's array and raise
/// `PROV_R_REPEATED_PARAMETER` at the **second** occurrence of any key they know, before a
/// value is read or written. This crate hand-writes the locate-each-key form instead, which
/// is identical for every array without duplicates and silently different for one with them,
/// so the scan is kept here and reports the *decoder's own* recorded coordinate rather than
/// the get/set body's.
///
/// `pub(crate)` because the provider MAC rows (`src/provider/mac.rs`) run the same scan against
/// their own generated decoders, and the subtlety here — the raise site belongs to the *decoder*
/// rather than to the calling body — must not be spelled twice.
///
/// # Safety
/// `params` is NULL or a key-terminated array; the keys in `keys` are `'static` C strings.
pub(crate) unsafe fn repeated_param_site(
    params: *const OsslParam,
    keys: &[(&'static err_sites::ErrSite, *const c_char)],
) -> Option<&'static err_sites::ErrSite> {
    if params.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees a key-terminated array; the walk stops at the NULL key.
    unsafe {
        let mut seen: u32 = 0;
        let mut p = params;
        while !(*p).key.is_null() {
            let k = core::ffi::CStr::from_ptr((*p).key).to_bytes();
            for (i, (site, name)) in keys.iter().enumerate() {
                if !name.is_null() && core::ffi::CStr::from_ptr(*name).to_bytes() == k {
                    if seen & (1u32 << i) != 0 {
                        return Some(site);
                    }
                    seen |= 1u32 << i;
                    break;
                }
            }
            p = p.add(1);
        }
    }
    None
}

/// The ten keys `ossl_cipher_generic_get_params_decoder` locates, each with the site of its own
/// repeated-parameter raise (`ciphercommon.c:80-184`).
const GET_PARAMS_DECODER_KEYS: [(&err_sites::ErrSite, *const c_char); 10] = [
    (&err_sites::PROV_CIPHERCOMMON_80, OSSL_CIPHER_PARAM_AEAD),
    (
        &err_sites::PROV_CIPHERCOMMON_91,
        OSSL_CIPHER_PARAM_BLOCK_SIZE,
    ),
    (&err_sites::PROV_CIPHERCOMMON_106, OSSL_CIPHER_PARAM_CTS),
    (
        &err_sites::PROV_CIPHERCOMMON_117,
        OSSL_CIPHER_PARAM_CUSTOM_IV,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_129,
        OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_140,
        OSSL_CIPHER_PARAM_HAS_RAND_KEY,
    ),
    (&err_sites::PROV_CIPHERCOMMON_151, OSSL_CIPHER_PARAM_IVLEN),
    (&err_sites::PROV_CIPHERCOMMON_162, OSSL_CIPHER_PARAM_KEYLEN),
    (&err_sites::PROV_CIPHERCOMMON_173, OSSL_CIPHER_PARAM_MODE),
    (
        &err_sites::PROV_CIPHERCOMMON_184,
        OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK,
    ),
];

/// The seven keys `cipher_generic_get_ctx_params_decoder` locates, each with its raise site
/// (`ciphercommon.c:313-378`).
const GET_CTX_PARAMS_DECODER_KEYS: [(&err_sites::ErrSite, *const c_char); 7] = [
    (&err_sites::PROV_CIPHERCOMMON_313, OSSL_CIPHER_PARAM_IVLEN),
    (&err_sites::PROV_CIPHERCOMMON_322, OSSL_CIPHER_PARAM_IV),
    (&err_sites::PROV_CIPHERCOMMON_334, OSSL_CIPHER_PARAM_KEYLEN),
    (&err_sites::PROV_CIPHERCOMMON_345, OSSL_CIPHER_PARAM_NUM),
    (&err_sites::PROV_CIPHERCOMMON_356, OSSL_CIPHER_PARAM_PADDING),
    (&err_sites::PROV_CIPHERCOMMON_367, OSSL_CIPHER_PARAM_TLS_MAC),
    (
        &err_sites::PROV_CIPHERCOMMON_378,
        OSSL_CIPHER_PARAM_UPDATED_IV,
    ),
];

/// The five keys `cipher_generic_set_ctx_params_decoder` locates, each with its raise site
/// (`ciphercommon.c:437-501`).
const SET_CTX_PARAMS_DECODER_KEYS: [(&err_sites::ErrSite, *const c_char); 5] = [
    (&err_sites::PROV_CIPHERCOMMON_437, OSSL_CIPHER_PARAM_NUM),
    (&err_sites::PROV_CIPHERCOMMON_448, OSSL_CIPHER_PARAM_PADDING),
    (
        &err_sites::PROV_CIPHERCOMMON_475,
        OSSL_CIPHER_PARAM_TLS_MAC_SIZE,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_486,
        OSSL_CIPHER_PARAM_TLS_VERSION,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_501,
        OSSL_CIPHER_PARAM_USE_BITS,
    ),
];

/// The block function an `initkey` stored, or a refusal if it stored none — the authority would
/// call through a NULL pointer, which no correct transcription reaches.
///
/// # Safety
/// `ctx` is a live `ProvCipherCtx` produced by this provider's `newctx`/`dupctx`; the pointer is
/// not released or concurrently mutated for the duration of the call.
#[inline]
unsafe fn block_fn(ctx: *mut ProvCipherCtx) -> Option<Block128F> {
    // SAFETY: the caller holds a live context.
    unsafe { (*ctx).block }
}

// ---------------------------------------------------------------------------------------------
// `ciphercommon_block.c`
// ---------------------------------------------------------------------------------------------

/// `ossl_cipher_fillblock` — `ciphercommon_block.c:39-57`.
///
/// # Safety
/// `buf`/`buflen`/`in`/`inlen` are live per the caller's contract.
unsafe fn ossl_cipher_fillblock(
    buf: *mut c_uchar,
    buflen: *mut usize,
    blocksize: usize,
    in_: *mut *const c_uchar,
    inlen: *mut usize,
) -> usize {
    // SAFETY: the caller's contract; every pointer is dereferenced within the block.
    unsafe {
        let blockmask = !(blocksize - 1);
        let mut bufremain = blocksize - *buflen;
        if *inlen < bufremain {
            bufremain = *inlen;
        }
        ptr::copy_nonoverlapping(*in_, buf.add(*buflen), bufremain);
        *in_ = (*in_).add(bufremain);
        *inlen -= bufremain;
        *buflen += bufremain;
        *inlen & blockmask
    }
}

/// `ossl_cipher_trailingdata` — `ciphercommon_block.c:63-79`.
///
/// # Safety
/// As [`ossl_cipher_fillblock`].
unsafe fn ossl_cipher_trailingdata(
    buf: *mut c_uchar,
    buflen: *mut usize,
    blocksize: usize,
    in_: *mut *const c_uchar,
    inlen: *mut usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if *inlen == 0 {
            return 1;
        }
        if *buflen + *inlen > blocksize {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_BLOCK_70);
        }
        ptr::copy_nonoverlapping(*in_, buf.add(*buflen), *inlen);
        *buflen += *inlen;
        *inlen = 0;
        1
    }
}

/// `ossl_cipher_padblock` — `ciphercommon_block.c:82-89`.
///
/// # Safety
/// `buf` is `blocksize` bytes and `*buflen <= blocksize`.
unsafe fn ossl_cipher_padblock(buf: *mut c_uchar, buflen: *mut usize, blocksize: usize) {
    // SAFETY: the caller's contract.
    unsafe {
        let pad = (blocksize - *buflen) as c_uchar;
        let mut i = *buflen;
        while i < blocksize {
            *buf.add(i) = pad;
            i += 1;
        }
    }
}

/// `ossl_cipher_unpadblock` — `ciphercommon_block.c:91-118`.
///
/// # Safety
/// `buf` is `blocksize` bytes and `buflen` holds the block length.
unsafe fn ossl_cipher_unpadblock(buf: *mut c_uchar, buflen: *mut usize, blocksize: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut len = *buflen;
        if len != blocksize {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_BLOCK_97);
        }
        let pad = *buf.add(blocksize - 1) as usize;
        if pad == 0 || pad > blocksize {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_BLOCK_107);
        }
        let mut i = 0usize;
        while i < pad {
            len -= 1;
            if *buf.add(len) as usize != pad {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_BLOCK_112);
            }
            i += 1;
        }
        *buflen = len;
        1
    }
}

/// `ossl_cipher_generic_reset_ctx` — `ciphercommon.c.in:193-200`.
///
/// # Safety
/// `ctx` is live.
unsafe fn ossl_cipher_generic_reset_ctx(ctx: *mut ProvCipherCtx) {
    // SAFETY: the caller's contract.
    unsafe {
        if !ctx.is_null() && (*ctx).alloced != 0 {
            CRYPTO_clear_free(
                (*ctx).tlsmac.cast(),
                (*ctx).tlsmacsize,
                FILE_CIPHERCOMMON,
                LINE,
            );
            (*ctx).alloced = 0;
            (*ctx).tlsmac = ptr::null_mut();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// `ciphercommon.c.in` — the generic engine
// ---------------------------------------------------------------------------------------------

/// `cipher_generic_init_internal` — `ciphercommon.c.in:202-240`.
///
/// # Safety
/// `ctx` is live; `key`/`iv` are readable for their lengths when non-NULL; `params` is NULL or a
/// key-terminated array.
unsafe fn cipher_generic_init_internal(
    ctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
    enc: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        (*ctx).num = 0;
        (*ctx).bufsz = 0;
        bits_set(ctx, CTX_UPDATED, false);
        bits_set(ctx, CTX_ENC, enc != 0);

        if is_running() == 0 {
            return fail();
        }
        if !iv.is_null()
            && (*ctx).mode != EVP_CIPH_ECB_MODE
            && ossl_cipher_generic_initiv(ctx, iv, ivlen) == 0
        {
            return fail();
        }
        if iv.is_null()
            && bits(ctx) & CTX_IV_SET != 0
            && ((*ctx).mode == EVP_CIPH_CBC_MODE
                || (*ctx).mode == EVP_CIPH_CFB_MODE
                || (*ctx).mode == EVP_CIPH_OFB_MODE)
        {
            ptr::copy_nonoverlapping((*ctx).oiv.as_ptr(), (*ctx).iv.as_mut_ptr(), (*ctx).ivlen);
        }
        if !key.is_null() {
            if bits(ctx) & CTX_VARIABLE_KEYLENGTH == 0 {
                if keylen != (*ctx).keylen {
                    return fail_at(&err_sites::PROV_CIPHERCOMMON_719);
                }
            } else {
                (*ctx).keylen = keylen;
            }
            let hw = (*ctx).hw;
            if ((*hw).init)(ctx, key, (*ctx).keylen) == 0 {
                return fail();
            }
            bits_set(ctx, CTX_KEY_SET, true);
        }
        ossl_cipher_generic_set_ctx_params(ctx.cast(), params)
    }
}

/// `ossl_cipher_generic_einit` — `ciphercommon.c.in:242-248`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { cipher_generic_init_internal(vctx.cast(), key, keylen, iv, ivlen, params, 1) }
}

/// `ossl_cipher_generic_dinit` — `ciphercommon.c.in:250-256`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { cipher_generic_init_internal(vctx.cast(), key, keylen, iv, ivlen, params, 0) }
}

/// `ossl_cipher_generic_skey_einit` — `ciphercommon.c.in:258-267`.
///
/// # Safety
/// The dispatch contract; `skeydata` is a `PROV_SKEY *`.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_skey_einit(
    vctx: *mut c_void,
    skeydata: *mut c_void,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller passes a live `PROV_SKEY`.
    let key = unsafe { &*(skeydata.cast::<ProvSkey>()) };
    // SAFETY: the caller's contract.
    unsafe { cipher_generic_init_internal(vctx.cast(), key.data, key.length, iv, ivlen, params, 1) }
}

/// `ossl_cipher_generic_skey_dinit` — `ciphercommon.c.in:269-278`.
///
/// # Safety
/// As [`ossl_cipher_generic_skey_einit`].
pub(crate) unsafe extern "C" fn ossl_cipher_generic_skey_dinit(
    vctx: *mut c_void,
    skeydata: *mut c_void,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller passes a live `PROV_SKEY`.
    let key = unsafe { &*(skeydata.cast::<ProvSkey>()) };
    // SAFETY: the caller's contract.
    unsafe { cipher_generic_init_internal(vctx.cast(), key.data, key.length, iv, ivlen, params, 0) }
}

/// `ossl_cipher_generic_block_update` — `ciphercommon.c.in:283-426`.
///
/// The TLS-record arm (`ctx->tlsversion > 0`) is not transcribed; see the module doc.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_block_update(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        let mut out = out;
        let mut in_ = in_;
        let mut inl = inl;
        let mut outlint = 0usize;
        let blksz = (*ctx).blocksize;

        if bits(ctx) & CTX_KEY_SET == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_783);
        }
        if (*ctx).tlsversion > 0 {
            return fail();
        }

        let mut nextblocks;
        if (*ctx).bufsz != 0 {
            nextblocks = ossl_cipher_fillblock(
                (*ctx).buf.as_mut_ptr(),
                ptr::addr_of_mut!((*ctx).bufsz),
                blksz,
                ptr::addr_of_mut!(in_),
                ptr::addr_of_mut!(inl),
            );
        } else {
            nextblocks = inl & !(blksz - 1);
        }

        if (*ctx).bufsz == blksz
            && (bits(ctx) & CTX_ENC != 0 || inl > 0 || bits(ctx) & CTX_PAD == 0)
        {
            if outsize < blksz {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_875);
            }
            let hw = (*ctx).hw;
            if ((*hw).cipher)(ctx, out, (*ctx).buf.as_ptr(), blksz) == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_879);
            }
            (*ctx).bufsz = 0;
            outlint = blksz;
            out = out.add(blksz);
        }
        if nextblocks > 0 {
            if bits(ctx) & CTX_ENC == 0 && bits(ctx) & CTX_PAD != 0 && nextblocks == inl {
                if inl < blksz {
                    return fail_at(&err_sites::PROV_CIPHERCOMMON_889);
                }
                nextblocks -= blksz;
            }
            outlint += nextblocks;
            if outsize < outlint {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_896);
            }
        }
        if nextblocks > 0 {
            let hw = (*ctx).hw;
            if ((*hw).cipher)(ctx, out, in_, nextblocks) == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_902);
            }
            in_ = in_.add(nextblocks);
            inl -= nextblocks;
        }
        if inl != 0
            && ossl_cipher_trailingdata(
                (*ctx).buf.as_mut_ptr(),
                ptr::addr_of_mut!((*ctx).bufsz),
                blksz,
                ptr::addr_of_mut!(in_),
                ptr::addr_of_mut!(inl),
            ) == 0
        {
            return fail();
        }
        *outl = outlint;
        if inl == 0 {
            1
        } else {
            0
        }
    }
}

/// `ossl_cipher_generic_block_final` — `ciphercommon.c.in:428-500`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_block_final(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        let blksz = (*ctx).blocksize;

        if is_running() == 0 {
            return fail();
        }
        if bits(ctx) & CTX_KEY_SET == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_928);
        }
        if (*ctx).tlsversion > 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_934);
        }
        if bits(ctx) & CTX_ENC != 0 {
            if bits(ctx) & CTX_PAD != 0 {
                ossl_cipher_padblock(
                    (*ctx).buf.as_mut_ptr(),
                    ptr::addr_of_mut!((*ctx).bufsz),
                    blksz,
                );
            } else if (*ctx).bufsz == 0 {
                *outl = 0;
                return 1;
            } else if (*ctx).bufsz != blksz {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_945);
            }
            if outsize < blksz {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_950);
            }
            let hw = (*ctx).hw;
            if ((*hw).cipher)(ctx, out, (*ctx).buf.as_ptr(), blksz) == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_954);
            }
            (*ctx).bufsz = 0;
            *outl = blksz;
            return 1;
        }
        if (*ctx).bufsz != blksz {
            if (*ctx).bufsz == 0 && bits(ctx) & CTX_PAD == 0 {
                *outl = 0;
                return 1;
            }
            return fail_at(&err_sites::PROV_CIPHERCOMMON_968);
        }
        let hw = (*ctx).hw;
        if ((*hw).cipher)(ctx, (*ctx).buf.as_mut_ptr(), (*ctx).buf.as_ptr(), blksz) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_973);
        }
        if bits(ctx) & CTX_PAD != 0
            && ossl_cipher_unpadblock(
                (*ctx).buf.as_mut_ptr(),
                ptr::addr_of_mut!((*ctx).bufsz),
                blksz,
            ) == 0
        {
            return fail();
        }
        if outsize < (*ctx).bufsz {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_983);
        }
        ptr::copy_nonoverlapping((*ctx).buf.as_ptr(), out, (*ctx).bufsz);
        *outl = (*ctx).bufsz;
        (*ctx).bufsz = 0;
        1
    }
}

/// `ossl_cipher_generic_stream_update` — `ciphercommon.c.in:502-563`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_stream_update(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        if bits(ctx) & CTX_KEY_SET == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_999);
        }
        if inl == 0 {
            *outl = 0;
            return 1;
        }
        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1009);
        }
        let hw = (*ctx).hw;
        if ((*hw).cipher)(ctx, out, in_, inl) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1014);
        }
        *outl = inl;
        1
    }
}

/// `ossl_cipher_generic_stream_final` — `ciphercommon.c.in:564-579`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_stream_final(
    vctx: *mut c_void,
    _out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        if is_running() == 0 {
            return fail();
        }
        if bits(ctx) & CTX_KEY_SET == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1063);
        }
        *outl = 0;
        1
    }
}

/// `ossl_cipher_generic_cipher` — `ciphercommon.c.in:581-607`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        if is_running() == 0 {
            return fail();
        }
        if bits(ctx) & CTX_KEY_SET == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1081);
        }
        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1086);
        }
        let hw = (*ctx).hw;
        if ((*hw).cipher)(ctx, out, in_, inl) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1091);
        }
        *outl = inl;
        1
    }
}

/// `ossl_cipher_common_get_ctx_params` — `ciphercommon.c.in:609-649`.
///
/// # Safety
/// `ctx` is live; `params` is NULL or a key-terminated array whose entries are writable.
unsafe fn ossl_cipher_common_get_ctx_params(
    ctx: *mut ProvCipherCtx,
    params: *mut OsslParam,
) -> c_int {
    // SAFETY: the caller's contract; `OSSL_PARAM_locate` walks a key-terminated array.
    unsafe {
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).ivlen) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1102);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_PADDING);
        if !p.is_null()
            && crate::params::OSSL_PARAM_set_uint(p, c_uint::from(bits(ctx) & CTX_PAD != 0)) == 0
        {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1107);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
        if !p.is_null()
            && crate::params::OSSL_PARAM_set_octet_string_or_ptr(
                p,
                (*ctx).oiv.as_ptr().cast(),
                (*ctx).ivlen,
            ) == 0
        {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1113);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UPDATED_IV);
        if !p.is_null()
            && crate::params::OSSL_PARAM_set_octet_string_or_ptr(
                p,
                (*ctx).iv.as_ptr().cast(),
                (*ctx).ivlen,
            ) == 0
        {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1119);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_NUM);
        if !p.is_null() && crate::params::OSSL_PARAM_set_uint(p, (*ctx).num) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1124);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).keylen) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1129);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS_MAC);
        if !p.is_null()
            && crate::params::OSSL_PARAM_set_octet_ptr(p, (*ctx).tlsmac.cast(), (*ctx).tlsmacsize)
                == 0
        {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1135);
        }
        1
    }
}

/// `ossl_cipher_generic_get_ctx_params` — `ciphercommon.c.in:651-659`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_get_ctx_params(
    vctx: *mut c_void,
    params: *mut OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if vctx.is_null() {
            return fail();
        }
        // `ossl_cipher_generic_get_ctx_params` runs the generated decoder before the body: a
        // key the decoder knows, seen twice, is a refusal at the decoder's own coordinate.
        if let Some(site) = repeated_param_site(params, &GET_CTX_PARAMS_DECODER_KEYS) {
            return fail_at(site);
        }
        ossl_cipher_common_get_ctx_params(vctx.cast(), params)
    }
}

/// `ossl_cipher_common_set_ctx_params` — `ciphercommon.c.in:661-711`.
///
/// # Safety
/// `ctx` is live; `params` is NULL or a key-terminated array.
unsafe fn ossl_cipher_common_set_ctx_params(
    ctx: *mut ProvCipherCtx,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract; `OSSL_PARAM_locate_const` walks a key-terminated array.
    unsafe {
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_PADDING);
        if !p.is_null() {
            let mut pad: c_uint = 0;
            if crate::params::OSSL_PARAM_get_uint(p, &mut pad) == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_1157);
            }
            bits_set(ctx, CTX_PAD, pad != 0);
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_USE_BITS);
        if !p.is_null() {
            let mut b: c_uint = 0;
            if crate::params::OSSL_PARAM_get_uint(p, &mut b) == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_1167);
            }
            bits_set(ctx, CTX_USE_BITS, b != 0);
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_VERSION);
        if !p.is_null() && crate::params::OSSL_PARAM_get_uint(p, &mut (*ctx).tlsversion) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1175);
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_MAC_SIZE);
        if !p.is_null() && crate::params::OSSL_PARAM_get_size_t(p, &mut (*ctx).tlsmacsize) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1182);
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_NUM);
        if !p.is_null() {
            let mut num: c_uint = 0;
            if crate::params::OSSL_PARAM_get_uint(p, &mut num) == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_1191);
            }
            if (*ctx).blocksize > 0 && num >= (*ctx).blocksize as c_uint {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_1195);
            }
            (*ctx).num = num;
        }
        1
    }
}

/// `ossl_cipher_generic_set_ctx_params` — `ciphercommon.c.in:713-724`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_set_ctx_params(
    vctx: *mut c_void,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if ossl_param_is_empty(params) {
            return 1;
        }
        if vctx.is_null() {
            return fail();
        }
        // `ossl_cipher_generic_set_ctx_params` runs the generated decoder before the body.
        if let Some(site) = repeated_param_site(params, &SET_CTX_PARAMS_DECODER_KEYS) {
            return fail_at(site);
        }
        ossl_cipher_common_set_ctx_params(vctx.cast(), params)
    }
}

/// `ossl_param_is_empty` — `include/internal/common.h`.
///
/// # Safety
/// `params` is NULL or a key-terminated array.
unsafe fn ossl_param_is_empty(params: *const OsslParam) -> bool {
    if params.is_null() {
        return true;
    }
    // SAFETY: the first entry of a key-terminated array is readable.
    unsafe { (*params).key.is_null() }
}

/// `ossl_cipher_generic_initiv` — `ciphercommon.c.in:726-738`.
///
/// # Safety
/// `ctx` is live; `iv` is `ivlen` bytes.
unsafe fn ossl_cipher_generic_initiv(
    ctx: *mut ProvCipherCtx,
    iv: *const c_uchar,
    ivlen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if ivlen != (*ctx).ivlen || ivlen > GENERIC_BLOCK_SIZE {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_1221);
        }
        bits_set(ctx, CTX_IV_SET, true);
        ptr::copy_nonoverlapping(iv, (*ctx).iv.as_mut_ptr(), ivlen);
        ptr::copy_nonoverlapping(iv, (*ctx).oiv.as_mut_ptr(), ivlen);
        1
    }
}

/// `ossl_cipher_generic_initkey` — `ciphercommon.c.in:740-760`.
///
/// # Safety
/// `vctx` is live and zero-initialised.
///
/// **The `provctx` argument is why `ctx->libctx` exists.** `ciphercommon.c.in:758-759` ends this
/// function with
///
/// ```c
/// if (provctx != NULL)
///     ctx->libctx = PROV_LIBCTX_OF(provctx); /* used for rand */
/// ```
///
/// so a provider cipher context carries the library context of the provider that created it, and
/// the GCM no-IV arm and `cipher_tdes_wrap.c`'s IV generation pass it to `RAND_bytes_ex`. D240
/// recorded that as a measured obligation — the crate published a NULL `provctx`, so the field
/// could never be set — and `src/provider/ctx.rs`'s module doc is its discharge. The field's
/// other readers are the provider rows that sub-fetch (`cmac_prov.c`'s `ossl_prov_cipher_load`,
/// `cipher_aes_siv_hw.c`'s two fetches) through their own `PROV_LIBCTX_OF`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn ossl_cipher_generic_initkey(
    vctx: *mut c_void,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
    mode: c_uint,
    flags: u64,
    hw: *const ProvCipherHw,
    provctx: *mut c_void,
) {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        if flags & PROV_CIPHER_FLAG_INVERSE_CIPHER != 0 {
            bits_set(ctx, CTX_INVERSE_CIPHER, true);
        }
        if flags & PROV_CIPHER_FLAG_VARIABLE_LENGTH != 0 {
            bits_set(ctx, CTX_VARIABLE_KEYLENGTH, true);
        }
        bits_set(ctx, CTX_PAD, true);
        (*ctx).keylen = kbits / 8;
        (*ctx).ivlen = ivbits / 8;
        (*ctx).hw = hw;
        (*ctx).mode = mode;
        (*ctx).blocksize = blkbits / 8;
        if !provctx.is_null() {
            (*ctx).libctx = crate::provider::ctx::prov_libctx_of(provctx);
        }
    }
}

/// `OSSL_PARAM_size_t(key, addr)` — `include/openssl/params.h:51-52`: `UNSIGNED_INTEGER` and
/// `sizeof(size_t)`.
///
/// # Why one constructor per authority macro rather than one `(key, data_type)` helper
/// A provider's published lists are **observable**: `EVP_CIPHER_gettable_params`,
/// `EVP_CIPHER_CTX_gettable_params`, `EVP_CIPHER_CTX_settable_params` and the MAC equivalents hand a
/// caller the descriptor array, and a caller reads `data_size`. The authority's generated lists set
/// it from the constructor macro, so the only spelling of a list this crate can check against the
/// authority is the one that carries the macro. The first version of this module took
/// `(key, data_type)` and defaulted the size to zero, which was wrong for every `uint`, `size_t` and
/// `int` entry of every list -- thirty extra or missing entries and one hundred and thirty wrong
/// sizes, none of which any keys-only comparison could see (D253).
pub(crate) const fn param_size_t(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_UNSIGNED_INTEGER,
        data: ptr::null_mut(),
        data_size: core::mem::size_of::<usize>(),
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_uint(key, addr)` — `include/openssl/params.h:33-35`: `UNSIGNED_INTEGER` and
/// `sizeof(unsigned int)`.
///
/// # Why the size is here and not derived from the type
/// `OSSL_PARAM_uint` and `OSSL_PARAM_size_t` produce the **same** `data_type` and different
/// `data_size` (4 and 8), so a table that carried only the type could not be checked against the
/// authority by reading the type. Both are covered by two constructors here for exactly that
/// reason, and the provider court prints the size of every published entry.
pub(crate) const fn param_uint(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_UNSIGNED_INTEGER,
        data: ptr::null_mut(),
        data_size: core::mem::size_of::<c_uint>(),
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_int(key, addr)` — `params.h:31-32`: `INTEGER` and `sizeof(int)`.
pub(crate) const fn param_int(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_INTEGER,
        data: ptr::null_mut(),
        data_size: core::mem::size_of::<c_int>(),
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_utf8_string(key, addr, 0)` — `params.h:60-61`: the generated lists pass a zero
/// length, so the descriptor's `data_size` is 0.
pub(crate) const fn param_utf8_string(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_UTF8_STRING,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_DEFN(key, OSSL_PARAM_UTF8_PTR, NULL, 0)` — `params.h:27-28`.
///
/// Every other constructor here carries a length; this one does not, because the definition form
/// is what a **descriptor list** uses: a table that names the parameters a caller may ask for,
/// rather than one that hands a value back. The authority's `deflt_param_types`
/// (`providers/defltprov.c:38-45`) is built from four of these, and its three string entries are
/// separated from `param_utf8_string` by `data_type` (`UTF8_PTR`, 6, not `UTF8_STRING`, 4) and
/// from `param_uint`/`param_int` by `data_size` (0, not 4). The provider-capability court prints
/// the size as well as the type for exactly that reason: a court that printed only the type could
/// not tell a descriptor list from a value list.
pub(crate) const fn param_utf8_ptr(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_UTF8_PTR,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_DEFN(key, OSSL_PARAM_INTEGER, NULL, 0)` — `params.h:27-28`.
///
/// The `INTEGER` sibling of `param_utf8_ptr` above, and distinct from `param_int` for the same
/// reason: `data_size` is 0 rather than `sizeof(int)`. `deflt_param_types`'s fourth entry is the
/// one that uses it, and it is the only one whose type is not `UTF8_PTR`.
pub(crate) const fn param_integer_defn(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_INTEGER,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_utf8_string(key, b, s)` — `params.h:60-61` with its **data** supplied.
///
/// The zero-length sibling above is what the generated lists use; this three-argument form is what
/// a row that hands a caller a fixed string uses, and `kmac_prov.c`'s `kmac128_new`/`kmac256_new` are
/// the first such place in the crate: they build a one-entry list naming the digest the row is defined
/// over, with `data_size` = `sizeof` of the literal (the NUL included) rather than a `strlen`.
///
pub(crate) const fn param_utf8_string_with(
    key: *const c_char,
    data: *mut c_void,
    data_size: usize,
) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_UTF8_STRING,
        data,
        data_size,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_octet_string(key, addr, 0)` — `params.h:62-63`.
pub(crate) const fn param_octet_string(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_OCTET_STRING,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_octet_string(key, b, s)` — `params.h:62-63` with its **data** supplied.
///
/// The zero-length sibling above is the generated lists' form. This one exists for the same reason
/// `param_utf8_string_with` does, and for one more that is easy to miss: `kmac_init` sets the
/// default customisation string with `OSSL_PARAM_octet_string(key, "", 0)`, whose `data` is a
/// **non-NULL** pointer to a zero-length string. `encode_string` branches on `in == NULL`, so a
/// transcription that passed NULL here would leave `custom_len` at 0 where the authority's is 2
/// (`[0x01, 0x00]`), and the two produce different tags for the same key and message.
pub(crate) const fn param_octet_string_with(
    key: *const c_char,
    data: *mut c_void,
    data_size: usize,
) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_OCTET_STRING,
        data,
        data_size,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_octet_ptr(key, addr, 0)` — `params.h:67-68`. The one list that uses it is the NULL
/// cipher's `tls-mac`.
pub(crate) const fn param_octet_ptr(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_OCTET_PTR,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_uint64(key, addr)` — `params.h:48-50`, in this module's key-only list form.
///
/// It is `UNSIGNED_INTEGER` with `sizeof(uint64_t)`, which on the admitted profile is the same
/// eight bytes `param_size_t` names — **and the two are not interchangeable**. The data type is
/// part of the parameter's identity: `OSSL_PARAM_get_uint64` is what a reader calls for one and
/// `OSSL_PARAM_get_size_t` for the other, and `params/match.rs` refuses a size mismatch rather
/// than widening. The DRBG rows' `reseed_counter` is the caller this exists for, and the
/// authority spells it `OSSL_PARAM_uint64` (`drbg.c`'s gettable list) rather than `size_t`.
#[allow(dead_code)] // the landing caller is `src/provider/rand.rs`'s DRBG gettable-ctx-params
pub(crate) const fn param_uint64(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_UNSIGNED_INTEGER,
        data: ptr::null_mut(),
        data_size: core::mem::size_of::<u64>(),
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_uint32(key, addr)` — `params.h:45-47`, in the same key-only list form.
///
/// `UNSIGNED_INTEGER` with `sizeof(uint32_t)`. `scrypt.c`'s settable list publishes its `r` and
/// `p` with this one rather than with `param_uint64`, and the size is part of the parameter's
/// identity for the same reason [`param_uint64`]'s is.
#[allow(dead_code)] // the landing caller is `src/provider/kdf.rs`'s SCRYPT settable list
pub(crate) const fn param_uint32(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_UNSIGNED_INTEGER,
        data: ptr::null_mut(),
        data_size: core::mem::size_of::<u32>(),
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `OSSL_PARAM_time_t(key, addr)` — `params.h:53-54`, in the same key-only list form.
///
/// **`INTEGER`, not `UNSIGNED_INTEGER`, and that is the authority's choice rather than a slip.**
/// `time_t` is signed on this platform and the macro the authority reaches for is the signed one,
/// so a transcription that reused the `param_uint64` body above because both are eight bytes would
/// produce a parameter whose *type* differs from the authority's for the same key. `params/mod.rs`
/// branches on the data type when it copies, so the difference is observable through
/// `OSSL_PARAM_get_int64` on the caller's side. `drbg.c` publishes `max_request` and
/// `reseed_time_interval` with it.
#[allow(dead_code)] // the landing caller is `src/provider/rand.rs`'s DRBG gettable-ctx-params
pub(crate) const fn param_time_t(key: *const c_char) -> OsslParam {
    OsslParam {
        key: key.cast(),
        data_type: OSSL_PARAM_INTEGER,
        data: ptr::null_mut(),
        data_size: core::mem::size_of::<crate::runtime::time::TimeT>(),
        return_size: OSSL_PARAM_UNMODIFIED,
    }
}

/// `ossl_cipher_generic_gettable_params` — `ciphercommon.c.in:48-51`, the ten keys
/// `produce_param_decoder` locates.
static CIPHER_GETTABLE_PARAMS: [OsslParam; 11] = [
    param_uint(OSSL_CIPHER_PARAM_MODE),
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE),
    param_int(OSSL_CIPHER_PARAM_AEAD),
    param_int(OSSL_CIPHER_PARAM_CUSTOM_IV),
    param_int(OSSL_CIPHER_PARAM_CTS),
    param_int(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK),
    param_int(OSSL_CIPHER_PARAM_HAS_RAND_KEY),
    param_int(OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC),
    END,
];

/// `ossl_cipher_generic_gettable_params` — `ciphercommon.c.in:48-51`.
///
/// # Notes
/// The dispatch contract.
pub(crate) extern "C" fn ossl_cipher_generic_gettable_params(
    _provctx: *mut c_void,
) -> *const OsslParam {
    CIPHER_GETTABLE_PARAMS.as_ptr()
}

/// `cipher_generic_get_ctx_params_list` — `ciphercommon.c.in:114-122`.
static CIPHER_GETTABLE_CTX_PARAMS: [OsslParam; 8] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_uint(OSSL_CIPHER_PARAM_PADDING),
    param_uint(OSSL_CIPHER_PARAM_NUM),
    param_octet_string(OSSL_CIPHER_PARAM_IV),
    param_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV),
    param_octet_string(OSSL_CIPHER_PARAM_TLS_MAC),
    END,
];

/// `ossl_cipher_generic_gettable_ctx_params` — `ciphercommon.c.in:125-128`.
///
/// # Notes
/// The dispatch contract.
pub(crate) extern "C" fn ossl_cipher_generic_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CIPHER_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `cipher_generic_set_ctx_params_list` — `ciphercommon.c.in:133-139`.
static CIPHER_SETTABLE_CTX_PARAMS: [OsslParam; 6] = [
    param_uint(OSSL_CIPHER_PARAM_PADDING),
    param_uint(OSSL_CIPHER_PARAM_NUM),
    param_uint(OSSL_CIPHER_PARAM_USE_BITS),
    param_uint(OSSL_CIPHER_PARAM_TLS_VERSION),
    param_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE),
    END,
];

/// `ossl_cipher_generic_settable_ctx_params` — `ciphercommon.c.in:142-145`.
///
/// # Notes
/// The dispatch contract.
pub(crate) extern "C" fn ossl_cipher_generic_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CIPHER_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `int ossl_cipher_generic_get_params(OSSL_PARAM params[], unsigned int md, uint64_t flags,
/// size_t kbits, size_t blkbits, size_t ivbits)` — `ciphercommon.c.in:53-109`.
///
/// # Safety
/// `params` is NULL or a key-terminated array whose entries are writable.
pub(crate) unsafe extern "C" fn ossl_cipher_generic_get_params(
    params: *mut OsslParam,
    md: c_uint,
    flags: u64,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        // `ossl_cipher_generic_get_params` calls its generated decoder first; a key the decoder
        // knows, seen twice, is a refusal there rather than here.
        if let Some(site) = repeated_param_site(params, &GET_PARAMS_DECODER_KEYS) {
            return fail_at(site);
        }
        if !set_uint_flag(params, OSSL_CIPHER_PARAM_MODE, md) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_212);
        }
        if !set_int_flag(
            params,
            OSSL_CIPHER_PARAM_AEAD,
            flags & PROV_CIPHER_FLAG_AEAD != 0,
        ) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_217);
        }
        if !set_int_flag(
            params,
            OSSL_CIPHER_PARAM_CUSTOM_IV,
            flags & PROV_CIPHER_FLAG_CUSTOM_IV != 0,
        ) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_222);
        }
        if !set_int_flag(
            params,
            OSSL_CIPHER_PARAM_CTS,
            flags & PROV_CIPHER_FLAG_CTS != 0,
        ) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_227);
        }
        if !set_int_flag(
            params,
            OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK,
            flags & PROV_CIPHER_FLAG_TLS1_MULTIBLOCK != 0,
        ) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_232);
        }
        if !set_int_flag(
            params,
            OSSL_CIPHER_PARAM_HAS_RAND_KEY,
            flags & PROV_CIPHER_FLAG_RAND_KEY != 0,
        ) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_237);
        }
        if !set_int_flag(
            params,
            OSSL_CIPHER_PARAM_ENCRYPT_THEN_MAC,
            flags & EVP_CIPH_FLAG_ENC_THEN_MAC != 0,
        ) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_242);
        }
        if !set_size_param(params, OSSL_CIPHER_PARAM_KEYLEN, kbits / 8) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_246);
        }
        if !set_size_param(params, OSSL_CIPHER_PARAM_BLOCK_SIZE, blkbits / 8) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_250);
        }
        if !set_size_param(params, OSSL_CIPHER_PARAM_IVLEN, ivbits / 8) {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_254);
        }
        1
    }
}

/// A `set_uint` on a located param; false when the write failed. An absent param is success.
///
/// # Safety
/// `params` is NULL or a key-terminated array whose entries are writable.
unsafe fn set_uint_flag(params: *mut OsslParam, key: *const c_char, value: c_uint) -> bool {
    // SAFETY: the caller's contract.
    unsafe {
        let p = crate::params::OSSL_PARAM_locate(params, key);
        if p.is_null() {
            return true;
        }
        crate::params::OSSL_PARAM_set_uint(p, value) != 0
    }
}

/// A `set_int` on a located param; false when the write failed. An absent param is success.
///
/// # Safety
/// As [`set_uint_flag`].
unsafe fn set_int_flag(params: *mut OsslParam, key: *const c_char, value: bool) -> bool {
    // SAFETY: the caller's contract.
    unsafe {
        let p = crate::params::OSSL_PARAM_locate(params, key);
        if p.is_null() {
            return true;
        }
        crate::params::OSSL_PARAM_set_int(p, c_int::from(value)) != 0
    }
}

/// A `set_size_t` on a located param; false when the write failed.
///
/// # Safety
/// As [`set_uint_flag`].
unsafe fn set_size_param(params: *mut OsslParam, key: *const c_char, value: usize) -> bool {
    // SAFETY: the caller's contract.
    unsafe {
        let p = crate::params::OSSL_PARAM_locate(params, key);
        if p.is_null() {
            return true;
        }
        crate::params::OSSL_PARAM_set_size_t(p, value) != 0
    }
}

// ---------------------------------------------------------------------------------------------
// `ciphercommon_hw.c` — the generic mode functions
// ---------------------------------------------------------------------------------------------

/// The `stream.cbc`/`stream.ecb` members are options; a missing one is a refusal.
macro_rules! ctx_block {
    ($dat:expr) => {
        match block_fn($dat) {
            Some(b) => b,
            None => return fail(),
        }
    };
}

/// `ossl_cipher_hw_generic_cbc` — `ciphercommon_hw.c:16-27`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
pub(crate) unsafe extern "C" fn ossl_cipher_hw_generic_cbc(
    dat: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if let Some(cbc_fn) = (*dat).stream.cbc {
            cbc_fn(
                in_,
                out,
                len,
                (*dat).ks,
                (*dat).iv.as_mut_ptr(),
                (*dat).enc_int(),
            );
        } else if bits(dat) & CTX_ENC != 0 {
            CRYPTO_cbc128_encrypt(
                in_,
                out,
                len,
                (*dat).ks,
                (*dat).iv.as_mut_ptr(),
                ctx_block!(dat),
            );
        } else {
            CRYPTO_cbc128_decrypt(
                in_,
                out,
                len,
                (*dat).ks,
                (*dat).iv.as_mut_ptr(),
                ctx_block!(dat),
            );
        }
        1
    }
}

/// `ossl_cipher_hw_generic_ecb` — `ciphercommon_hw.c:29-45`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
pub(crate) unsafe extern "C" fn ossl_cipher_hw_generic_ecb(
    dat: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let bl = (*dat).blocksize;
        if len < bl {
            return 1;
        }
        if let Some(ecb) = (*dat).stream.ecb {
            ecb(in_, out, len, (*dat).ks, (*dat).enc_int());
        } else {
            let block = ctx_block!(dat);
            let mut i = 0usize;
            let end = len - bl;
            while i <= end {
                block(in_.add(i), out.add(i), (*dat).ks);
                i += bl;
            }
        }
        1
    }
}

/// `ossl_cipher_hw_generic_ofb128` — `ciphercommon_hw.c:47-56`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
pub(crate) unsafe extern "C" fn ossl_cipher_hw_generic_ofb128(
    dat: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut num = (*dat).num as c_int;
        let block = ctx_block!(dat);
        CRYPTO_ofb128_encrypt(
            in_,
            out,
            len,
            (*dat).ks,
            (*dat).iv.as_mut_ptr(),
            &mut num,
            block,
        );
        (*dat).num = num as c_uint;
        1
    }
}

/// `ossl_cipher_hw_generic_cfb128` — `ciphercommon_hw.c:58-68`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
pub(crate) unsafe extern "C" fn ossl_cipher_hw_generic_cfb128(
    dat: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut num = (*dat).num as c_int;
        let block = ctx_block!(dat);
        CRYPTO_cfb128_encrypt(
            in_,
            out,
            len,
            (*dat).ks,
            (*dat).iv.as_mut_ptr(),
            &mut num,
            (*dat).enc_int(),
            block,
        );
        (*dat).num = num as c_uint;
        1
    }
}

/// `ossl_cipher_hw_generic_cfb8` — `ciphercommon_hw.c:70-80`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
pub(crate) unsafe extern "C" fn ossl_cipher_hw_generic_cfb8(
    dat: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut num = (*dat).num as c_int;
        let block = ctx_block!(dat);
        CRYPTO_cfb128_8_encrypt(
            in_,
            out,
            len,
            (*dat).ks,
            (*dat).iv.as_mut_ptr(),
            &mut num,
            (*dat).enc_int(),
            block,
        );
        (*dat).num = num as c_uint;
        1
    }
}

/// `ossl_cipher_hw_generic_cfb1` — `ciphercommon_hw.c:82-108`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
pub(crate) unsafe extern "C" fn ossl_cipher_hw_generic_cfb1(
    dat: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut num = (*dat).num as c_int;
        let block = ctx_block!(dat);
        if bits(dat) & CTX_USE_BITS != 0 {
            CRYPTO_cfb128_1_encrypt(
                in_,
                out,
                len,
                (*dat).ks,
                (*dat).iv.as_mut_ptr(),
                &mut num,
                (*dat).enc_int(),
                block,
            );
            (*dat).num = num as c_uint;
            return 1;
        }
        let mut len = len;
        let mut out = out;
        let mut in_ = in_;
        while len >= MAXBITCHUNK {
            CRYPTO_cfb128_1_encrypt(
                in_,
                out,
                MAXBITCHUNK * 8,
                (*dat).ks,
                (*dat).iv.as_mut_ptr(),
                &mut num,
                (*dat).enc_int(),
                block,
            );
            len -= MAXBITCHUNK;
            out = out.add(MAXBITCHUNK);
            in_ = in_.add(MAXBITCHUNK);
        }
        if len != 0 {
            CRYPTO_cfb128_1_encrypt(
                in_,
                out,
                len * 8,
                (*dat).ks,
                (*dat).iv.as_mut_ptr(),
                &mut num,
                (*dat).enc_int(),
                block,
            );
        }
        (*dat).num = num as c_uint;
        1
    }
}

/// `ossl_cipher_hw_generic_ctr` — `ciphercommon_hw.c:110-124`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
pub(crate) unsafe extern "C" fn ossl_cipher_hw_generic_ctr(
    dat: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut num = (*dat).num;
        let block = ctx_block!(dat);
        CRYPTO_ctr128_encrypt(
            in_,
            out,
            len,
            (*dat).ks,
            (*dat).iv.as_mut_ptr(),
            (*dat).buf.as_mut_ptr(),
            &mut num,
            block,
        );
        (*dat).num = num;
        1
    }
}

//
// `ciphercommon_hw.c:126-193` — the chunked wrappers. `ciphercommon.h:237-243` declares four of them
// and `#define`s three more onto the generic functions, because those modes have no per-chunk work:
//
//     #define ossl_cipher_hw_chunked_ecb  ossl_cipher_hw_generic_ecb
//     #define ossl_cipher_hw_chunked_ctr  ossl_cipher_hw_generic_ctr
//     #define ossl_cipher_hw_chunked_cfb1 ossl_cipher_hw_generic_cfb1
//
// so the ARIA ECB, CTR and CFB1 rows install the generic functions themselves and there is no
// `chunked_*` item for those three here.
//
// **`cfb8` and `cfb128` pass `inl`, not `chunk`, to the generic function**, which is worth stating
// because it reads like a transcription slip and is not one. `ciphercommon_hw.c:153` and `:171`
// both forward `inl`; for an input shorter than `MAXCHUNK` the two are equal, and for a longer one
// the first call covers the whole buffer while the loop's later iterations rewrite a suffix of what
// it already wrote. Transcribing `chunk` there would be a difference from the authority on any
// single update of a gibibyte or more — and would be the *safer* code — so what is transcribed is
// what the authority does.
//

/// `ossl_cipher_hw_chunked_cbc` — `ciphercommon_hw.c:131-143`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_chunked_cbc(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        while inl >= MAXCHUNK {
            ossl_cipher_hw_generic_cbc(ctx, out, in_, MAXCHUNK);
            inl -= MAXCHUNK;
            in_ = in_.add(MAXCHUNK);
            out = out.add(MAXCHUNK);
        }
        if inl > 0 {
            ossl_cipher_hw_generic_cbc(ctx, out, in_, inl);
        }
        1
    }
}

/// `ossl_cipher_hw_chunked_cfb8` — `ciphercommon_hw.c:145-161`. See the block comment above for why
/// the generic call is handed `inl` rather than `chunk`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_chunked_cfb8(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        let mut chunk = MAXCHUNK;
        if inl < chunk {
            chunk = inl;
        }
        while inl > 0 && inl >= chunk {
            ossl_cipher_hw_generic_cfb8(ctx, out, in_, inl);
            inl -= chunk;
            in_ = in_.add(chunk);
            out = out.add(chunk);
            if inl < chunk {
                chunk = inl;
            }
        }
        1
    }
}

/// `ossl_cipher_hw_chunked_cfb128` — `ciphercommon_hw.c:163-179`. As [`ossl_cipher_hw_chunked_cfb8`].
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_chunked_cfb128(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        let mut chunk = MAXCHUNK;
        if inl < chunk {
            chunk = inl;
        }
        while inl > 0 && inl >= chunk {
            ossl_cipher_hw_generic_cfb128(ctx, out, in_, inl);
            inl -= chunk;
            in_ = in_.add(chunk);
            out = out.add(chunk);
            if inl < chunk {
                chunk = inl;
            }
        }
        1
    }
}

/// `ossl_cipher_hw_chunked_ofb128` — `ciphercommon_hw.c:181-193`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_chunked_ofb128(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        while inl >= MAXCHUNK {
            ossl_cipher_hw_generic_ofb128(ctx, out, in_, MAXCHUNK);
            inl -= MAXCHUNK;
            in_ = in_.add(MAXCHUNK);
            out = out.add(MAXCHUNK);
        }
        if inl > 0 {
            ossl_cipher_hw_generic_ofb128(ctx, out, in_, inl);
        }
        1
    }
}
// ---------------------------------------------------------------------------------------------
// The per-algorithm hardware
// ---------------------------------------------------------------------------------------------

/// The authority's `union { OSSL_UNION_ALIGN; AES_KEY ks; }`, which every AES-family provider context
/// embeds as a member.
///
/// **The union is the contract, not the `AES_KEY`.** `OSSL_UNION_ALIGN` is
/// `double align; ossl_uintmax_t align_int; void *align_ptr` (`internal/common.h:75-78`), so the
/// union is **eight**-aligned, and a 244-byte `AES_KEY` therefore occupies **248** bytes of the
/// enclosing object. The four trailing bytes are part of the allocation request, which is exactly
/// what a `CRYPTO_set_mem_functions` application's allocator receives, so flattening the union to
/// `AES_KEY` under-allocates every AES, XTS, OCB, CCM and wrap context (D269).
///
/// `ks` is at offset zero, so this is transparent to the `*mut AES_KEY` a hw function is handed
/// and to every `addr_of_mut!` taken on a context's `ks` member.
#[repr(C, align(8))]
pub(crate) struct AesKeyUnion {
    /// `AES_KEY ks`.
    pub ks: AesKey,
}

/// `PROV_AES_CTX` — `cipher_aes.h:16-39`: `PROV_CIPHER_CTX base`, the `AES_KEY` union, and the
/// platform union that is a bare `int` in this profile.
#[repr(C)]
pub(crate) struct ProvAesCtx {
    /// `PROV_CIPHER_CTX base`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; AES_KEY ks; } ks`.
    pub ks: AesKeyUnion,
    /// `union { int dummy; /* the s390x arm is not compiled here */ } plat`. Read by nothing in
    /// this profile; it is present because it is four bytes of the allocation request.
    #[allow(dead_code)]
    // size-only member: `sizeof(PROV_AES_CTX)` is 448 and this is its last four bytes
    pub plat: c_int,
}

/// `PROV_CAMELLIA_CTX` — `cipher_camellia.h`'s shape.
///
/// `CAMELLIA_KEY` is itself eight-aligned and 280 bytes (`src/camellia.rs`), so the union adds no
/// tail padding here and the flattened field is the union's layout exactly.
#[repr(C)]
pub(crate) struct ProvCamelliaCtx {
    /// `PROV_CIPHER_CTX base`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; CAMELLIA_KEY ks; } ks`.
    pub ks: CamelliaKey,
}

/// `union { void (*cbc)(const void *, void *, size_t, const DES_key_schedule *, unsigned char *); }
/// tstream` — `cipher_tdes.h:26-29`. The assembly path's CBC entry point.
pub(crate) type TdesStreamFn =
    unsafe extern "C" fn(*const c_void, *mut c_void, usize, *const DesKeySchedule, *mut c_uchar);

/// `PROV_TDES_CTX` — `cipher_tdes.h:22-38`. `OSSL_FIPS_IND_DECLARE` is empty in this profile (it is
/// `OSSL_FIPS_IND indicator` only under `FIPS_MODULE`), so the struct is the base, `tks` and
/// `tstream`.
///
/// `tstream` holds the single `void (*cbc)(...)` the assembly path installs. The crate reaches the
/// same behaviour through `cipher_tdes_hw.c`'s own `cbc` function, so nothing writes this member —
/// but it is eight bytes of a 584-byte allocation request, and `cipher_hw_tdes_copyctx` copies it.
#[repr(C)]
pub(crate) struct ProvTdesCtx {
    /// `PROV_CIPHER_CTX base`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; DES_key_schedule ks[3]; } tks`.
    pub tks: [DesKeySchedule; 3],
    /// `union { void (*cbc)(const void *, void *, size_t, const DES_key_schedule *,
    /// unsigned char *); } tstream`. Left NULL, as the C body leaves it.
    #[allow(dead_code)] // size-only member: see the struct's doc comment
    pub tstream: Option<TdesStreamFn>,
}

/// `AES_encrypt` as the generic engine's `block128_f`.
///
/// # Safety
/// As `AES_encrypt`; `key` is an `AES_KEY *`.
unsafe extern "C" fn aes_block_encrypt(in_: *const u8, out: *mut u8, key: *const c_void) {
    // SAFETY: the caller's contract.
    unsafe { AES_encrypt(in_, out, key.cast()) }
}

/// `AES_decrypt` as the generic engine's `block128_f`.
///
/// # Safety
/// As `AES_decrypt`; `key` is an `AES_KEY *`.
unsafe extern "C" fn aes_block_decrypt(in_: *const u8, out: *mut u8, key: *const c_void) {
    // SAFETY: the caller's contract.
    unsafe { AES_decrypt(in_, out, key.cast()) }
}

/// `AES_cbc_encrypt` as the generic engine's `cbc128_f`.
///
/// # Safety
/// As `AES_cbc_encrypt`; `key` is an `AES_KEY *`.
unsafe extern "C" fn aes_cbc_run(
    in_: *const u8,
    out: *mut u8,
    len: usize,
    key: *const c_void,
    ivec: *mut u8,
    enc: c_int,
) {
    // SAFETY: the caller's contract.
    unsafe { AES_cbc_encrypt(in_, out, len, key.cast(), ivec, enc) }
}

/// `Camellia_encrypt` as the generic engine's `block128_f`.
///
/// # Safety
/// As `Camellia_encrypt`; `key` is a `CAMELLIA_KEY *`.
unsafe extern "C" fn camellia_block_encrypt(in_: *const u8, out: *mut u8, key: *const c_void) {
    // SAFETY: the caller's contract.
    unsafe { crate::camellia::Camellia_encrypt(in_, out, key.cast()) }
}

/// `Camellia_decrypt` as the generic engine's `block128_f`.
///
/// # Safety
/// As `Camellia_decrypt`; `key` is a `CAMELLIA_KEY *`.
unsafe extern "C" fn camellia_block_decrypt(in_: *const u8, out: *mut u8, key: *const c_void) {
    // SAFETY: the caller's contract.
    unsafe { crate::camellia::Camellia_decrypt(in_, out, key.cast()) }
}

/// `Camellia_cbc_encrypt` as the generic engine's `cbc128_f`.
///
/// # Safety
/// As `Camellia_cbc_encrypt`; `key` is a `CAMELLIA_KEY *`.
unsafe extern "C" fn camellia_cbc_run(
    in_: *const u8,
    out: *mut u8,
    len: usize,
    key: *const c_void,
    ivec: *mut u8,
    enc: c_int,
) {
    // SAFETY: the caller's contract.
    unsafe { crate::camellia::Camellia_cbc_encrypt(in_, out, len, key.cast(), ivec, enc) }
}

/// `cipher_hw_aes_initkey` — `cipher_aes_hw.c:19-126`, portable arm.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract.
unsafe extern "C" fn cipher_hw_aes_initkey(
    dat: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `dat` is a `PROV_AES_CTX`.
    unsafe {
        let adat = dat.cast::<ProvAesCtx>();
        let ks = ptr::addr_of_mut!((*adat).ks.ks);
        (*dat).ks = ks.cast();
        let ret = if ((*dat).mode == EVP_CIPH_ECB_MODE || (*dat).mode == EVP_CIPH_CBC_MODE)
            && bits(dat) & CTX_ENC == 0
        {
            (*dat).block = Some(aes_block_decrypt);
            AES_set_decrypt_key(key, (keylen * 8) as c_int, ks)
        } else {
            (*dat).block = Some(aes_block_encrypt);
            AES_set_encrypt_key(key, (keylen * 8) as c_int, ks)
        };
        (*dat).stream.cbc = if (*dat).mode == EVP_CIPH_CBC_MODE {
            Some(aes_cbc_run)
        } else {
            None
        };
        if ret < 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_HW_121);
        }
        1
    }
}

/// `IMPLEMENT_CIPHER_HW_COPYCTX(cipher_hw_aes_copyctx, PROV_AES_CTX)`.
///
/// # Safety
/// The `PROV_CIPHER_HW::copyctx` contract.
unsafe extern "C" fn cipher_hw_aes_copyctx(dst: *mut ProvCipherCtx, src: *const ProvCipherCtx) {
    // SAFETY: the caller's contract; both are `PROV_AES_CTX`. `ptr::copy` is the defined
    // equivalent of the authority's `*dctx = *sctx`, including a self-copy.
    unsafe {
        ptr::copy(src.cast::<ProvAesCtx>(), dst.cast::<ProvAesCtx>(), 1);
        (*dst.cast::<ProvAesCtx>()).base.ks =
            ptr::addr_of!((*dst.cast::<ProvAesCtx>()).ks.ks).cast();
    }
}

/// `cipher_hw_camellia_initkey` — `cipher_camellia_hw.c:20-41`.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract.
unsafe extern "C" fn cipher_hw_camellia_initkey(
    dat: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `dat` is a `PROV_CAMELLIA_CTX`.
    unsafe {
        let adat = dat.cast::<ProvCamelliaCtx>();
        let ks = ptr::addr_of_mut!((*adat).ks);
        (*dat).ks = ks.cast();
        if Camellia_set_key(key, (keylen * 8) as c_int, ks) < 0 {
            return fail_at(&err_sites::PROV_CIPHER_CAMELLIA_HW_30);
        }
        let mode = (*dat).mode;
        if bits(dat) & CTX_ENC != 0 || (mode != EVP_CIPH_ECB_MODE && mode != EVP_CIPH_CBC_MODE) {
            (*dat).block = Some(camellia_block_encrypt);
        } else {
            (*dat).block = Some(camellia_block_decrypt);
        }
        (*dat).stream.cbc = if mode == EVP_CIPH_CBC_MODE {
            Some(camellia_cbc_run)
        } else {
            None
        };
        1
    }
}

/// `IMPLEMENT_CIPHER_HW_COPYCTX(cipher_hw_camellia_copyctx, PROV_CAMELLIA_CTX)`.
///
/// # Safety
/// The `PROV_CIPHER_HW::copyctx` contract.
unsafe extern "C" fn cipher_hw_camellia_copyctx(
    dst: *mut ProvCipherCtx,
    src: *const ProvCipherCtx,
) {
    // SAFETY: the caller's contract; both are `PROV_CAMELLIA_CTX`. `ptr::copy` is the defined
    // equivalent of the authority's `*dctx = *sctx`, including a self-copy.
    unsafe {
        ptr::copy(
            src.cast::<ProvCamelliaCtx>(),
            dst.cast::<ProvCamelliaCtx>(),
            1,
        );
        (*dst.cast::<ProvCamelliaCtx>()).base.ks =
            ptr::addr_of!((*dst.cast::<ProvCamelliaCtx>()).ks).cast();
    }
}

/// `ossl_cipher_hw_tdes_ede3_initkey` — `cipher_tdes_hw.c:23-45`.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract; an EDE3 row's key is twenty-four bytes.
pub(crate) unsafe extern "C" fn cipher_hw_tdes_ede3_initkey(
    ctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    _keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `ctx` is a `PROV_TDES_CTX`.
    unsafe {
        let tctx = ctx.cast::<ProvTdesCtx>();
        let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
        (*ctx).ks = ks.cast();
        DES_set_key_unchecked(key as *mut [u8; 8], ks);
        DES_set_key_unchecked(key.add(8) as *mut [u8; 8], ks.add(1));
        DES_set_key_unchecked(key.add(16) as *mut [u8; 8], ks.add(2));
        1
    }
}

/// `ossl_cipher_hw_tdes_ede2_initkey` — `cipher_tdes_default_hw.c:22-45`.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract; `key` is sixteen bytes.
unsafe extern "C" fn cipher_hw_tdes_ede2_initkey(
    ctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    _keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `ctx` is a `PROV_TDES_CTX`.
    unsafe {
        let tctx = ctx.cast::<ProvTdesCtx>();
        let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
        (*ctx).ks = ks.cast();
        DES_set_key_unchecked(key as *mut [u8; 8], ks);
        DES_set_key_unchecked(key.add(8) as *mut [u8; 8], ks.add(1));
        ptr::copy_nonoverlapping(ks, ks.add(2), 1);
        1
    }
}

/// `ossl_cipher_hw_tdes_copyctx` — `cipher_tdes_hw.c:47-55`.
///
/// # Safety
/// The `PROV_CIPHER_HW::copyctx` contract.
pub(crate) unsafe extern "C" fn cipher_hw_tdes_copyctx(
    dst: *mut ProvCipherCtx,
    src: *const ProvCipherCtx,
) {
    // SAFETY: the caller's contract; both are `PROV_TDES_CTX`. `ptr::copy` is the defined
    // equivalent of the authority's `*dctx = *sctx`, including a self-copy.
    unsafe {
        ptr::copy(src.cast::<ProvTdesCtx>(), dst.cast::<ProvTdesCtx>(), 1);
        (*dst.cast::<ProvTdesCtx>()).base.ks =
            ptr::addr_of!((*dst.cast::<ProvTdesCtx>()).tks).cast();
    }
}

/// `ossl_cipher_hw_tdes_ecb` — `cipher_tdes_hw.c:80-94`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_tdes_ecb(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if len < 8 {
            return 1;
        }
        let tctx = ctx.cast::<ProvTdesCtx>();
        let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
        let mut i = 0usize;
        let end = len - 8;
        while i <= end {
            DES_ecb3_encrypt(
                in_.add(i) as *mut [u8; 8],
                out.add(i) as *mut [u8; 8],
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).enc_int(),
            );
            i += 8;
        }
        1
    }
}

/// `ossl_cipher_hw_tdes_cbc` — `cipher_tdes_hw.c:57-78`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
pub(crate) unsafe extern "C" fn ossl_cipher_hw_tdes_cbc(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let tctx = ctx.cast::<ProvTdesCtx>();
        let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        while inl >= MAXCHUNK {
            DES_ede3_cbc_encrypt(
                in_,
                out,
                MAXCHUNK as c_long,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                (*ctx).enc_int(),
            );
            inl -= MAXCHUNK;
            in_ = in_.add(MAXCHUNK);
            out = out.add(MAXCHUNK);
        }
        if inl > 0 {
            DES_ede3_cbc_encrypt(
                in_,
                out,
                inl as c_long,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                (*ctx).enc_int(),
            );
        }
        1
    }
}

/// `ossl_cipher_hw_tdes_ofb` — `cipher_tdes_default_hw.c:47-66`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_tdes_ofb(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let tctx = ctx.cast::<ProvTdesCtx>();
        let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
        let mut num = (*ctx).num as c_int;
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        while inl >= MAXCHUNK {
            DES_ede3_ofb64_encrypt(
                in_,
                out,
                MAXCHUNK as c_long,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                &mut num,
            );
            inl -= MAXCHUNK;
            in_ = in_.add(MAXCHUNK);
            out = out.add(MAXCHUNK);
        }
        if inl > 0 {
            DES_ede3_ofb64_encrypt(
                in_,
                out,
                inl as c_long,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                &mut num,
            );
        }
        (*ctx).num = num as c_uint;
        1
    }
}

/// `ossl_cipher_hw_tdes_cfb` — `cipher_tdes_default_hw.c:68-90`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_tdes_cfb(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let tctx = ctx.cast::<ProvTdesCtx>();
        let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
        let mut num = (*ctx).num as c_int;
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        while inl >= MAXCHUNK {
            DES_ede3_cfb64_encrypt(
                in_,
                out,
                MAXCHUNK as c_long,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                &mut num,
                (*ctx).enc_int(),
            );
            inl -= MAXCHUNK;
            in_ = in_.add(MAXCHUNK);
            out = out.add(MAXCHUNK);
        }
        if inl > 0 {
            DES_ede3_cfb64_encrypt(
                in_,
                out,
                inl as c_long,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                &mut num,
                (*ctx).enc_int(),
            );
        }
        (*ctx).num = num as c_uint;
        1
    }
}

/// `ossl_cipher_hw_tdes_cfb8` — `cipher_tdes_default_hw.c:118-136`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_tdes_cfb8(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let tctx = ctx.cast::<ProvTdesCtx>();
        let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        while inl >= MAXCHUNK {
            DES_ede3_cfb_encrypt(
                in_,
                out,
                8,
                MAXCHUNK as c_long,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                (*ctx).enc_int(),
            );
            inl -= MAXCHUNK;
            in_ = in_.add(MAXCHUNK);
            out = out.add(MAXCHUNK);
        }
        if inl > 0 {
            DES_ede3_cfb_encrypt(
                in_,
                out,
                8,
                inl as c_long,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                (*ctx).enc_int(),
            );
        }
        1
    }
}

/// `ossl_cipher_hw_tdes_cfb1` — `cipher_tdes_default_hw.c:96-116`.
///
/// # Safety
/// The `PROV_CIPHER_HW_FN` contract.
unsafe extern "C" fn ossl_cipher_hw_tdes_cfb1(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let tctx = ctx.cast::<ProvTdesCtx>();
        let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
        let inl = if bits(ctx) & CTX_USE_BITS == 0 {
            inl * 8
        } else {
            inl
        };
        let mut c = [0u8; 1];
        let mut d = [0u8; 1];
        let mut n = 0usize;
        while n < inl {
            c[0] = if *in_.add(n / 8) & (1u8 << (7 - n % 8)) != 0 {
                0x80
            } else {
                0
            };
            DES_ede3_cfb_encrypt(
                c.as_ptr(),
                d.as_mut_ptr(),
                1,
                1,
                ks,
                ks.add(1),
                ks.add(2),
                (*ctx).iv.as_mut_ptr().cast(),
                (*ctx).enc_int(),
            );
            *out.add(n / 8) = (*out.add(n / 8) & !(0x80u8 >> (n % 8))) | ((d[0] & 0x80) >> (n % 8));
            n += 1;
        }
        1
    }
}

// ---------------------------------------------------------------------------------------------
// The contexts' free/dup, one pair per algorithm
// ---------------------------------------------------------------------------------------------

/// `aes_freectx` — `cipher_aes.c:25-31`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAesCtx>::from_raw(vctx.cast())) };
}

/// `aes_dupctx` — `cipher_aes.c:33-47`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_dupctx(ctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        let ret = CRYPTO_malloc(core::mem::size_of::<ProvAesCtx>(), FILE_AES, LINE);
        if ret.is_null() {
            return ptr::null_mut();
        }
        let src = ctx.cast::<ProvAesCtx>();
        let hw = (*src).base.hw;
        // `copyctx` is `Option` because `chacha20_hw` leaves it NULL; the three rows that reach
        // here (`cipher_aes.c`, `cipher_camellia.c`, `cipher_tdes_common.c`) all install a
        // non-NULL one through `ossl_cipher_generic_initkey`, and `ctx->hw` is written only by
        // that function or by a row's own init -- so the guard is unreachable through the public
        // surface, and it is a guard rather than a `transmute` because fabricating a pointer is
        // not a transcription.
        if let Some(copyctx) = (*hw).copyctx {
            copyctx(ret.cast(), ctx.cast());
        }
        ret
    }
}

/// `camellia_freectx` — `cipher_camellia.c:25-31`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn camellia_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvCamelliaCtx>::from_raw(vctx.cast())) };
}

/// `camellia_dupctx` — `cipher_camellia.c:33-47`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn camellia_dupctx(ctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        let ret = CRYPTO_malloc(core::mem::size_of::<ProvCamelliaCtx>(), FILE_CAMELLIA, LINE);
        if ret.is_null() {
            return ptr::null_mut();
        }
        let src = ctx.cast::<ProvCamelliaCtx>();
        let hw = (*src).base.hw;
        // `copyctx` is `Option` because `chacha20_hw` leaves it NULL; the three rows that reach
        // here (`cipher_aes.c`, `cipher_camellia.c`, `cipher_tdes_common.c`) all install a
        // non-NULL one through `ossl_cipher_generic_initkey`, and `ctx->hw` is written only by
        // that function or by a row's own init -- so the guard is unreachable through the public
        // surface, and it is a guard rather than a `transmute` because fabricating a pointer is
        // not a transcription.
        if let Some(copyctx) = (*hw).copyctx {
            copyctx(ret.cast(), ctx.cast());
        }
        ret
    }
}

/// `ossl_tdes_freectx` — `cipher_tdes_common.c:57-63`.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn tdes_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvTdesCtx>::from_raw(vctx.cast())) };
}

/// `ossl_tdes_dupctx` — `cipher_tdes_common.c:40-55`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn tdes_dupctx(ctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        let ret = CRYPTO_malloc(core::mem::size_of::<ProvTdesCtx>(), FILE_TDES, LINE);
        if ret.is_null() {
            return ptr::null_mut();
        }
        let src = ctx.cast::<ProvTdesCtx>();
        let hw = (*src).base.hw;
        // `copyctx` is `Option` because `chacha20_hw` leaves it NULL; the three rows that reach
        // here (`cipher_aes.c`, `cipher_camellia.c`, `cipher_tdes_common.c`) all install a
        // non-NULL one through `ossl_cipher_generic_initkey`, and `ctx->hw` is written only by
        // that function or by a row's own init -- so the guard is unreachable through the public
        // surface, and it is a guard rather than a `transmute` because fabricating a pointer is
        // not a transcription.
        if let Some(copyctx) = (*hw).copyctx {
            copyctx(ret.cast(), ctx.cast());
        }
        ret
    }
}

// ---------------------------------------------------------------------------------------------
// `cipher_tdes_common.c`'s params
// ---------------------------------------------------------------------------------------------

/// `ossl_tdes_get_params` — `cipher_tdes_common.c:183-201`.
///
/// # Safety
/// As [`ossl_cipher_generic_get_params`].
unsafe extern "C" fn ossl_tdes_get_params(
    params: *mut OsslParam,
    md: c_uint,
    flags: u64,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        // `decrypt_only` is 0 outside `FIPS_MODULE`, and this build is not the FIPS module.
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_DECRYPT_ONLY);
        if !p.is_null() && crate::params::OSSL_PARAM_set_int(p, 0) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_TDES_COMMON_195);
        }
        ossl_cipher_generic_get_params(params, md, flags, kbits, blkbits, ivbits)
    }
}

/// `ossl_tdes_gettable_ctx_params` — `CIPHER_DEFAULT_GETTABLE_CTX_PARAMS_*` with the
/// `RANDOM_KEY` row, `cipher_tdes_common.c:131-134`.
static TDES_GETTABLE_CTX_PARAMS: [OsslParam; 8] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_uint(OSSL_CIPHER_PARAM_PADDING),
    param_uint(OSSL_CIPHER_PARAM_NUM),
    param_octet_string(OSSL_CIPHER_PARAM_IV),
    param_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV),
    param_octet_string(OSSL_CIPHER_PARAM_RANDOM_KEY),
    END,
];

/// `ossl_tdes_gettable_ctx_params` — `cipher_tdes_common.c:131-134`.
///
/// # Notes
/// The dispatch contract.
pub(crate) extern "C" fn ossl_tdes_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    TDES_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `CIPHER_DEFAULT_SETTABLE_CTX_PARAMS_*` for 3DES, `cipher_tdes_common.c:170-172`.
static TDES_SETTABLE_CTX_PARAMS: [OsslParam; 3] = [
    param_uint(OSSL_CIPHER_PARAM_PADDING),
    param_uint(OSSL_CIPHER_PARAM_NUM),
    END,
];

/// `ossl_tdes_settable_ctx_params`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn ossl_tdes_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    TDES_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `ossl_tdes_get_ctx_params` — `cipher_tdes_common.c:152-168`, without the `randkey` arm
/// (its body is `RAND_priv_bytes_ex`; see the module doc).
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_tdes_get_ctx_params(
    vctx: *mut c_void,
    params: *mut OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { ossl_cipher_generic_get_ctx_params(vctx, params) }
}

/// `ossl_tdes_set_ctx_params` — `cipher_tdes_common.c:174-181`, without the FIPS indicator.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_tdes_set_ctx_params(
    vctx: *mut c_void,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { ossl_cipher_generic_set_ctx_params(vctx, params) }
}

// ---------------------------------------------------------------------------------------------
// The dispatch rows
// ---------------------------------------------------------------------------------------------

/// The dispatch-table shape `IMPLEMENT_generic_cipher`/`IMPLEMENT_tdes_cipher` publish: an
/// init, a body, a `get_params`, and the table. `$newctx`/`$getparams`/`$table` name the three
/// items this emits; `$update`/`$final` are `block` or `stream`; `$getctx`/`$setctx` and the two
/// gettable/settable selectors are the algorithm's.
macro_rules! cipher_row {
    ($newctx:ident, $getparams:ident, $table:ident, $ctx:ty, $hw:path, $kbits:expr,
     $blkbits:expr, $ivbits:expr, $mode:expr, $flags:expr, $freectx:path, $dupctx:path,
     $update:path, $final:path, $getparam_fn:path, $getctx:path, $setctx:path,
     $gettable:path, $settable:path, $file:expr) => {
        unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            // The context block, allocated through the crate's allocator seam and owned by `ctx`
            // until it is handed to the caller below.
            let Some(ctx) = OwnedCtx::<$ctx>::new() else {
                return ptr::null_mut();
            };
            // SAFETY: `ctx` is a fresh zeroed context of this row's type.
            unsafe {
                ossl_cipher_generic_initkey(
                    ctx.as_ptr().cast(),
                    $kbits,
                    $blkbits,
                    $ivbits,
                    $mode,
                    $flags,
                    ptr::addr_of!($hw),
                    provctx,
                );
            }
            ctx.into_raw().cast()
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe { $getparam_fn(params, $mode, $flags, $kbits, $blkbits, $ivbits) }
        }

        pub(crate) static $table: [OsslDispatch; 17] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: $freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: $dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: ossl_cipher_generic_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: ossl_cipher_generic_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: $update as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: $final as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
                function: ossl_cipher_generic_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: $getctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: $setctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: $gettable as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: $settable as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_SKEY_INIT,
                function: ossl_cipher_generic_skey_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_SKEY_INIT,
                function: ossl_cipher_generic_skey_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

/// A row's `PROV_CIPHER_HW` static, `PROV_CIPHER_HW_<alg>_mode`.
macro_rules! hw_static {
    ($name:ident, $init:path, $cipher:path, $copy:path) => {
        static $name: ProvCipherHw = ProvCipherHw {
            init: $init,
            cipher: $cipher,
            copyctx: Some($copy),
        };
    };
}

hw_static!(
    AES_ECB_HW,
    cipher_hw_aes_initkey,
    ossl_cipher_hw_generic_ecb,
    cipher_hw_aes_copyctx
);
hw_static!(
    AES_CBC_HW,
    cipher_hw_aes_initkey,
    ossl_cipher_hw_generic_cbc,
    cipher_hw_aes_copyctx
);
hw_static!(
    AES_OFB_HW,
    cipher_hw_aes_initkey,
    ossl_cipher_hw_generic_ofb128,
    cipher_hw_aes_copyctx
);
hw_static!(
    AES_CFB_HW,
    cipher_hw_aes_initkey,
    ossl_cipher_hw_generic_cfb128,
    cipher_hw_aes_copyctx
);
hw_static!(
    AES_CFB1_HW,
    cipher_hw_aes_initkey,
    ossl_cipher_hw_generic_cfb1,
    cipher_hw_aes_copyctx
);
hw_static!(
    AES_CFB8_HW,
    cipher_hw_aes_initkey,
    ossl_cipher_hw_generic_cfb8,
    cipher_hw_aes_copyctx
);
hw_static!(
    AES_CTR_HW,
    cipher_hw_aes_initkey,
    ossl_cipher_hw_generic_ctr,
    cipher_hw_aes_copyctx
);

hw_static!(
    CAMELLIA_ECB_HW,
    cipher_hw_camellia_initkey,
    ossl_cipher_hw_generic_ecb,
    cipher_hw_camellia_copyctx
);
hw_static!(
    CAMELLIA_CBC_HW,
    cipher_hw_camellia_initkey,
    ossl_cipher_hw_generic_cbc,
    cipher_hw_camellia_copyctx
);
hw_static!(
    CAMELLIA_OFB_HW,
    cipher_hw_camellia_initkey,
    ossl_cipher_hw_generic_ofb128,
    cipher_hw_camellia_copyctx
);
hw_static!(
    CAMELLIA_CFB_HW,
    cipher_hw_camellia_initkey,
    ossl_cipher_hw_generic_cfb128,
    cipher_hw_camellia_copyctx
);
hw_static!(
    CAMELLIA_CFB1_HW,
    cipher_hw_camellia_initkey,
    ossl_cipher_hw_generic_cfb1,
    cipher_hw_camellia_copyctx
);
hw_static!(
    CAMELLIA_CFB8_HW,
    cipher_hw_camellia_initkey,
    ossl_cipher_hw_generic_cfb8,
    cipher_hw_camellia_copyctx
);
hw_static!(
    CAMELLIA_CTR_HW,
    cipher_hw_camellia_initkey,
    ossl_cipher_hw_generic_ctr,
    cipher_hw_camellia_copyctx
);

hw_static!(
    TDES_EDE3_ECB_HW,
    cipher_hw_tdes_ede3_initkey,
    ossl_cipher_hw_tdes_ecb,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE3_CBC_HW,
    cipher_hw_tdes_ede3_initkey,
    ossl_cipher_hw_tdes_cbc,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE3_OFB_HW,
    cipher_hw_tdes_ede3_initkey,
    ossl_cipher_hw_tdes_ofb,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE3_CFB_HW,
    cipher_hw_tdes_ede3_initkey,
    ossl_cipher_hw_tdes_cfb,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE3_CFB1_HW,
    cipher_hw_tdes_ede3_initkey,
    ossl_cipher_hw_tdes_cfb1,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE3_CFB8_HW,
    cipher_hw_tdes_ede3_initkey,
    ossl_cipher_hw_tdes_cfb8,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE2_ECB_HW,
    cipher_hw_tdes_ede2_initkey,
    ossl_cipher_hw_tdes_ecb,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE2_CBC_HW,
    cipher_hw_tdes_ede2_initkey,
    ossl_cipher_hw_tdes_cbc,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE2_OFB_HW,
    cipher_hw_tdes_ede2_initkey,
    ossl_cipher_hw_tdes_ofb,
    cipher_hw_tdes_copyctx
);
hw_static!(
    TDES_EDE2_CFB_HW,
    cipher_hw_tdes_ede2_initkey,
    ossl_cipher_hw_tdes_cfb,
    cipher_hw_tdes_copyctx
);

// ---------------------------------------------------------------------------------------------
// `cipher_aes_wrp.c` — the RFC 3394 (WRAP) and RFC 5649 (WRAP-PAD) provider rows
// ---------------------------------------------------------------------------------------------
//
// The wrap rows are their own engine rather than instantiations of the generic one: a wrapped
// message is not a stream of block-mode operations, so `IMPLEMENT_cipher` here supplies its own
// `init`/`update`/`final`. The four `CRYPTO_128_*` entry points this module drives are the ones
// 8.2's `AES_wrap_key`/`AES_unwrap_key` already delegate to (D224), so there is still exactly one
// RFC 3394 implementation in the crate.

/// `AES_WRAP_PAD_IVLEN` — `cipher_aes_wrp.c:22`.
const AES_WRAP_PAD_IVLEN: usize = 4;
/// `AES_WRAP_NOPAD_IVLEN` — `cipher_aes_wrp.c:23`.
const AES_WRAP_NOPAD_IVLEN: usize = 8;
/// `WRAP_FLAGS` — `cipher_aes_wrp.c:25`.
const WRAP_FLAGS: u64 = PROV_CIPHER_FLAG_CUSTOM_IV;
/// `WRAP_FLAGS_INV` — `cipher_aes_wrp.c:26`.
const WRAP_FLAGS_INV: u64 = WRAP_FLAGS | PROV_CIPHER_FLAG_INVERSE_CIPHER;

/// `aeswrap_fn` — `cipher_aes_wrp.c:28-30`.
type AesWrapFn = unsafe extern "C" fn(
    key: *mut c_void,
    iv: *const c_uchar,
    out: *mut c_uchar,
    input: *const c_uchar,
    inlen: usize,
    block: Block128F,
) -> usize;

/// `PROV_AES_WRAP_CTX` — `cipher_aes_wrp.c:39-47`. The anonymous union is flattened to the
/// `AES_KEY`, which is the only member this row reads.
#[repr(C)]
pub(crate) struct ProvAesWrapCtx {
    /// `PROV_CIPHER_CTX base`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; AES_KEY ks; } ks`.
    pub ks: AesKeyUnion,
    /// `aeswrap_fn wrapfn`.
    pub wrapfn: Option<AesWrapFn>,
}

/// `aes_wrap_newctx` — `cipher_aes_wrp.c:49-66`.
///
/// # Safety
/// The returned context is owned by the caller and released by [`aes_wrap_freectx`].
unsafe fn aes_wrap_newctx(
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
    mode: c_uint,
    flags: u64,
) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `wctx`
        // until it is handed to the caller below.
        let Some(wctx) = OwnedCtx::<ProvAesWrapCtx>::new() else {
            return ptr::null_mut();
        };
        ossl_cipher_generic_initkey(
            wctx.as_ptr().cast(),
            kbits,
            blkbits,
            ivbits,
            mode,
            flags,
            ptr::null(),
            ptr::null_mut(),
        );
        // `ctx->pad = (ctx->ivlen == AES_WRAP_PAD_IVLEN)` — the generic `initkey` had set
        // padding on unconditionally.
        let ctx = wctx.as_ptr().cast::<ProvCipherCtx>();
        bits_set(ctx, CTX_PAD, (*ctx).ivlen == AES_WRAP_PAD_IVLEN);
        wctx.into_raw().cast()
    }
}

/// `aes_wrap_dupctx` — `cipher_aes_wrp.c:68-89`.
///
/// # Safety
/// `wctx` is NULL or a live wrap context.
unsafe extern "C" fn aes_wrap_dupctx(wctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 || wctx.is_null() {
            return ptr::null_mut();
        }
        // The copy, allocated through the crate's allocator seam; the one member that needs its
        // own allocation is re-duplicated below, and a failure releases the whole copy through
        // the owner's `Drop` (the authority's plain `CRYPTO_free`).
        let Some(dctx) = OwnedRaw::<ProvAesWrapCtx>::adopt(
            CRYPTO_memdup(
                wctx,
                core::mem::size_of::<ProvAesWrapCtx>(),
                FILE_AES_WRAP,
                LINE,
            )
            .cast(),
        ) else {
            return ptr::null_mut();
        };
        let d = dctx.as_ptr();
        if !(*d).base.tlsmac.is_null() && (*d).base.alloced != 0 {
            let tm = CRYPTO_memdup(
                (*d).base.tlsmac.cast(),
                (*d).base.tlsmacsize,
                FILE_AES_WRAP,
                LINE,
            );
            if tm.is_null() {
                return ptr::null_mut();
            }
            (*d).base.tlsmac = tm.cast();
        }
        dctx.into_raw().cast()
    }
}

/// `aes_wrap_freectx` — `cipher_aes_wrp.c:91-97`.
///
/// # Safety
/// `vctx` is a context from [`aes_wrap_newctx`] or NULL.
unsafe extern "C" fn aes_wrap_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAesWrapCtx>::from_raw(vctx.cast())) };
}

/// `aes_wrap_init` — `cipher_aes_wrp.c:99-148`.
///
/// # Safety
/// `vctx` is live; `key`/`iv` are the caller's buffers of the stated lengths.
unsafe fn aes_wrap_init(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
    enc: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        let wctx = vctx.cast::<ProvAesWrapCtx>();

        if is_running() == 0 {
            return 0;
        }

        bits_set(ctx, CTX_ENC, enc != 0);
        (*wctx).wrapfn = Some(if bits(ctx) & CTX_PAD != 0 {
            if enc != 0 {
                CRYPTO_128_wrap_pad
            } else {
                CRYPTO_128_unwrap_pad
            }
        } else if enc != 0 {
            CRYPTO_128_wrap
        } else {
            CRYPTO_128_unwrap
        });

        if !iv.is_null() && ossl_cipher_generic_initiv(ctx, iv, ivlen) == 0 {
            return 0;
        }
        if !key.is_null() {
            if keylen != (*ctx).keylen {
                return fail_at(&err_sites::PROV_CIPHER_AES_WRP_123);
            }
            // SP800-38F §5.1: an inverse-cipher row's forward transform is the *decryption*
            // function, so the wrap direction swaps which AES key schedule is built.
            let use_forward = if bits(ctx) & CTX_INVERSE_CIPHER == 0 {
                enc != 0
            } else {
                enc == 0
            };
            let ks = ptr::addr_of_mut!((*wctx).ks.ks);
            if use_forward {
                AES_set_encrypt_key(key, (keylen * 8) as c_int, ks);
                (*ctx).block = Some(aes_block_encrypt);
            } else {
                AES_set_decrypt_key(key, (keylen * 8) as c_int, ks);
                (*ctx).block = Some(aes_block_decrypt);
            }
        }
        aes_wrap_set_ctx_params(vctx, params)
    }
}

/// `aes_wrap_einit` — `cipher_aes_wrp.c:150-155`.
///
/// # Safety
/// As [`aes_wrap_init`].
unsafe extern "C" fn aes_wrap_einit(
    ctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { aes_wrap_init(ctx, key, keylen, iv, ivlen, params, 1) }
}

/// `aes_wrap_dinit` — `cipher_aes_wrp.c:157-162`.
///
/// # Safety
/// As [`aes_wrap_init`].
unsafe extern "C" fn aes_wrap_dinit(
    ctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { aes_wrap_init(ctx, key, keylen, iv, ivlen, params, 0) }
}

/// `aes_wrap_cipher_internal` — `cipher_aes_wrp.c:164-222`.
///
/// # Safety
/// `vctx` is live; `input` is readable for `inlen`; and `out`, when non-NULL, is writable for the
/// whole extent this call produces: `up8(inlen) + 8` on the encrypting arm (`inlen + 8` when
/// padding is off) and `inlen - 8` on the decrypting arm. [`aes_wrap_cipher`] establishes that
/// extent from `outsize` before calling this helper.
unsafe fn aes_wrap_cipher_internal(
    vctx: *mut c_void,
    out: *mut c_uchar,
    input: *const c_uchar,
    inlen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        let wctx = vctx.cast::<ProvAesWrapCtx>();

        /* No final operation so always return zero length */
        if input.is_null() {
            return 0;
        }
        if inlen == 0 || inlen > c_int::MAX as usize {
            raise_prov(&err_sites::PROV_CIPHER_AES_WRP_178);
            return -1;
        }
        if bits(ctx) & CTX_ENC == 0 && (inlen < 16 || inlen & 0x7 != 0) {
            raise_prov(&err_sites::PROV_CIPHER_AES_WRP_184);
            return -1;
        }
        if bits(ctx) & CTX_PAD == 0 && inlen & 0x7 != 0 {
            raise_prov(&err_sites::PROV_CIPHER_AES_WRP_190);
            return -1;
        }
        if out.is_null() {
            if bits(ctx) & CTX_ENC != 0 {
                let n = if bits(ctx) & CTX_PAD != 0 {
                    inlen.div_ceil(8) * 8
                } else {
                    inlen
                };
                return (n + 8) as c_int;
            }
            return (inlen - 8) as c_int;
        }
        let Some(block) = (*ctx).block else {
            // The authority calls the wrap function with a NULL `block128_f` and faults; a
            // probe cannot compare a crash, so the crate refuses where the authority would
            // call through the null. Recorded in docs/DECISIONS.md D230.
            return -1;
        };
        let Some(wrapfn) = (*wctx).wrapfn else {
            return -1;
        };
        let iv = if bits(ctx) & CTX_IV_SET != 0 {
            (*ctx).iv.as_ptr()
        } else {
            ptr::null()
        };
        let rv = wrapfn(
            ptr::addr_of_mut!((*wctx).ks).cast(),
            iv,
            out,
            input,
            inlen,
            block,
        );
        if rv == 0 {
            raise_prov(&err_sites::PROV_CIPHER_AES_WRP_214);
            return -1;
        }
        if rv > c_int::MAX as usize {
            raise_prov(&err_sites::PROV_CIPHER_AES_WRP_218);
            return -1;
        }
        rv as c_int
    }
}

/// `aes_wrap_final` — `cipher_aes_wrp.c:224-232`.
///
/// # Safety
/// `outl` is the caller's slot per the dispatch contract.
unsafe extern "C" fn aes_wrap_final(
    _vctx: *mut c_void,
    _out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    if is_running() == 0 {
        return 0;
    }
    // SAFETY: `outl` is the caller's slot.
    unsafe { *outl = 0 };
    1
}

/// `aes_wrap_cipher` — `cipher_aes_wrp.c:234-260`.
///
/// The authority checks only `outsize < inl` (`cipher_aes_wrp.c:249`). That is enough for the
/// decrypting arm but not for encryption, which writes `up8(inl) + 8` with padding (or `inl + 8`
/// without). The crate keeps the authority's check and adds the actual write-extent check, a
/// deliberate memory-safety improvement recorded in `docs/DECISIONS.md` (D561).
///
/// The added check runs only where the authority's helper would write: `input == NULL` returns 0
/// before any write (`:174`), `out == NULL` is the size-query arm (`:203`), and the input-length
/// refusals (`:178-192`) precede the write. It therefore cannot preempt either a size query or an
/// `INVALID_INPUT_LENGTH` result.
///
/// # Safety
/// As the dispatch's `update`: `out` is writable for `outsize` bytes and `input` readable for
/// `inl`.
unsafe extern "C" fn aes_wrap_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    input: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return 0;
        }
        if inl == 0 {
            *outl = 0;
            return 1;
        }
        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHER_AES_WRP_250);
        }
        // The authority's check above covers decryption (`inl - 8`) but not the encrypting arm's
        // `inl + 8` prefix or the padded arm's `up8(inl) + 8`. Enforce that extent only for a
        // write the authority's helper would actually perform. Its order is: NULL `in` -> 0
        // (`cipher_aes_wrp.c:174`), input-length refusals (`:178-192`), NULL `out` size query
        // (`:203`), then the write. Skipping the added check in the first three cases keeps the
        // authority's result and error precedence.
        let ctx = vctx.cast::<ProvCipherCtx>();
        let enc = bits(ctx) & CTX_ENC != 0;
        let pad = bits(ctx) & CTX_PAD != 0;
        let valid_input = inl <= c_int::MAX as usize
            && (enc || (inl >= 16 && inl & 0x7 == 0))
            && (pad || inl & 0x7 == 0);
        if !input.is_null() && !out.is_null() && valid_input {
            let required = if enc {
                let n = if pad { inl.div_ceil(8) * 8 } else { inl };
                n.checked_add(8)
            } else {
                inl.checked_sub(8)
            };
            if let Some(required) = required {
                if outsize < required {
                    return fail_at(&err_sites::PROV_CIPHER_AES_WRP_250);
                }
            }
        }
        // `size_t len` in the authority, assigned from an `int`-returning callee: a refusal
        // that returns `-1` becomes `SIZE_MAX`, `len <= 0` is then false, and the row answers
        // **success** with `*outl = SIZE_MAX` while the error sits in the queue. It is not a
        // transcription slip to reproduce -- a divergence here is observable through
        // `EVP_CipherUpdate`, which turns the oversized `*outl` into `EVP_R_UPDATE_ERROR`. The
        // only zero `aes_wrap_cipher_internal` can still produce is its `in == NULL` arm.
        let len = aes_wrap_cipher_internal(vctx, out, input, inl) as usize;
        if len == 0 {
            return 0;
        }
        *outl = len;
        1
    }
}

/// `aes_wrap_set_ctx_params` — `cipher_aes_wrp.c:262-283`.
///
/// # Safety
/// `vctx` is live; `params` is NULL or a key-terminated array.
unsafe extern "C" fn aes_wrap_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        if ossl_param_is_empty(params) {
            return 1;
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() {
            let mut keylen = 0usize;
            if crate::params::OSSL_PARAM_get_size_t(p, &mut keylen) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_WRP_274);
            }
            if (*ctx).keylen != keylen {
                return fail_at(&err_sites::PROV_CIPHER_AES_WRP_278);
            }
        }
        1
    }
}

/// `IMPLEMENT_cipher` — `cipher_aes_wrp.c:285-320`, one row's dispatch table.
///
/// A Rust macro here for the same reason `cipher_row!` is one: the authority's `IMPLEMENT_cipher`
/// is itself a macro, and the twelve rows differ only in their parameters. The output is
/// `pub(crate)`/private items and a `'static` table — **no exported symbol** — so the project's
/// ban on `macro_rules!`-generated exports is not engaged.
macro_rules! wrap_row {
    ($newctx:ident, $getparams:ident, $table:ident, $kbits:expr, $ivbits:expr, $flags:expr) => {
        unsafe extern "C" fn $newctx(_provctx: *mut c_void) -> *mut c_void {
            // SAFETY: this row's own parameters; the context is returned to the dispatch.
            unsafe { aes_wrap_newctx($kbits, 64, $ivbits, EVP_CIPH_WRAP_MODE, $flags) }
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe {
                ossl_cipher_generic_get_params(
                    params,
                    EVP_CIPH_WRAP_MODE,
                    $flags,
                    $kbits,
                    64,
                    $ivbits,
                )
            }
        }

        static $table: [OsslDispatch; 14] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: aes_wrap_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: aes_wrap_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: aes_wrap_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: aes_wrap_final as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: aes_wrap_freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: aes_wrap_dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: ossl_cipher_generic_get_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: aes_wrap_set_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: ossl_cipher_generic_gettable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: ossl_cipher_generic_settable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

wrap_row!(
    aes256wrap_newctx,
    aes256wrap_get_params,
    AES256WRAP_FUNCTIONS,
    256,
    AES_WRAP_NOPAD_IVLEN * 8,
    WRAP_FLAGS
);
wrap_row!(
    aes192wrap_newctx,
    aes192wrap_get_params,
    AES192WRAP_FUNCTIONS,
    192,
    AES_WRAP_NOPAD_IVLEN * 8,
    WRAP_FLAGS
);
wrap_row!(
    aes128wrap_newctx,
    aes128wrap_get_params,
    AES128WRAP_FUNCTIONS,
    128,
    AES_WRAP_NOPAD_IVLEN * 8,
    WRAP_FLAGS
);
wrap_row!(
    aes256wrappad_newctx,
    aes256wrappad_get_params,
    AES256WRAPPAD_FUNCTIONS,
    256,
    AES_WRAP_PAD_IVLEN * 8,
    WRAP_FLAGS
);
wrap_row!(
    aes192wrappad_newctx,
    aes192wrappad_get_params,
    AES192WRAPPAD_FUNCTIONS,
    192,
    AES_WRAP_PAD_IVLEN * 8,
    WRAP_FLAGS
);
wrap_row!(
    aes128wrappad_newctx,
    aes128wrappad_get_params,
    AES128WRAPPAD_FUNCTIONS,
    128,
    AES_WRAP_PAD_IVLEN * 8,
    WRAP_FLAGS
);
wrap_row!(
    aes256wrapinv_newctx,
    aes256wrapinv_get_params,
    AES256WRAPINV_FUNCTIONS,
    256,
    AES_WRAP_NOPAD_IVLEN * 8,
    WRAP_FLAGS_INV
);
wrap_row!(
    aes192wrapinv_newctx,
    aes192wrapinv_get_params,
    AES192WRAPINV_FUNCTIONS,
    192,
    AES_WRAP_NOPAD_IVLEN * 8,
    WRAP_FLAGS_INV
);
wrap_row!(
    aes128wrapinv_newctx,
    aes128wrapinv_get_params,
    AES128WRAPINV_FUNCTIONS,
    128,
    AES_WRAP_NOPAD_IVLEN * 8,
    WRAP_FLAGS_INV
);
wrap_row!(
    aes256wrappadinv_newctx,
    aes256wrappadinv_get_params,
    AES256WRAPPADINV_FUNCTIONS,
    256,
    AES_WRAP_PAD_IVLEN * 8,
    WRAP_FLAGS_INV
);
wrap_row!(
    aes192wrappadinv_newctx,
    aes192wrappadinv_get_params,
    AES192WRAPPADINV_FUNCTIONS,
    192,
    AES_WRAP_PAD_IVLEN * 8,
    WRAP_FLAGS_INV
);
wrap_row!(
    aes128wrappadinv_newctx,
    aes128wrappadinv_get_params,
    AES128WRAPPADINV_FUNCTIONS,
    128,
    AES_WRAP_PAD_IVLEN * 8,
    WRAP_FLAGS_INV
);

// ---------------------------------------------------------------------------------------------
// `cipher_cts.c` — the CBC ciphertext-stealing rows (AES and Camellia)
// ---------------------------------------------------------------------------------------------
//
// `cipher_cts.c` is not a mode of its own: its rows reuse the generic engine's CBC hardware
// (`ossl_cipher_hw_generic_cbc`) and replace only the **update** and **final**, because ciphertext
// stealing is not a stream of block-mode calls — the last two blocks are processed together, so
// the whole message is one call. What makes the EVP layer hand this engine the whole call rather
// than its own partial-block buffer is `cts = 1` from `ossl_cipher_generic_get_params`, which
// `evp_cipher_cache_constants` (`crypto/evp/evp_lib.c:355`) turns into `EVP_CIPH_FLAG_CTS`.

/// `CTS_BLOCK_SIZE` — `cipher_cts.c:59`.
const CTS_BLOCK_SIZE: usize = 16;
/// `CTS_CS1` — `cipher_cts.c:55`. The value assigned to 0 is the default.
const CTS_CS1: c_uint = 0;
/// `CTS_CS2` — `cipher_cts.c:56`.
const CTS_CS2: c_uint = 1;
/// `CTS_CS3` — `cipher_cts.c:57`.
const CTS_CS3: c_uint = 2;
/// `OSSL_CIPHER_PARAM_CTS_MODE` — `include/openssl/core_names.h:191`.
const OSSL_CIPHER_PARAM_CTS_MODE: *const c_char = c"cts_mode".as_ptr();
/// `OSSL_CIPHER_CTS_MODE_CS1`/`_CS2`/`_CS3` — `include/openssl/core_names.h:25-27`, in `cts_modes`'
/// order (`cipher_cts.c:71-75`).
const CTS_MODE_NAMES: [*const c_char; 3] = [c"CS1".as_ptr(), c"CS2".as_ptr(), c"CS3".as_ptr()];

/// `ossl_cipher_cbc_cts_mode_id2name` — `cipher_cts.c:77-86`.
fn cts_mode_id2name(id: c_uint) -> *const c_char {
    let mut i = 0usize;
    while i < CTS_MODE_NAMES.len() {
        if id == i as c_uint {
            return CTS_MODE_NAMES[i];
        }
        i += 1;
    }
    ptr::null()
}

/// `ossl_cipher_cbc_cts_mode_name2id` — `cipher_cts.c:88-97`.
///
/// # Safety
/// `name` is NUL-terminated.
unsafe fn cts_mode_name2id(name: *const c_char) -> c_int {
    // SAFETY: the caller's contract; `OPENSSL_strcasecmp` reads both strings to their NUL.
    unsafe {
        let mut i = 0usize;
        while i < CTS_MODE_NAMES.len() {
            if crate::runtime::str::OPENSSL_strcasecmp(name, CTS_MODE_NAMES[i]) == 0 {
                return i as c_int;
            }
            i += 1;
        }
        -1
    }
}

/// `ctx->hw->cipher(ctx, out, in, len)` — the one call every CTS arm makes.
///
/// # Safety
/// `ctx` is live and the buffers hold `len` bytes.
#[inline]
unsafe fn cts_hw_cipher(
    ctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> bool {
    // SAFETY: the caller's contract.
    unsafe {
        let hw = (*ctx).hw;
        ((*hw).cipher)(ctx, out, in_, len) != 0
    }
}

/// `do_xor` — `cipher_cts.c:124-131`.
///
/// # Safety
/// The three buffers hold `len` bytes.
unsafe fn cts_do_xor(in1: *const c_uchar, in2: *const c_uchar, len: usize, out: *mut c_uchar) {
    // SAFETY: the caller's contract.
    unsafe {
        let mut i = 0usize;
        while i < len {
            *out.add(i) = *in1.add(i) ^ *in2.add(i);
            i += 1;
        }
    }
}

/// `cts128_cs1_encrypt` — `cipher_cts.c:99-122`.
///
/// # Safety
/// The buffers hold `len` bytes and `ctx` is live.
unsafe fn cts128_cs1_encrypt(
    ctx: *mut ProvCipherCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> usize {
    // SAFETY: the caller's contract.
    unsafe {
        let mut tmp_in = [0u8; CTS_BLOCK_SIZE];
        let residue = len % CTS_BLOCK_SIZE;
        let aligned = len - residue;
        if !cts_hw_cipher(ctx, out, in_, aligned) {
            return 0;
        }
        if residue == 0 {
            return aligned;
        }
        let in_ = in_.add(aligned);
        let out = out.add(aligned);
        ptr::copy_nonoverlapping(in_, tmp_in.as_mut_ptr(), residue);
        if !cts_hw_cipher(
            ctx,
            out.sub(CTS_BLOCK_SIZE).add(residue),
            tmp_in.as_ptr(),
            CTS_BLOCK_SIZE,
        ) {
            return 0;
        }
        aligned + residue
    }
}

/// `cts128_cs1_decrypt` — `cipher_cts.c:133-193`.
///
/// # Safety
/// The buffers hold `len` bytes and `ctx` is live.
unsafe fn cts128_cs1_decrypt(
    ctx: *mut ProvCipherCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> usize {
    // SAFETY: the caller's contract.
    unsafe {
        let mut mid_iv = [0u8; CTS_BLOCK_SIZE];
        let mut ct_mid = [0u8; CTS_BLOCK_SIZE];
        let mut cn = [0u8; CTS_BLOCK_SIZE];
        let mut pt_last = [0u8; CTS_BLOCK_SIZE];
        let residue = len % CTS_BLOCK_SIZE;
        if residue == 0 {
            // If there are no partial blocks then it is the same as CBC mode.
            return if cts_hw_cipher(ctx, out, in_, len) {
                len
            } else {
                0
            };
        }
        // Process blocks at the start - but leave the last 2 blocks.
        let head = len - CTS_BLOCK_SIZE - residue;
        let (in_, out) = if head > 0 {
            if !cts_hw_cipher(ctx, out, in_, head) {
                return 0;
            }
            (in_.add(head), out.add(head))
        } else {
            (in_, out)
        };
        // Save the iv that will be used by the second last block, and the C(n) block.
        ptr::copy_nonoverlapping((*ctx).iv.as_ptr(), mid_iv.as_mut_ptr(), CTS_BLOCK_SIZE);
        ptr::copy_nonoverlapping(in_.add(residue), cn.as_mut_ptr(), CTS_BLOCK_SIZE);
        // Decrypt the last block first using an iv of zero.
        (*ctx).iv = [0u8; CTS_BLOCK_SIZE];
        if !cts_hw_cipher(ctx, pt_last.as_mut_ptr(), in_.add(residue), CTS_BLOCK_SIZE) {
            return 0;
        }
        // Rebuild the ciphertext of the second last block from the decrypted last block plus the
        // ciphertext bytes of the partial second last block.
        ptr::copy_nonoverlapping(in_, ct_mid.as_mut_ptr(), residue);
        ptr::copy_nonoverlapping(
            pt_last.as_ptr().add(residue),
            ct_mid.as_mut_ptr().add(residue),
            CTS_BLOCK_SIZE - residue,
        );
        cts_do_xor(
            ct_mid.as_ptr(),
            pt_last.as_ptr(),
            residue,
            out.add(CTS_BLOCK_SIZE),
        );
        // Restore the iv needed by the second last block and decrypt it.
        ptr::copy_nonoverlapping(mid_iv.as_ptr(), (*ctx).iv.as_mut_ptr(), CTS_BLOCK_SIZE);
        if !cts_hw_cipher(ctx, out, ct_mid.as_ptr(), CTS_BLOCK_SIZE) {
            return 0;
        }
        // The returned iv is the C(n) block.
        ptr::copy_nonoverlapping(cn.as_ptr(), (*ctx).iv.as_mut_ptr(), CTS_BLOCK_SIZE);
        head + CTS_BLOCK_SIZE + residue
    }
}

/// `cts128_cs3_encrypt` — `cipher_cts.c:195-225`.
///
/// # Safety
/// The buffers hold `len` bytes and `ctx` is live.
unsafe fn cts128_cs3_encrypt(
    ctx: *mut ProvCipherCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> usize {
    // SAFETY: the caller's contract.
    unsafe {
        if len < CTS_BLOCK_SIZE {
            // CS3 requires at least one block.
            return 0;
        }
        if len == CTS_BLOCK_SIZE {
            return if cts_hw_cipher(ctx, out, in_, len) {
                len
            } else {
                0
            };
        }
        let residue = if len.is_multiple_of(CTS_BLOCK_SIZE) {
            CTS_BLOCK_SIZE
        } else {
            len % CTS_BLOCK_SIZE
        };
        let aligned = len - residue;
        if !cts_hw_cipher(ctx, out, in_, aligned) {
            return 0;
        }
        let in_ = in_.add(aligned);
        let out = out.add(aligned);
        let mut tmp_in = [0u8; CTS_BLOCK_SIZE];
        ptr::copy_nonoverlapping(in_, tmp_in.as_mut_ptr(), residue);
        ptr::copy_nonoverlapping(out.sub(CTS_BLOCK_SIZE), out, residue);
        if !cts_hw_cipher(
            ctx,
            out.sub(CTS_BLOCK_SIZE),
            tmp_in.as_ptr(),
            CTS_BLOCK_SIZE,
        ) {
            return 0;
        }
        aligned + residue
    }
}

/// `cts128_cs3_decrypt` — `cipher_cts.c:235-299`.
///
/// # Safety
/// The buffers hold `len` bytes and `ctx` is live.
unsafe fn cts128_cs3_decrypt(
    ctx: *mut ProvCipherCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> usize {
    // SAFETY: the caller's contract.
    unsafe {
        let mut mid_iv = [0u8; CTS_BLOCK_SIZE];
        let mut ct_mid = [0u8; CTS_BLOCK_SIZE];
        let mut cn = [0u8; CTS_BLOCK_SIZE];
        let mut pt_last = [0u8; CTS_BLOCK_SIZE];
        if len < CTS_BLOCK_SIZE {
            // CS3 requires at least one block.
            return 0;
        }
        if len == CTS_BLOCK_SIZE {
            return if cts_hw_cipher(ctx, out, in_, len) {
                len
            } else {
                0
            };
        }
        let residue = if len.is_multiple_of(CTS_BLOCK_SIZE) {
            CTS_BLOCK_SIZE
        } else {
            len % CTS_BLOCK_SIZE
        };
        // Process blocks at the start - but leave the last 2 blocks.
        let head = len - CTS_BLOCK_SIZE - residue;
        let (in_, out) = if head > 0 {
            if !cts_hw_cipher(ctx, out, in_, head) {
                return 0;
            }
            (in_.add(head), out.add(head))
        } else {
            (in_, out)
        };
        // Save the iv for the second last block and the C(n) block. For CS3 the input is
        // C(1)||...||C(n-2)||C(n)||C(n-1)*, so C(n) is at `in`.
        ptr::copy_nonoverlapping((*ctx).iv.as_ptr(), mid_iv.as_mut_ptr(), CTS_BLOCK_SIZE);
        ptr::copy_nonoverlapping(in_, cn.as_mut_ptr(), CTS_BLOCK_SIZE);
        // Decrypt the C(n) block first using an iv of zero.
        (*ctx).iv = [0u8; CTS_BLOCK_SIZE];
        if !cts_hw_cipher(ctx, pt_last.as_mut_ptr(), in_, CTS_BLOCK_SIZE) {
            return 0;
        }
        // Rebuild the ciphertext of C(n-1) from the decrypted C(n) plus the partial last block.
        ptr::copy_nonoverlapping(in_.add(CTS_BLOCK_SIZE), ct_mid.as_mut_ptr(), residue);
        if residue != CTS_BLOCK_SIZE {
            ptr::copy_nonoverlapping(
                pt_last.as_ptr().add(residue),
                ct_mid.as_mut_ptr().add(residue),
                CTS_BLOCK_SIZE - residue,
            );
        }
        cts_do_xor(
            ct_mid.as_ptr(),
            pt_last.as_ptr(),
            residue,
            out.add(CTS_BLOCK_SIZE),
        );
        // Restore the iv for the second last block and decrypt it.
        ptr::copy_nonoverlapping(mid_iv.as_ptr(), (*ctx).iv.as_mut_ptr(), CTS_BLOCK_SIZE);
        if !cts_hw_cipher(ctx, out, ct_mid.as_ptr(), CTS_BLOCK_SIZE) {
            return 0;
        }
        // The returned iv is the C(n) block.
        ptr::copy_nonoverlapping(cn.as_ptr(), (*ctx).iv.as_mut_ptr(), CTS_BLOCK_SIZE);
        head + CTS_BLOCK_SIZE + residue
    }
}

/// `cts128_cs2_encrypt` — `cipher_cts.c:301-312`. For partial blocks CS2 is CS3.
///
/// # Safety
/// As [`cts128_cs3_encrypt`].
unsafe fn cts128_cs2_encrypt(
    ctx: *mut ProvCipherCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> usize {
    // SAFETY: the caller's contract.
    unsafe {
        if len.is_multiple_of(CTS_BLOCK_SIZE) {
            return if cts_hw_cipher(ctx, out, in_, len) {
                len
            } else {
                0
            };
        }
        cts128_cs3_encrypt(ctx, in_, out, len)
    }
}

/// `cts128_cs2_decrypt` — `cipher_cts.c:314-325`.
///
/// # Safety
/// As [`cts128_cs3_decrypt`].
unsafe fn cts128_cs2_decrypt(
    ctx: *mut ProvCipherCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> usize {
    // SAFETY: the caller's contract.
    unsafe {
        if len.is_multiple_of(CTS_BLOCK_SIZE) {
            return if cts_hw_cipher(ctx, out, in_, len) {
                len
            } else {
                0
            };
        }
        cts128_cs3_decrypt(ctx, in_, out, len)
    }
}

/// `ossl_cipher_cbc_cts_block_update` — `cipher_cts.c:327-370`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_cipher_cbc_cts_block_update(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        if inl < CTS_BLOCK_SIZE {
            // There must be at least one block for CTS mode.
            return fail();
        }
        if outsize < inl {
            return fail();
        }
        if out.is_null() {
            *outl = inl;
            return 1;
        }
        // Only one shot is supported.
        if bits(ctx) & CTX_UPDATED != 0 {
            return fail();
        }
        let sz = if bits(ctx) & CTX_ENC != 0 {
            match (*ctx).cts_mode {
                CTS_CS1 => cts128_cs1_encrypt(ctx, in_, out, inl),
                CTS_CS2 => cts128_cs2_encrypt(ctx, in_, out, inl),
                CTS_CS3 => cts128_cs3_encrypt(ctx, in_, out, inl),
                _ => 0,
            }
        } else {
            match (*ctx).cts_mode {
                CTS_CS1 => cts128_cs1_decrypt(ctx, in_, out, inl),
                CTS_CS2 => cts128_cs2_decrypt(ctx, in_, out, inl),
                CTS_CS3 => cts128_cs3_decrypt(ctx, in_, out, inl),
                _ => 0,
            }
        };
        if sz == 0 {
            return fail();
        }
        bits_set(ctx, CTX_UPDATED, true);
        *outl = sz;
        1
    }
}

/// `ossl_cipher_cbc_cts_block_final` — `cipher_cts.c:372-377`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_cipher_cbc_cts_block_final(
    _vctx: *mut c_void,
    _out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { *outl = 0 };
    1
}

/// `aes_cbc_cts_einit` / `camellia_cbc_cts_einit` — `cipher_aes_cts.inc:28-35` and
/// `cipher_camellia_cts.inc:28-35`, whose bodies are identical: the generic init with no params,
/// then the row's `set_ctx_params` so a `cts_mode` passed to the init call is applied.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn cts_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract; the generic init reads `params` only if non-NULL.
    unsafe {
        if ossl_cipher_generic_einit(vctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
            return fail();
        }
        cts_set_ctx_params(vctx, params)
    }
}

/// `aes_cbc_cts_dinit` / `camellia_cbc_cts_dinit` — the pair's decrypt arm.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn cts_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if ossl_cipher_generic_dinit(vctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
            return fail();
        }
        cts_set_ctx_params(vctx, params)
    }
}

/// `aes_cbc_cts_get_ctx_params` / `camellia_cbc_cts_get_ctx_params` — `cipher_aes_cts.inc:46-61`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn cts_get_ctx_params(vctx: *mut c_void, params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_CTS_MODE);
        if !p.is_null() {
            let name = cts_mode_id2name((*ctx).cts_mode);
            if name.is_null() || crate::params::OSSL_PARAM_set_utf8_string(p, name) == 0 {
                return fail();
            }
        }
        ossl_cipher_generic_get_ctx_params(vctx, params)
    }
}

/// `aes_cbc_cts_set_ctx_params` / `camellia_cbc_cts_set_ctx_params` — `cipher_aes_cts.inc:67-87`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn cts_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_CTS_MODE);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_UTF8_STRING {
                return fail();
            }
            let id = cts_mode_name2id((*p).data.cast());
            if id < 0 {
                return fail();
            }
            (*ctx).cts_mode = id as c_uint;
        }
        ossl_cipher_generic_set_ctx_params(vctx, params)
    }
}

/// `CIPHER_DEFAULT_GETTABLE_CTX_PARAMS_*` with the `cts_mode` row — `cipher_aes_cts.inc:24-26`.
static CTS_GETTABLE_CTX_PARAMS: [OsslParam; 8] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_uint(OSSL_CIPHER_PARAM_PADDING),
    param_uint(OSSL_CIPHER_PARAM_NUM),
    param_octet_string(OSSL_CIPHER_PARAM_IV),
    param_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV),
    param_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE),
    END,
];

/// `aes_cbc_cts_gettable_ctx_params` / `camellia_cbc_cts_gettable_ctx_params`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn cts_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CTS_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `CIPHER_DEFAULT_SETTABLE_CTX_PARAMS_*` with the `cts_mode` row — `cipher_aes_cts.inc:63-65`.
static CTS_SETTABLE_CTX_PARAMS: [OsslParam; 4] = [
    param_uint(OSSL_CIPHER_PARAM_PADDING),
    param_uint(OSSL_CIPHER_PARAM_NUM),
    param_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE),
    END,
];

/// `aes_cbc_cts_settable_ctx_params` / `camellia_cbc_cts_settable_ctx_params`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn cts_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CTS_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `IMPLEMENT_cts_cipher` — `cipher_cts.h:13-46`. The table has fourteen entries and, unlike
/// `IMPLEMENT_generic_cipher`'s, publishes **no** `skey` init pair; it does publish the one-shot
/// `CIPHER`, which is what makes the EVP layer's provider arm hand this engine the whole call.
///
/// The output is `pub(crate)` items and a `'static` table — **no exported symbol** — so the ban
/// on `macro_rules!`-generated exports is not engaged (the note above `cipher_row!` has the
/// reasoning). One direct invocation per row, so `prototype_court.py`'s macro plane can read
/// every `fn $newctx(`.
macro_rules! cts_row {
    ($newctx:ident, $getparams:ident, $table:ident, $ctx:ty, $hw:path, $kbits:expr,
     $freectx:path, $dupctx:path, $file:expr) => {
        unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            // The context block, allocated through the crate's allocator seam and owned by `ctx`
            // until it is handed to the caller below.
            let Some(ctx) = OwnedCtx::<$ctx>::new() else {
                return ptr::null_mut();
            };
            // SAFETY: `ctx` is a fresh zeroed context of this row's type.
            unsafe {
                ossl_cipher_generic_initkey(
                    ctx.as_ptr().cast(),
                    $kbits,
                    128,
                    128,
                    EVP_CIPH_CBC_MODE,
                    PROV_CIPHER_FLAG_CTS,
                    ptr::addr_of!($hw),
                    provctx,
                );
            }
            ctx.into_raw().cast()
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe {
                ossl_cipher_generic_get_params(
                    params,
                    EVP_CIPH_CBC_MODE,
                    PROV_CIPHER_FLAG_CTS,
                    $kbits,
                    128,
                    128,
                )
            }
        }

        pub(crate) static $table: [OsslDispatch; 15] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: $freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: $dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: cts_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: cts_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: ossl_cipher_cbc_cts_block_update as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: ossl_cipher_cbc_cts_block_final as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
                function: ossl_cipher_generic_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: cts_get_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: cts_set_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: cts_gettable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: cts_settable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

cts_row!(
    aes128cbc_cts_newctx,
    aes128cbc_cts_get_params,
    AES128CBCCTS_FUNCTIONS,
    ProvAesCtx,
    AES_CBC_HW,
    128,
    aes_freectx,
    aes_dupctx,
    FILE_AES
);
cts_row!(
    aes192cbc_cts_newctx,
    aes192cbc_cts_get_params,
    AES192CBCCTS_FUNCTIONS,
    ProvAesCtx,
    AES_CBC_HW,
    192,
    aes_freectx,
    aes_dupctx,
    FILE_AES
);
cts_row!(
    aes256cbc_cts_newctx,
    aes256cbc_cts_get_params,
    AES256CBCCTS_FUNCTIONS,
    ProvAesCtx,
    AES_CBC_HW,
    256,
    aes_freectx,
    aes_dupctx,
    FILE_AES
);
cts_row!(
    camellia128cbc_cts_newctx,
    camellia128cbc_cts_get_params,
    CAMELLIA128CBCCTS_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CBC_HW,
    128,
    camellia_freectx,
    camellia_dupctx,
    FILE_CAMELLIA
);
cts_row!(
    camellia192cbc_cts_newctx,
    camellia192cbc_cts_get_params,
    CAMELLIA192CBCCTS_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CBC_HW,
    192,
    camellia_freectx,
    camellia_dupctx,
    FILE_CAMELLIA
);
cts_row!(
    camellia256cbc_cts_newctx,
    camellia256cbc_cts_get_params,
    CAMELLIA256CBCCTS_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CBC_HW,
    256,
    camellia_freectx,
    camellia_dupctx,
    FILE_CAMELLIA
);

// ---------------------------------------------------------------------------------------------
// `cipher_aes_xts.c` — the IEEE 1619 AES-XTS rows
// ---------------------------------------------------------------------------------------------
//
// XTS is defined over a **data unit**, not over a block stream, so the row declares a stream
// block size of one byte (`AES_XTS_BLOCK_BITS`) and drives `CRYPTO_xts128_encrypt` directly from
// its own `cipher`. The data cipher's direction is chosen at key time: `block1` is the encrypt
// function for encryption and the **decrypt** function for decryption, while `block2` (the tweak
// cipher) is always the encrypt function (D227).

/// `AES_XTS_FLAGS` — `cipher_aes_xts.c:23`.
const AES_XTS_FLAGS: u64 = PROV_CIPHER_FLAG_CUSTOM_IV;
/// `AES_XTS_IV_BITS` — `cipher_aes_xts.c:24`.
const AES_XTS_IV_BITS: usize = 128;
/// `AES_XTS_BLOCK_BITS` — `cipher_aes_xts.c:25`.
const AES_XTS_BLOCK_BITS: usize = 8;
/// `XTS_MAX_BLOCKS_PER_DATA_UNIT` — `cipher_aes_xts.c:201` (one million blocks).
const XTS_MAX_BLOCKS_PER_DATA_UNIT: usize = 1 << 20;
/// `EVP_CIPH_XTS_MODE` — `include/openssl/evp.h:318`.
const EVP_CIPH_XTS_MODE: c_uint = 0x10001;
/// `ossl_aes_xts_allow_insecure_decrypt` — `cipher_fips.c:?` is **0** outside the FIPS module, so
/// the duplicated-key check is applied to encryption **and** decryption.
const AES_XTS_ALLOW_INSECURE_DECRYPT: c_int = 0;

/// `OSSL_xts_stream_fn` — `cipher_aes_xts.h:20-23`, through `PROV_CIPHER_FUNC`'s
/// `typedef type(*OSSL_##name##_fn) args`.
pub(crate) type OsslXtsStreamFn = unsafe extern "C" fn(
    *const c_uchar,
    *mut c_uchar,
    usize,
    *const AesKey,
    *const AesKey,
    *const c_uchar,
);

/// `PROV_AES_XTS_CTX` — `cipher_aes_xts.h:33-58`, without the s390x members of the platform union
/// (that arm is not compiled in this profile).
///
/// `stream` is the assembly data-unit entry point the hw selects when the CPU reports AES-NI. The
/// crate declines that path for the reason D209 records for AES generally — the assembly is a
/// different code path to the same bytes — so `cipher_hw_aes_xts_generic_initkey` leaves it NULL
/// and `aes_xts_cipher` takes the `CRYPTO_xts128_encrypt` branch the authority takes on a machine
/// without the extension. The member is still transcribed: it is eight bytes of a 736-byte
/// allocation request, and `cipher_hw_aes_xts_copyctx` copies it.
#[repr(C)]
pub(crate) struct ProvAesXtsCtx {
    /// `PROV_CIPHER_CTX base`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; AES_KEY ks; } ks1` — the data-unit schedule.
    pub ks1: AesKeyUnion,
    /// `union { OSSL_UNION_ALIGN; AES_KEY ks; } ks2` — the tweak schedule.
    pub ks2: AesKeyUnion,
    /// `XTS128_CONTEXT xts` — the caller-populated four-field context.
    pub xts: XtsCtx,
    /// `OSSL_xts_stream_fn stream` — NULL here; see the struct's doc comment.
    #[allow(dead_code)] // size-only member: see the struct's doc comment
    pub stream: Option<OsslXtsStreamFn>,
    /// `union { int dummy; /* the s390x arm is not compiled here */ } plat`.
    #[allow(dead_code)] // size-only member, as in `ProvAesCtx`
    pub plat: c_int,
}

/// `aes_xts_check_keys_differ` — `cipher_aes_xts.c:54-63`.
///
/// # Safety
/// `key` is readable for `2 * bytes`.
unsafe fn aes_xts_check_keys_differ(key: *const c_uchar, bytes: usize, enc: c_int) -> c_int {
    // SAFETY: the caller's contract; `CRYPTO_memcmp` reads both halves.
    unsafe {
        if (AES_XTS_ALLOW_INSECURE_DECRYPT == 0 || enc != 0)
            && CRYPTO_memcmp(key.cast(), key.add(bytes).cast(), bytes) == 0
        {
            return fail_at(&err_sites::PROV_CIPHER_AES_XTS_59);
        }
        1
    }
}

/// `cipher_hw_aes_xts_generic_initkey` — `cipher_aes_xts_hw.c:39-88`, the portable arm. The
/// authority's `XTS_SET_KEY_FN` ignores the schedule setters' return values, and so does this.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract; `ctx` is a `PROV_AES_XTS_CTX`.
unsafe extern "C" fn cipher_hw_aes_xts_generic_initkey(
    ctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `ctx` is a `PROV_AES_XTS_CTX`.
    unsafe {
        let xctx = ctx.cast::<ProvAesXtsCtx>();
        let bytes = keylen / 2;
        let bits = (bytes * 8) as c_int;
        let ks1 = ptr::addr_of_mut!((*xctx).ks1.ks);
        let ks2 = ptr::addr_of_mut!((*xctx).ks2.ks);

        if (*ctx).enc_int() != 0 {
            AES_set_encrypt_key(key, bits, ks1);
            (*xctx).xts.block1 = Some(aes_block_encrypt);
        } else {
            AES_set_decrypt_key(key, bits, ks1);
            (*xctx).xts.block1 = Some(aes_block_decrypt);
        }
        AES_set_encrypt_key(key.add(bytes), bits, ks2);
        (*xctx).xts.block2 = Some(aes_block_encrypt);
        (*xctx).xts.key1 = ks1.cast();
        (*xctx).xts.key2 = ks2.cast();
        1
    }
}

/// `cipher_hw_aes_xts_copyctx` — `cipher_aes_xts_hw.c:90-99`.
///
/// # Safety
/// The `PROV_CIPHER_HW::copyctx` contract; both are `PROV_AES_XTS_CTX`.
unsafe extern "C" fn cipher_hw_aes_xts_copyctx(dst: *mut ProvCipherCtx, src: *const ProvCipherCtx) {
    // SAFETY: the caller's contract; both are `PROV_AES_XTS_CTX`. `ptr::copy` is the defined
    // equivalent of the authority's `*dctx = *sctx`, including a self-copy.
    unsafe {
        ptr::copy(src.cast::<ProvAesXtsCtx>(), dst.cast::<ProvAesXtsCtx>(), 1);
        let d = dst.cast::<ProvAesXtsCtx>();
        (*d).xts.key1 = ptr::addr_of_mut!((*d).ks1.ks).cast();
        (*d).xts.key2 = ptr::addr_of_mut!((*d).ks2.ks).cast();
    }
}

/// `PROV_CIPHER_HW::cipher` is `NULL` for the XTS rows (`cipher_aes_xts_hw.c:322-326`): the row's
/// own `aes_xts_cipher` drives `CRYPTO_xts128_encrypt`. The crate's `ProvCipherHw::cipher` is a
/// plain function pointer rather than an `Option`, so a never-called stub stands in for the
/// authority's `NULL`.
///
/// # Notes
/// Never called.
extern "C" fn cipher_hw_aes_xts_cipher_unused(
    _ctx: *mut ProvCipherCtx,
    _out: *mut c_uchar,
    _in_: *const c_uchar,
    _len: usize,
) -> c_int {
    fail()
}

static AES_XTS_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aes_xts_generic_initkey,
    cipher: cipher_hw_aes_xts_cipher_unused,
    copyctx: Some(cipher_hw_aes_xts_copyctx),
};

/// `AES-*-XTS`'s one settable parameter — `cipher_aes_xts.c:244-247`.
static AES_XTS_SETTABLE_CTX_PARAMS: [OsslParam; 2] = [param_size_t(OSSL_CIPHER_PARAM_KEYLEN), END];

/// `aes_xts_settable_ctx_params` — `cipher_aes_xts.c:249-253`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn aes_xts_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    AES_XTS_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `aes_xts_set_ctx_params` — `cipher_aes_xts.c:255-277`. The key length is a check, not a knob.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_xts_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if ossl_param_is_empty(params) {
            return 1;
        }
        let ctx = vctx.cast::<ProvCipherCtx>();
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() {
            let mut keylen = 0usize;
            if crate::params::OSSL_PARAM_get_size_t(p, &mut keylen) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_XTS_268);
            }
            if keylen != (*ctx).keylen {
                return fail();
            }
        }
        1
    }
}

/// `aes_xts_newctx` — `cipher_aes_xts.c:123-138`.
///
/// # Safety
/// The dispatch contract.
unsafe fn aes_xts_newctx(
    provctx: *mut c_void,
    mode: c_uint,
    flags: u64,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `ctx`
        // until it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvAesXtsCtx>::new() else {
            return ptr::null_mut();
        };
        ossl_cipher_generic_initkey(
            ctx.as_ptr().cast(),
            kbits,
            blkbits,
            ivbits,
            mode,
            flags,
            ptr::addr_of!(AES_XTS_HW),
            ptr::null_mut(),
        );
        let _ = provctx;
        ctx.into_raw().cast()
    }
}

/// `aes_xts_freectx` — `cipher_aes_xts.c:140-146`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_xts_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAesXtsCtx>::from_raw(vctx.cast())) };
}

/// `aes_xts_dupctx` — `cipher_aes_xts.c:148-174`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_xts_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        let in_ = vctx.cast::<ProvAesXtsCtx>();
        let ks1 = ptr::addr_of!((*in_).ks1).cast_mut().cast::<c_void>();
        let ks2 = ptr::addr_of!((*in_).ks2).cast_mut().cast::<c_void>();
        if !(*in_).xts.key1.is_null() && (*in_).xts.key1 != ks1 {
            return ptr::null_mut();
        }
        if !(*in_).xts.key2.is_null() && (*in_).xts.key2 != ks2 {
            return ptr::null_mut();
        }
        let ret = CRYPTO_malloc(core::mem::size_of::<ProvAesXtsCtx>(), FILE_AES_XTS, LINE);
        if ret.is_null() {
            return ptr::null_mut();
        }
        let hw = (*in_).base.hw;
        // The same `Option` guard the three `*_dupctx` rows carry, and unreachable for the same
        // reason: `aes_xts` installs a non-NULL `copyctx` through `ossl_cipher_generic_initkey`.
        if let Some(copyctx) = (*hw).copyctx {
            copyctx(ret.cast(), vctx.cast());
        }
        ret
    }
}

/// `aes_xts_init` — `cipher_aes_xts.c:72-99`.
///
/// # Safety
/// The dispatch contract.
unsafe fn aes_xts_init(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
    enc: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        if is_running() == 0 {
            return fail();
        }
        bits_set(ctx, CTX_ENC, enc != 0);
        if !iv.is_null() && ossl_cipher_generic_initiv(ctx, iv, ivlen) == 0 {
            return fail();
        }
        if !key.is_null() {
            if keylen != (*ctx).keylen {
                return fail_at(&err_sites::PROV_CIPHER_AES_XTS_90);
            }
            if aes_xts_check_keys_differ(key, keylen / 2, enc) == 0 {
                return fail();
            }
            let hw = (*ctx).hw;
            if ((*hw).init)(ctx, key, keylen) == 0 {
                return fail();
            }
        }
        aes_xts_set_ctx_params(vctx, params)
    }
}

/// `aes_xts_einit` — `cipher_aes_xts.c:101-110`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_xts_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { aes_xts_init(vctx, key, keylen, iv, ivlen, params, 1) }
}

/// `aes_xts_dinit` — `cipher_aes_xts.c:112-121`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_xts_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { aes_xts_init(vctx, key, keylen, iv, ivlen, params, 0) }
}

/// `aes_xts_cipher` — `cipher_aes_xts.c:176-214`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_xts_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let xctx = vctx.cast::<ProvAesXtsCtx>();
        let ctx = vctx.cast::<ProvCipherCtx>();
        if is_running() == 0
            || (*xctx).xts.key1.is_null()
            || (*xctx).xts.key2.is_null()
            || bits(ctx) & CTX_IV_SET == 0
            || out.is_null()
            || in_.is_null()
            || inl < GENERIC_BLOCK_SIZE
        {
            return fail();
        }
        // IEEE Std 1619-2018's data-unit limit, which SP 800-38E also mandates.
        if inl > XTS_MAX_BLOCKS_PER_DATA_UNIT * GENERIC_BLOCK_SIZE {
            return fail_at(&err_sites::PROV_CIPHER_AES_XTS_202);
        }
        if CRYPTO_xts128_encrypt(
            ptr::addr_of!((*xctx).xts),
            (*ctx).iv.as_ptr(),
            in_,
            out,
            inl,
            (*ctx).enc_int(),
        ) != 0
        {
            return fail();
        }
        *outl = inl;
        1
    }
}

/// `aes_xts_stream_update` — `cipher_aes_xts.c:216-233`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_xts_stream_update(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHER_AES_XTS_223);
        }
        if aes_xts_cipher(vctx, out, outl, outsize, in_, inl) == 0 {
            // `aes_xts_cipher` itself raises only for the data-unit limit; every other refusal
            // there is a bare `return 0`, and this wrapper is what turns it into an observable
            // error. A short input takes exactly this path: the inner guard returns 0 with no
            // raise and the caller sees `PROV_R_CIPHER_OPERATION_FAILED` at `:228`.
            return fail_at(&err_sites::PROV_CIPHER_AES_XTS_228);
        }
        1
    }
}

/// `aes_xts_stream_final` — `cipher_aes_xts.c:235-242`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_xts_stream_final(
    _vctx: *mut c_void,
    _out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return fail();
        }
        *outl = 0;
        1
    }
}

/// `IMPLEMENT_cipher` — `cipher_aes_xts.c:279-315` and `cipher_sm4_xts.c:243-279`. The table has
/// fourteen entries in both, in the same order; the one-shot `CIPHER` is the row's own, and the
/// block size is one byte, so the EVP layer treats it as a stream.
///
/// **Every row-specific item is a parameter**, because the two families share the macro and almost
/// nothing inside it: their `einit`/`dinit`, their update, final and cipher, their `get_ctx_params`
/// pair and their settable list are all their own, and only the mode, the entry order and the
/// `get_params` shape are common to both. That is what `IMPLEMENT_cipher` is in the authority too.
macro_rules! xts_row {
    ($newctx:ident, $getparams:ident, $table:ident, $kbits:expr, $flags:expr, $blkbits:expr,
     $ivbits:expr, $newctx_impl:path, $einit:path, $dinit:path, $update:path, $final:path,
     $cipher:path, $freectx:path, $dupctx:path, $setctx:path, $settable:path) => {
        unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
            // SAFETY: the dispatch contract.
            unsafe {
                $newctx_impl(
                    provctx,
                    EVP_CIPH_XTS_MODE,
                    $flags,
                    2 * $kbits,
                    $blkbits,
                    $ivbits,
                )
            }
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe {
                ossl_cipher_generic_get_params(
                    params,
                    EVP_CIPH_XTS_MODE,
                    $flags,
                    2 * $kbits,
                    $blkbits,
                    $ivbits,
                )
            }
        }

        pub(crate) static $table: [OsslDispatch; 15] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: $einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: $dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: $update as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: $final as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
                function: $cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: $freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: $dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: ossl_cipher_generic_get_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: ossl_cipher_generic_gettable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: $setctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: $settable as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

xts_row!(
    aes256xts_newctx,
    aes256xts_get_params,
    AES256XTS_FUNCTIONS,
    256,
    AES_XTS_FLAGS,
    AES_XTS_BLOCK_BITS,
    AES_XTS_IV_BITS,
    aes_xts_newctx,
    aes_xts_einit,
    aes_xts_dinit,
    aes_xts_stream_update,
    aes_xts_stream_final,
    aes_xts_cipher,
    aes_xts_freectx,
    aes_xts_dupctx,
    aes_xts_set_ctx_params,
    aes_xts_settable_ctx_params
);
xts_row!(
    aes128xts_newctx,
    aes128xts_get_params,
    AES128XTS_FUNCTIONS,
    128,
    AES_XTS_FLAGS,
    AES_XTS_BLOCK_BITS,
    AES_XTS_IV_BITS,
    aes_xts_newctx,
    aes_xts_einit,
    aes_xts_dinit,
    aes_xts_stream_update,
    aes_xts_stream_final,
    aes_xts_cipher,
    aes_xts_freectx,
    aes_xts_dupctx,
    aes_xts_set_ctx_params,
    aes_xts_settable_ctx_params
);

// ---------------------------------------------------------------------------------------------
// `cipher_sm4_xts.c` / `cipher_sm4_xts_hw.c` — the `SM4-XTS` row
// ---------------------------------------------------------------------------------------------
//
// The AES-XTS shape with two differences that are the whole of the row.
//
// **`SM4-XTS` has two XTS standards and defaults to the GB one.** `cipher_sm4_xts.h:36`'s
// `int xts_standard` is 0 for `GB/T 17964-2021` and 1 for `IEEE Std 1619-2007`, the context is
// `zalloc`'d, and `sm4_xts_cipher` branches on it: 0 calls `ossl_crypto_xts128gb_encrypt`, 1 calls
// `CRYPTO_xts128_encrypt`. So **the default is the GB variant**, which is not the function AES-XTS
// uses at all, and the two doublings are not interchangeable -- `src/modes/xts.rs` records the
// arithmetic difference (GB shifts the big-endian reading right and reduces with `0xe1` at byte 15;
// IEEE shifts the little-endian reading left and reduces with `0x87` at byte 0). The standard is
// selected with `xts_standard`, an `OSSL_PARAM_utf8_string` taking `"GB"` or `"IEEE"`
// case-insensitively.
//
// **The row has its own update, final, cipher, `get_ctx_params` pair and settable list**, so nothing
// here is the generic engine's except `ossl_cipher_generic_get_params` and the two `initiv`-based
// helpers. `sm4_xts_stream_update` is where two of the row's provider reasons live
// (`PROV_R_OUTPUT_BUFFER_TOO_SMALL` before the cipher, `PROV_R_CIPHER_OPERATION_FAILED` after it),
// and `sm4_xts_cipher` is where the other two are (`PROV_R_INVALID_KEY_LENGTH` is in `sm4_xts_init`,
// and `PROV_R_XTS_DATA_UNIT_IS_TOO_LARGE` guards the 2^20-block limit).
//
// Two smaller facts that are easy to lose. `sm4_xts_newctx` passes **NULL** as
// `ossl_cipher_generic_initkey`'s `provctx`, so this row's `ctx->libctx` is NULL and every
// sub-fetch it makes would resolve in the default library context -- which is why D240's
// `provider_context` block classifies it beside the GCM rows rather than with the rows that carry
// their creator's context. And `sm4_xts_dupctx` **refuses** rather than copying when either
// `xts.key1`/`xts.key2` is non-NULL and not the context's own `ks1`/`ks2`, which is an assertion
// about the caller rather than a repair.

/// `SM4_XTS_FLAGS` — `cipher_sm4_xts.c:18`, which is `PROV_CIPHER_FLAG_CUSTOM_IV` and **not** the
/// AEAD pair: XTS is a mode, not an AEAD.
const SM4_XTS_FLAGS: u64 = PROV_CIPHER_FLAG_CUSTOM_IV;
/// `SM4_XTS_IV_BITS` — `cipher_sm4_xts.c:19`.
const SM4_XTS_IV_BITS: usize = 128;
/// `SM4_XTS_BLOCK_BITS` — `cipher_sm4_xts.c:20`. One byte, so the EVP layer treats the row as a
/// stream and `EVP_CipherUpdate` reaches `sm4_xts_cipher` with any length above a block.
const SM4_XTS_BLOCK_BITS: usize = 8;

/// `OSSL_CIPHER_PARAM_XTS_STANDARD` — `util/perl/OpenSSL/paramnames.pm:153` (`"xts_standard"`).
const OSSL_CIPHER_PARAM_XTS_STANDARD: *const c_char = c"xts_standard".as_ptr();

/// The allocation-tracking `file` argument for this row's allocations. `cipher_sm4_xts.c` is a
/// source-tree file, so its `__FILE__` carries the `../../src/openssl-3.6.4/` prefix.
const FILE_SM4_XTS: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_sm4_xts.c".as_ptr();

/// `OSSL_xts_stream_fn` as `cipher_sm4_xts.h:14-17` generates it, through `PROV_CIPHER_FUNC`'s
/// `typedef type(*OSSL_##name##_fn) args`.
///
/// **This is a different type from the AES row's, under the same name.** `cipher_aes_xts.h:20-23`
/// generates `OSSL_xts_stream_fn` with two `const AES_KEY *` parameters and a five-argument tail;
/// `cipher_sm4_xts.h` generates it with two `const SM4_KEY *` and a trailing `const int enc`. The
/// two headers cannot be included in one translation unit, which is why
/// `courts/layout/measure-sm4-xts-ctx.c` is a separate program from `measure-provider-ctxs.c`.
/// Both spellings are NULL in this profile -- the assembly that would install them is declined --
/// and they exist here for the same reason the AES one does: they are eight bytes of the
/// allocation each (D269, D271).
pub(crate) type OsslSm4XtsStreamFn = unsafe extern "C" fn(
    *const c_uchar,
    *mut c_uchar,
    usize,
    *const crate::sm4::Sm4Key,
    *const crate::sm4::Sm4Key,
    *const c_uchar,
    c_int,
);

/// `PROV_SM4_XTS_CTX` — `cipher_sm4_xts.h:19-44`.
///
/// Measured: 192 + 128 + 128 + 4 + 32 + 8 + 8 = **504**, with `ks1` at 192, `ks2` at 320,
/// `xts_standard` at 448, `xts` at 456, `stream_gb` at 488 and `stream` at 496. `SM4_KEY` is 128
/// bytes and already a multiple of eight, so the two `ks` unions need no tail padding and `XTS128_CONTEXT`
/// is eight-aligned after the `int`, which is why `xts` sits at 456 rather than 452 (D269's rule).
#[repr(C)]
pub(crate) struct ProvSm4XtsCtx {
    /// `PROV_CIPHER_CTX base; /* Must be first */`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; SM4_KEY ks; } ks1` — the data-unit schedule.
    pub ks1: crate::sm4::Sm4Key,
    /// `union { OSSL_UNION_ALIGN; SM4_KEY ks; } ks2` — the tweak schedule.
    pub ks2: crate::sm4::Sm4Key,
    /// `int xts_standard` — 0 for GB/T 17964-2021, 1 for IEEE Std 1619-2007, and **0 is the default**.
    pub xts_standard: c_int,
    /// `XTS128_CONTEXT xts` — the caller-populated four-field context.
    pub xts: XtsCtx,
    /// `OSSL_xts_stream_fn stream_gb` — the GB variant's assembly entry point; NULL here.
    #[allow(dead_code)] // size-only member: see the struct's doc comment
    pub stream_gb: Option<OsslSm4XtsStreamFn>,
    /// `OSSL_xts_stream_fn stream` — the IEEE variant's; NULL here. Nothing writes either, and the
    /// authority's own `XTS_SET_KEY_FN` assigns them from locals that are NULL on every arm this
    /// profile compiles.
    #[allow(dead_code)] // size-only member, as above
    pub stream: Option<OsslSm4XtsStreamFn>,
}

/// `cipher_hw_sm4_xts_generic_initkey` — `cipher_sm4_xts_hw.c:33-73`'s portable arm, which is the
/// `XTS_SET_KEY_FN(ossl_sm4_set_key, ossl_sm4_set_key, ossl_sm4_encrypt, ossl_sm4_decrypt, NULL,
/// NULL)` expansion.
///
/// **`ossl_sm4_set_key` is both setters.** SM4 has one key schedule function: the decryption
/// direction is a property of the block function (`ossl_sm4_decrypt` walks the same schedule
/// backwards), so the decrypt arm rebuilds `ks1` with the *same* setter and only swaps `block1`.
/// `xts.key1`/`xts.key2` are pointed at the **unions** here rather than at the schedules, which is
/// what `sm4_xts_dupctx`'s own-key guard compares against.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract; `ctx` is a live `ProvSm4XtsCtx` and `key` is readable for
/// `keylen` bytes.
unsafe extern "C" fn cipher_hw_sm4_xts_generic_initkey(
    ctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `ctx` is a `PROV_SM4_XTS_CTX`.
    unsafe {
        let xctx = ctx.cast::<ProvSm4XtsCtx>();
        let bytes = keylen / 2;
        let ks1: *mut crate::sm4::Sm4Key = ptr::addr_of_mut!((*xctx).ks1);
        let ks2: *mut crate::sm4::Sm4Key = ptr::addr_of_mut!((*xctx).ks2);

        if (*ctx).enc_int() != 0 {
            crate::sm4::ossl_sm4_set_key(key, ks1);
            (*xctx).xts.block1 = Some(sm4_block_encrypt);
        } else {
            crate::sm4::ossl_sm4_set_key(key, ks1);
            (*xctx).xts.block1 = Some(sm4_block_decrypt);
        }
        crate::sm4::ossl_sm4_set_key(key.add(bytes), ks2);
        (*xctx).xts.block2 = Some(sm4_block_encrypt);
        (*xctx).xts.key1 = ks1.cast();
        (*xctx).xts.key2 = ks2.cast();
        (*xctx).stream_gb = None;
        (*xctx).stream = None;
        1
    }
}

/// `cipher_hw_sm4_xts_copyctx` — `cipher_sm4_xts_hw.c:75-84`. `*dctx = *sctx` then the two key
/// pointers are re-pointed at the destination's own schedules.
///
/// # Safety
/// The `PROV_CIPHER_HW::copyctx` contract; both are `ProvSm4XtsCtx`.
unsafe extern "C" fn cipher_hw_sm4_xts_copyctx(dst: *mut ProvCipherCtx, src: *const ProvCipherCtx) {
    // SAFETY: the caller's contract; both are `PROV_SM4_XTS_CTX`. `ptr::copy` is the defined
    // equivalent of the authority's `*dctx = *sctx`, including a self-copy.
    unsafe {
        ptr::copy(src.cast::<ProvSm4XtsCtx>(), dst.cast::<ProvSm4XtsCtx>(), 1);
        let d = dst.cast::<ProvSm4XtsCtx>();
        (*d).xts.key1 = ptr::addr_of_mut!((*d).ks1).cast();
        (*d).xts.key2 = ptr::addr_of_mut!((*d).ks2).cast();
    }
}

/// `static const PROV_CIPHER_HW sm4_generic_xts` — `cipher_sm4_xts_hw.c:86-90`. `cipher` is NULL,
/// as the AES-XTS table's is, so
/// [`cipher_hw_aes_xts_cipher_unused`] stands in for it and its doc comment names both rows.
static SM4_XTS_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_sm4_xts_generic_initkey,
    cipher: cipher_hw_aes_xts_cipher_unused,
    copyctx: Some(cipher_hw_sm4_xts_copyctx),
};

/// `const PROV_CIPHER_HW *ossl_prov_cipher_hw_sm4_xts(size_t keybits)` —
/// `cipher_sm4_xts_hw_x86_64.inc:28-34`. The C table is the answer on both sides of the extension
/// test this profile declines (D266's reason for SM4 generally).
///
fn ossl_prov_cipher_hw_sm4_xts(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(SM4_XTS_HW)
}

#[cfg(test)]
const _: fn(usize) -> *const ProvCipherHw = ossl_prov_cipher_hw_sm4_xts;

/// `sm4_xts_init` — `cipher_sm4_xts.c:36-61`.
///
/// The order is the authority's: `enc` first, then the IV, then the key, then the params. The key
/// length is checked against `ctx->keylen` — which `ossl_cipher_generic_initkey` set to
/// `2 * kbits` — and the refusal is this row's `PROV_R_INVALID_KEY_LENGTH` rather than the generic
/// engine's.
///
/// # Safety
/// The dispatch contract.
unsafe fn sm4_xts_init(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
    enc: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let xctx = vctx.cast::<ProvSm4XtsCtx>();
        let ctx = ptr::addr_of_mut!((*xctx).base);
        if is_running() == 0 {
            return fail();
        }
        bits_set(ctx, CTX_ENC, enc != 0);
        if !iv.is_null() && ossl_cipher_generic_initiv(ctx, iv, ivlen) == 0 {
            return fail();
        }
        if !key.is_null() {
            if keylen != (*ctx).keylen {
                return fail_at(&err_sites::PROV_CIPHER_SM4_XTS_54);
            }
            let hw = (*ctx).hw;
            if ((*hw).init)(ctx, key, keylen) == 0 {
                return fail();
            }
        }
        sm4_xts_set_ctx_params(vctx, params)
    }
}

/// `sm4_xts_einit` — `cipher_sm4_xts.c:63-68`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_xts_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { sm4_xts_init(vctx, key, keylen, iv, ivlen, params, 1) }
}

/// `sm4_xts_dinit` — `cipher_sm4_xts.c:70-75`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_xts_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { sm4_xts_init(vctx, key, keylen, iv, ivlen, params, 0) }
}

/// `sm4_xts_newctx` — `cipher_sm4_xts.c:77-88`.
///
/// **`NULL` is passed as the generic init's `provctx`**, which is the authority's own text and not
/// a transcription slip: `ossl_cipher_generic_initkey(..., ossl_prov_cipher_hw_sm4_xts(kbits), NULL)`.
/// `ossl_cipher_generic_initkey` stores `PROV_LIBCTX_OF(provctx)` on `ctx->libctx` only when that
/// argument is non-NULL, so this row's `libctx` is NULL (D240/D241 classify it accordingly).
///
/// # Safety
/// The dispatch contract.
unsafe fn sm4_xts_newctx(
    _provctx: *mut c_void,
    mode: c_uint,
    flags: u64,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        // The context block, allocated through the crate's allocator seam and owned by `ctx`
        // until it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvSm4XtsCtx>::new() else {
            return ptr::null_mut();
        };
        ossl_cipher_generic_initkey(
            ctx.as_ptr().cast(),
            kbits,
            blkbits,
            ivbits,
            mode,
            flags,
            ossl_prov_cipher_hw_sm4_xts(kbits),
            ptr::null_mut(),
        );
        ctx.into_raw().cast()
    }
}

/// `sm4_xts_freectx` — `cipher_sm4_xts.c:90-96`. Reset then cleared, as every row with a schedule
/// does.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_xts_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvSm4XtsCtx>::from_raw(vctx.cast())) };
}

/// `sm4_xts_dupctx` — `cipher_sm4_xts.c:98-119`.
///
/// **The two guards are assertions, not repairs.** A non-NULL `xts.key1` that is not this context's
/// own `ks1` means the context has been pointed somewhere the row does not own, and the authority
/// answers NULL rather than copying the stale pointer. The `hw->copyctx` call is the `Option`
/// guard D265 introduced.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_xts_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        let in_ = vctx.cast::<ProvSm4XtsCtx>();
        if is_running() == 0 {
            return ptr::null_mut();
        }
        let ks1: *const crate::sm4::Sm4Key = ptr::addr_of!((*in_).ks1);
        let ks2: *const crate::sm4::Sm4Key = ptr::addr_of!((*in_).ks2);
        if !(*in_).xts.key1.is_null() && (*in_).xts.key1.cast_const() != ks1.cast() {
            return ptr::null_mut();
        }
        if !(*in_).xts.key2.is_null() && (*in_).xts.key2.cast_const() != ks2.cast() {
            return ptr::null_mut();
        }
        let ret = CRYPTO_malloc(core::mem::size_of::<ProvSm4XtsCtx>(), FILE_SM4_XTS, LINE);
        if ret.is_null() {
            return ptr::null_mut();
        }
        let hw = (*in_).base.hw;
        if let Some(copyctx) = (*hw).copyctx {
            copyctx(ret.cast(), vctx.cast());
        }
        ret
    }
}

/// `sm4_xts_cipher` — `cipher_sm4_xts.c:121-162`.
///
/// **The default standard is GB.** `xts_standard` is 0 in a fresh context, so the `else` arm -- the
/// GB/T 17964-2021 variant -- is what a caller who never sets the parameter gets, and the IEEE arm
/// is the opt-in. Both arms prefer a non-NULL `stream`/`stream_gb` and fall back to the C
/// construction function; on this profile the pointers are NULL and the fallback is what runs.
///
/// # Safety
/// The dispatch contract; `in`/`out` are readable/writable for `inl` bytes.
unsafe extern "C" fn sm4_xts_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let xctx = vctx.cast::<ProvSm4XtsCtx>();
        let base = ptr::addr_of_mut!((*xctx).base);

        if is_running() == 0
            || (*xctx).xts.key1.is_null()
            || (*xctx).xts.key2.is_null()
            || bits(base) & CTX_IV_SET == 0
            || out.is_null()
            || in_.is_null()
            || inl < crate::sm4::SM4_BLOCK_SIZE
        {
            return 0;
        }
        // IEEE Std 1619-2018's limit, which NIST SP 800-38E mandates and the row enforces.
        if inl > XTS_MAX_BLOCKS_PER_DATA_UNIT * crate::sm4::SM4_BLOCK_SIZE {
            return fail_at(&err_sites::PROV_CIPHER_SM4_XTS_142);
        }
        if (*xctx).xts_standard != 0 {
            if let Some(stream) = (*xctx).stream {
                stream(
                    in_,
                    out,
                    inl,
                    (*xctx).xts.key1.cast_const().cast(),
                    (*xctx).xts.key2.cast_const().cast(),
                    (*base).iv.as_ptr(),
                    (*base).enc_int(),
                );
            } else if (crate::modes::xts::CRYPTO_xts128_encrypt)(
                ptr::addr_of!((*xctx).xts),
                (*base).iv.as_ptr(),
                in_,
                out,
                inl,
                (*base).enc_int(),
            ) != 0
            {
                return 0;
            }
        } else {
            if let Some(stream_gb) = (*xctx).stream_gb {
                stream_gb(
                    in_,
                    out,
                    inl,
                    (*xctx).xts.key1.cast_const().cast(),
                    (*xctx).xts.key2.cast_const().cast(),
                    (*base).iv.as_ptr(),
                    (*base).enc_int(),
                );
            } else if (crate::modes::xts::ossl_crypto_xts128gb_encrypt)(
                ptr::addr_of!((*xctx).xts),
                (*base).iv.as_ptr(),
                in_,
                out,
                inl,
                (*base).enc_int(),
            ) != 0
            {
                return 0;
            }
        }
        *outl = inl;
        1
    }
}

/// `sm4_xts_stream_update` — `cipher_sm4_xts.c:164-181`. The output-size check is the row's own
/// and sits *before* the cipher, so a too-small buffer is `PROV_R_OUTPUT_BUFFER_TOO_SMALL` rather
/// than the generic engine's refusal; a failing cipher is
/// `PROV_R_CIPHER_OPERATION_FAILED`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_xts_stream_update(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHER_SM4_XTS_171);
        }
        if sm4_xts_cipher(vctx, out, outl, outsize, in_, inl) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_SM4_XTS_176);
        }
        1
    }
}

/// `sm4_xts_stream_final` — `cipher_sm4_xts.c:183-190`. No tail, because XTS's data unit is the
/// whole message and the row's `cipher` has already emitted every byte.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_xts_stream_final(
    _vctx: *mut c_void,
    _out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return 0;
        }
        *outl = 0;
        1
    }
}

/// `sm4_xts_known_settable_ctx_params` — `cipher_sm4_xts.c:192-195`, one utf8 string.
static SM4_XTS_SETTABLE_CTX_PARAMS: [OsslParam; 2] = [
    OsslParam {
        key: OSSL_CIPHER_PARAM_XTS_STANDARD,
        data_type: crate::params::OSSL_PARAM_UTF8_STRING,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: 0,
    },
    OsslParam {
        key: ptr::null(),
        data_type: 0,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: 0,
    },
];

/// `sm4_xts_settable_ctx_params` — `cipher_sm4_xts.c:197-201`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn sm4_xts_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    SM4_XTS_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `sm4_xts_set_ctx_params` — `cipher_sm4_xts.c:203-241`.
///
/// `xts_standard` is a utf8 string compared case-insensitively against `"GB"` and `"IEEE"`; any
/// other spelling raises `PROV_R_FAILED_TO_SET_PARAMETER`, and a non-utf8 parameter type is refused
/// **without** a raise (the `data_type` test returns 0 directly, where the three others raise).
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_xts_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let xctx = vctx.cast::<ProvSm4XtsCtx>();
        if params.is_null() || (*params).key.is_null() {
            return 1;
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_XTS_STANDARD);
        if !p.is_null() {
            if (*p).data_type != crate::params::OSSL_PARAM_UTF8_STRING {
                return 0;
            }
            let mut standard: *const c_char = ptr::null();
            if crate::params::OSSL_PARAM_get_utf8_string_ptr(p, &mut standard) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_SM4_XTS_227);
            }
            if crate::runtime::str::OPENSSL_strcasecmp(standard, c"GB".as_ptr()) == 0 {
                (*xctx).xts_standard = 0;
            } else if crate::runtime::str::OPENSSL_strcasecmp(standard, c"IEEE".as_ptr()) == 0 {
                (*xctx).xts_standard = 1;
            } else {
                return fail_at(&err_sites::PROV_CIPHER_SM4_XTS_235);
            }
        }
        1
    }
}

// `IMPLEMENT_cipher(xts, XTS, 128, SM4_XTS_FLAGS)` — `cipher_sm4_xts.c:280-281`, one invocation
// whose `kbits` is doubled by the macro into a 256-bit key.
xts_row!(
    sm4128xts_newctx,
    sm4128xts_get_params,
    SM4128XTS_FUNCTIONS,
    128,
    SM4_XTS_FLAGS,
    SM4_XTS_BLOCK_BITS,
    SM4_XTS_IV_BITS,
    sm4_xts_newctx,
    sm4_xts_einit,
    sm4_xts_dinit,
    sm4_xts_stream_update,
    sm4_xts_stream_final,
    sm4_xts_cipher,
    sm4_xts_freectx,
    sm4_xts_dupctx,
    sm4_xts_set_ctx_params,
    sm4_xts_settable_ctx_params
);

// ---------------------------------------------------------------------------------------------
// `cipher_aes_ocb.c` / `cipher_aes_ocb_hw.c` — the three AES-OCB rows
// ---------------------------------------------------------------------------------------------

// OCB is a self-contained engine over the landed `crypto/modes/ocb128.c` (D229): it buffers both
// the data and the AAD one block at a time, sets the IV lazily on the first data or AAD call, and
// ends by emitting or verifying the tag. The row publishes a one-shot `CIPHER` (`aes_ocb_cipher`),
// so `EVP_CipherUpdate` with a NULL input reaches the same `final`; and because the AAD arm is
// selected by `out == NULL`, the provider's update function is where both are observable.

/// `AES_OCB_FLAGS` — `cipher_aes_ocb.c:23`, which is `AEAD_FLAGS` (`ciphercommon_aead.h:17`).
const AES_OCB_FLAGS: u64 = PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_CUSTOM_IV;
/// `OCB_DEFAULT_TAG_LEN` — `cipher_aes_ocb.c:25`.
const OCB_DEFAULT_TAG_LEN: usize = 16;
/// `OCB_DEFAULT_IV_LEN` — `cipher_aes_ocb.c:26`.
const OCB_DEFAULT_IV_LEN: usize = 12;
/// `OCB_MIN_IV_LEN` — `cipher_aes_ocb.c:27`.
const OCB_MIN_IV_LEN: usize = 1;
/// `OCB_MAX_IV_LEN` — `cipher_aes_ocb.c:28`.
const OCB_MAX_IV_LEN: usize = 15;
/// `OCB_MAX_TAG_LEN` — `cipher_aes_ocb.h:14`.
const OCB_MAX_TAG_LEN: usize = 16;
/// `OCB_MAX_DATA_LEN` — `cipher_aes_ocb.h:15`.
const OCB_MAX_DATA_LEN: usize = 16;
/// `OCB_MAX_AAD_LEN` — `cipher_aes_ocb.h:16`.
const OCB_MAX_AAD_LEN: usize = 16;
/// `EVP_CIPH_OCB_MODE` — `include/openssl/evp.h:320`.
const EVP_CIPH_OCB_MODE: c_uint = 0x10003;
/// The OCB rows' `blkbits` — `cipher_aes_ocb.c:579-581`, the third `IMPLEMENT_cipher` argument.
const AES_OCB_BLOCK_BITS: usize = 128;

/// `IV_STATE_UNINITIALISED` — `prov/ciphercommon.h:25`.
const IV_STATE_UNINITIALISED: c_uint = 0;
/// `IV_STATE_BUFFERED` — `prov/ciphercommon.h:26`.
const IV_STATE_BUFFERED: c_uint = 1;
/// `IV_STATE_COPIED` — `prov/ciphercommon.h:27`.
const IV_STATE_COPIED: c_uint = 2;
/// `IV_STATE_FINISHED` — `prov/ciphercommon.h:28`.
const IV_STATE_FINISHED: c_uint = 3;

/// `OSSL_CIPHER_PARAM_AEAD_TAG` — `core_names.h:179` (`"tag"`).
const OSSL_CIPHER_PARAM_AEAD_TAG: *const c_char = c"tag".as_ptr();
/// `OSSL_CIPHER_PARAM_AEAD_TAGLEN` — `core_names.h:180` (`"taglen"`).
const OSSL_CIPHER_PARAM_AEAD_TAGLEN: *const c_char = c"taglen".as_ptr();

/// `PROV_AES_OCB_CTX` — `cipher_aes_ocb.h:18-37`, without the s390x members of the platform union
/// (that arm is not compiled in this profile). `key_set` is the `unsigned int : 1` bitfield, which
/// occupies a whole `unsigned int` allocation unit after the named `iv_state`.
#[repr(C)]
pub(crate) struct ProvAesOcbCtx {
    /// `PROV_CIPHER_CTX base`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; AES_KEY ks; } ksenc` — the encryption/AAD schedule.
    pub ksenc: AesKeyUnion,
    /// `union { OSSL_UNION_ALIGN; AES_KEY ks; } ksdec` — the decryption schedule.
    pub ksdec: AesKeyUnion,
    /// `OCB128_CONTEXT ocb`.
    pub ocb: OcbCtx,
    /// `unsigned int iv_state` — one of `IV_STATE_*`.
    pub iv_state: c_uint,
    /// `unsigned int key_set : 1`.
    pub key_set: c_uint,
    /// `size_t taglen`.
    pub taglen: usize,
    /// `size_t data_buf_len`.
    pub data_buf_len: usize,
    /// `size_t aad_buf_len`.
    pub aad_buf_len: usize,
    /// `unsigned char tag[OCB_MAX_TAG_LEN]`.
    pub tag: [c_uchar; OCB_MAX_TAG_LEN],
    /// `unsigned char data_buf[OCB_MAX_DATA_LEN]`.
    pub data_buf: [c_uchar; OCB_MAX_DATA_LEN],
    /// `unsigned char aad_buf[OCB_MAX_AAD_LEN]`.
    pub aad_buf: [c_uchar; OCB_MAX_AAD_LEN],
}

/// `OSSL_ocb_cipher_fn` — `cipher_aes_ocb.c:30`'s `PROV_CIPHER_FUNC(int, ocb_cipher, ...)`.
type OcbCipherFn = unsafe fn(*mut ProvAesOcbCtx, *const c_uchar, *mut c_uchar, usize) -> c_int;

/// `aes_generic_ocb_setiv` — `cipher_aes_ocb.c:48-53`.
///
/// # Safety
/// The `PROV_AES_OCB_CTX` contract; `iv` is readable for `ivlen` bytes.
unsafe fn aes_generic_ocb_setiv(
    ctx: *mut ProvAesOcbCtx,
    iv: *const c_uchar,
    ivlen: usize,
    taglen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        c_int::from(CRYPTO_ocb128_setiv(ptr::addr_of_mut!((*ctx).ocb), iv, ivlen, taglen) == 1)
    }
}

/// `aes_generic_ocb_setaad` — `cipher_aes_ocb.c:55-60`.
///
/// # Safety
/// `aad` is readable for `alen` bytes.
unsafe fn aes_generic_ocb_setaad(
    ctx: *mut ProvAesOcbCtx,
    aad: *const c_uchar,
    alen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { c_int::from(CRYPTO_ocb128_aad(ptr::addr_of_mut!((*ctx).ocb), aad, alen) == 1) }
}

/// `aes_generic_ocb_gettag` — `cipher_aes_ocb.c:62-66`.
///
/// # Safety
/// `tag` is writable for `tlen` bytes.
unsafe fn aes_generic_ocb_gettag(ctx: *mut ProvAesOcbCtx, tag: *mut c_uchar, tlen: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { c_int::from(CRYPTO_ocb128_tag(ptr::addr_of_mut!((*ctx).ocb), tag, tlen) > 0) }
}

/// `aes_generic_ocb_final` — `cipher_aes_ocb.c:68-71`. The answer is the *negation* of
/// `CRYPTO_ocb128_finish`'s: the provider wants true when the tag verifies.
///
/// # Safety
/// The `PROV_AES_OCB_CTX` contract.
unsafe fn aes_generic_ocb_final(ctx: *mut ProvAesOcbCtx) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        c_int::from(
            CRYPTO_ocb128_finish(
                ptr::addr_of_mut!((*ctx).ocb),
                ptr::addr_of!((*ctx).tag).cast(),
                (*ctx).taglen,
            ) == 0,
        )
    }
}

/// `aes_generic_ocb_cipher` — `cipher_aes_ocb.c:78-90`.
///
/// # Safety
/// `in_` readable and `out` writable for `len` bytes.
unsafe fn aes_generic_ocb_cipher(
    ctx: *mut ProvAesOcbCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if (*ctx).base.enc_int() != 0 {
            if CRYPTO_ocb128_encrypt(ptr::addr_of_mut!((*ctx).ocb), in_, out, len) == 0 {
                return 0;
            }
        } else if CRYPTO_ocb128_decrypt(ptr::addr_of_mut!((*ctx).ocb), in_, out, len) == 0 {
            return 0;
        }
        1
    }
}

/// `aes_generic_ocb_copy_ctx` — `cipher_aes_ocb.c:92-97`.
///
/// # Safety
/// `dst`/`src` are live `PROV_AES_OCB_CTX`es; the copy points `dst`'s OCB context at `dst`'s own
/// schedules.
unsafe fn aes_generic_ocb_copy_ctx(dst: *mut ProvAesOcbCtx, src: *mut ProvAesOcbCtx) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        CRYPTO_ocb128_copy_ctx(
            ptr::addr_of_mut!((*dst).ocb),
            ptr::addr_of_mut!((*src).ocb),
            ptr::addr_of_mut!((*dst).ksenc).cast(),
            ptr::addr_of_mut!((*dst).ksdec).cast(),
        )
    }
}

/// `cipher_hw_aes_ocb_generic_initkey` — `cipher_aes_ocb_hw.c:30-58`, the portable arm. The
/// authority's `OCB_SET_KEY_FN` macro cleans up the OCB context first, sets **both** schedules
/// (decryption needs both, because AAD uses encryption), and leaves `key_set` set.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract; `ctx` is a `PROV_AES_OCB_CTX` and `key` is readable for
/// `keylen` bytes.
unsafe extern "C" fn cipher_hw_aes_ocb_generic_initkey(
    vctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `vctx` is a `PROV_AES_OCB_CTX`.
    unsafe {
        let ctx = vctx.cast::<ProvAesOcbCtx>();
        let bits = (keylen * 8) as c_int;
        let ksenc = ptr::addr_of_mut!((*ctx).ksenc.ks);
        let ksdec = ptr::addr_of_mut!((*ctx).ksdec.ks);

        CRYPTO_ocb128_cleanup(ptr::addr_of_mut!((*ctx).ocb));
        AES_set_encrypt_key(key, bits, ksenc);
        AES_set_decrypt_key(key, bits, ksdec);
        if CRYPTO_ocb128_init(
            ptr::addr_of_mut!((*ctx).ocb),
            ksenc.cast(),
            ksdec.cast(),
            aes_block_encrypt,
            aes_block_decrypt,
            None,
        ) == 0
        {
            return 0;
        }
        (*ctx).key_set = 1;
        1
    }
}

/// `PROV_CIPHER_HW::cipher` is `NULL` for the OCB rows (`cipher_aes_ocb_hw.c:196-199`), because
/// the row's own `aes_generic_ocb_cipher` drives the mode. The crate's `ProvCipherHw::cipher` is
/// a plain function pointer rather than an `Option`, so a never-called stub stands in for the
/// authority's `NULL`.
///
/// # Notes
/// Never called.
extern "C" fn cipher_hw_aes_ocb_cipher_unused(
    _ctx: *mut ProvCipherCtx,
    _out: *mut c_uchar,
    _in_: *const c_uchar,
    _len: usize,
) -> c_int {
    fail()
}

static AES_OCB_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aes_ocb_generic_initkey,
    cipher: cipher_hw_aes_ocb_cipher_unused,
    copyctx: Some(cipher_hw_aes_ocb_copyctx_unused),
};

/// `aes_ocb_dupctx` does the copy itself, through `aes_generic_ocb_copy_ctx`
/// (`cipher_aes_ocb.c:332-349`), so the hw table has no `copyctx` to offer. The never-called stub
/// stands in for the authority's `NULL` field.
///
/// Reachability: `AES_OCB_FUNCTIONS` registers `aes_ocb_dupctx` for
/// `OSSL_FUNC_CIPHER_DUPCTX` (`src/provider/cipher.rs`, the `aes_ocb_functions!` dispatch table),
/// so the OCB row never enters `aes_dupctx`/`camellia_dupctx`/`tdes_dupctx` or the XTS/SM4/ARIA
/// duplicate bodies, which are the only readers of `ProvCipherHw::copyctx`. The stub body is
/// therefore empty and performs no copy at all (in particular, no `copy_nonoverlapping`).
///
/// # Notes
/// Never called.
extern "C" fn cipher_hw_aes_ocb_copyctx_unused(
    _dst: *mut ProvCipherCtx,
    _src: *const ProvCipherCtx,
) {
}

/// `aes_ocb_init` — `cipher_aes_ocb.c:102-137`.
///
/// # Safety
/// The dispatch contract; `vctx` is a `PROV_AES_OCB_CTX`.
unsafe fn aes_ocb_init(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
    enc: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesOcbCtx>();

        if is_running() == 0 {
            return fail();
        }

        (*ctx).aad_buf_len = 0;
        (*ctx).data_buf_len = 0;
        bits_set(ptr::addr_of_mut!((*ctx).base), CTX_ENC, enc != 0);

        if !iv.is_null() {
            if ivlen != (*ctx).base.ivlen {
                /* IV len must be 1 to 15 */
                if !(OCB_MIN_IV_LEN..=OCB_MAX_IV_LEN).contains(&ivlen) {
                    return fail_at(&err_sites::PROV_CIPHER_AES_OCB_119);
                }
                (*ctx).base.ivlen = ivlen;
            }
            if ossl_cipher_generic_initiv(ptr::addr_of_mut!((*ctx).base), iv, ivlen) == 0 {
                return fail();
            }
            (*ctx).iv_state = IV_STATE_BUFFERED;
        }
        if !key.is_null() {
            if keylen != (*ctx).base.keylen {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_130);
            }
            let hw = (*ctx).base.hw;
            if ((*hw).init)(ptr::addr_of_mut!((*ctx).base), key, keylen) == 0 {
                return fail();
            }
        }
        aes_ocb_set_ctx_params(vctx, params)
    }
}

/// `aes_ocb_einit` — `cipher_aes_ocb.c:139-144`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ocb_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { aes_ocb_init(vctx, key, keylen, iv, ivlen, params, 1) }
}

/// `aes_ocb_dinit` — `cipher_aes_ocb.c:146-151`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ocb_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { aes_ocb_init(vctx, key, keylen, iv, ivlen, params, 0) }
}

/// `aes_ocb_block_update_internal` — `cipher_aes_ocb.c:157-206`. Because of the way OCB works,
/// the AAD and the data are buffered identically; only the last block can be partial.
///
/// # Safety
/// Every pointer follows the caller's contract; `ciph` is one of the two local wrappers.
#[allow(clippy::too_many_arguments)]
unsafe fn aes_ocb_block_update_internal(
    ctx: *mut ProvAesOcbCtx,
    buf: *mut c_uchar,
    bufsz: *mut usize,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
    ciph: OcbCipherFn,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut outlint = 0usize;
        let mut out = out;
        let mut in_ = in_;
        let mut inl = inl;

        let nextblocks = if *bufsz != 0 {
            ossl_cipher_fillblock(buf, bufsz, AES_BLOCK_SIZE, &mut in_, &mut inl)
        } else {
            inl & !(AES_BLOCK_SIZE - 1)
        };

        if *bufsz == AES_BLOCK_SIZE {
            if outsize < AES_BLOCK_SIZE {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_173);
            }
            if ciph(ctx, buf, out, AES_BLOCK_SIZE) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_177);
            }
            *bufsz = 0;
            outlint = AES_BLOCK_SIZE;
            if !out.is_null() {
                out = out.add(AES_BLOCK_SIZE);
            }
        }
        if nextblocks > 0 {
            outlint += nextblocks;
            if outsize < outlint {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_188);
            }
            if ciph(ctx, in_, out, nextblocks) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_192);
            }
            in_ = in_.add(nextblocks);
            inl -= nextblocks;
        }
        if inl != 0 && ossl_cipher_trailingdata(buf, bufsz, AES_BLOCK_SIZE, &mut in_, &mut inl) == 0
        {
            /* PROVerr already called */
            return fail();
        }

        *outl = outlint;
        c_int::from(inl == 0)
    }
}

/// `cipher_updateaad` — `cipher_aes_ocb.c:209-213`, a wrapper with the same signature as `cipher`.
///
/// # Safety
/// `in_` is readable for `len` bytes; `out` is ignored.
unsafe fn cipher_updateaad(
    ctx: *mut ProvAesOcbCtx,
    in_: *const c_uchar,
    _out: *mut c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { aes_generic_ocb_setaad(ctx, in_, len) }
}

/// `update_iv` — `cipher_aes_ocb.c:215-227`. The buffered IV is pushed into the OCB context once,
/// on the first data or AAD call, and a used or never-armed IV is a refusal.
///
/// # Safety
/// The `PROV_AES_OCB_CTX` contract.
unsafe fn update_iv(ctx: *mut ProvAesOcbCtx) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if (*ctx).iv_state == IV_STATE_FINISHED || (*ctx).iv_state == IV_STATE_UNINITIALISED {
            return 0;
        }
        if (*ctx).iv_state == IV_STATE_BUFFERED {
            if aes_generic_ocb_setiv(
                ctx,
                (*ctx).base.iv.as_ptr(),
                (*ctx).base.ivlen,
                (*ctx).taglen,
            ) == 0
            {
                return 0;
            }
            (*ctx).iv_state = IV_STATE_COPIED;
        }
        1
    }
}

/// `aes_ocb_block_update` — `cipher_aes_ocb.c:229-258`.
///
/// # Safety
/// The dispatch contract; a NULL `out` selects the AAD arm.
unsafe extern "C" fn aes_ocb_block_update(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesOcbCtx>();

        if (*ctx).key_set == 0 || update_iv(ctx) == 0 {
            return fail();
        }

        if inl == 0 {
            *outl = 0;
            return 1;
        }

        /* Are we dealing with AAD or normal data here? */
        let (buf, buflen, fn_) = if out.is_null() {
            (
                ptr::addr_of_mut!((*ctx).aad_buf).cast::<c_uchar>(),
                ptr::addr_of_mut!((*ctx).aad_buf_len),
                cipher_updateaad as OcbCipherFn,
            )
        } else {
            (
                ptr::addr_of_mut!((*ctx).data_buf).cast::<c_uchar>(),
                ptr::addr_of_mut!((*ctx).data_buf_len),
                aes_generic_ocb_cipher as OcbCipherFn,
            )
        };
        aes_ocb_block_update_internal(ctx, buf, buflen, out, outl, outsize, in_, inl, fn_)
    }
}

/// `aes_ocb_block_final` — `cipher_aes_ocb.c:260-302`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ocb_block_final(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesOcbCtx>();

        if is_running() == 0 {
            return fail();
        }

        /* If no block_update has run then the iv still needs to be set */
        if (*ctx).key_set == 0 || update_iv(ctx) == 0 {
            return fail();
        }

        *outl = 0;
        if (*ctx).data_buf_len > 0 {
            if aes_generic_ocb_cipher(ctx, (*ctx).data_buf.as_ptr(), out, (*ctx).data_buf_len) == 0
            {
                return fail();
            }
            *outl = (*ctx).data_buf_len;
            (*ctx).data_buf_len = 0;
        }
        if (*ctx).aad_buf_len > 0 {
            if aes_generic_ocb_setaad(ctx, (*ctx).aad_buf.as_ptr(), (*ctx).aad_buf_len) == 0 {
                return fail();
            }
            (*ctx).aad_buf_len = 0;
        }
        if (*ctx).base.enc_int() != 0 {
            /* If encrypting then just get the tag */
            if aes_generic_ocb_gettag(ctx, (*ctx).tag.as_mut_ptr(), (*ctx).taglen) == 0 {
                return fail();
            }
        } else {
            /* If decrypting then verify */
            if (*ctx).taglen == 0 {
                return fail();
            }
            if aes_generic_ocb_final(ctx) == 0 {
                return fail();
            }
        }
        /* Don't reuse the IV */
        (*ctx).iv_state = IV_STATE_FINISHED;
        1
    }
}

/// `aes_ocb_newctx` — `cipher_aes_ocb.c:304-319`.
///
/// # Safety
/// The dispatch contract.
unsafe fn aes_ocb_newctx(
    provctx: *mut c_void,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
    mode: c_uint,
    flags: u64,
) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        // The context block, allocated through the crate's allocator seam and owned by `ctx`
        // until it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvAesOcbCtx>::new() else {
            return ptr::null_mut();
        };
        ossl_cipher_generic_initkey(
            ctx.as_ptr().cast(),
            kbits,
            blkbits,
            ivbits,
            mode,
            flags,
            ptr::addr_of!(AES_OCB_HW),
            ptr::null_mut(),
        );
        (*ctx.as_ptr()).taglen = OCB_DEFAULT_TAG_LEN;
        let _ = provctx;
        ctx.into_raw().cast()
    }
}

/// `aes_ocb_freectx` — `cipher_aes_ocb.c:321-330`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ocb_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAesOcbCtx>::from_raw(vctx.cast())) };
}

/// `aes_ocb_dupctx` — `cipher_aes_ocb.c:332-349`. The shallow copy is repaired by
/// `aes_generic_ocb_copy_ctx`, which re-points the copy's OCB context at the copy's own
/// schedules and duplicates the L-table.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ocb_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        let in_ = vctx.cast::<ProvAesOcbCtx>();
        // The copy, allocated through the crate's allocator seam; if the shallow copy cannot be
        // repaired it is released through the owner's `Drop` (the authority's plain `CRYPTO_free`).
        let Some(ret) = OwnedRaw::<ProvAesOcbCtx>::adopt(
            CRYPTO_malloc(core::mem::size_of::<ProvAesOcbCtx>(), FILE_AES_OCB, LINE).cast(),
        ) else {
            return ptr::null_mut();
        };
        // `*ret = *in` is the authority's whole-context assignment; `ptr::copy` is the defined
        // Rust equivalent, and the copy is a fresh `CRYPTO_malloc` block distinct from `in_`.
        ptr::copy(in_, ret.as_ptr(), 1);
        if aes_generic_ocb_copy_ctx(ret.as_ptr(), in_) == 0 {
            return ptr::null_mut();
        }
        ret.into_raw().cast()
    }
}

/// `aes_ocb_set_ctx_params` — `cipher_aes_ocb.c:351-413`. The tag, the IV length and the key
/// length are the three keys; the IV-length arm resets `iv_state` when the length moves, so the
/// next update refuses until a new IV is supplied.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ocb_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesOcbCtx>();

        if ossl_param_is_empty(params) {
            return 1;
        }

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_363);
            }
            if (*p).data.is_null() {
                /* Tag len must be 0 to 16 */
                if (*p).data_size > OCB_MAX_TAG_LEN {
                    return fail_at(&err_sites::PROV_CIPHER_AES_OCB_369);
                }
                (*ctx).taglen = (*p).data_size;
            } else {
                if (*ctx).base.enc_int() != 0 {
                    return fail_at(&err_sites::PROV_CIPHER_AES_OCB_375);
                }
                if (*p).data_size != (*ctx).taglen {
                    return fail_at(&err_sites::PROV_CIPHER_AES_OCB_379);
                }
                ptr::copy_nonoverlapping(
                    (*p).data.cast::<c_uchar>(),
                    (*ctx).tag.as_mut_ptr(),
                    (*p).data_size,
                );
            }
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() {
            let mut sz = 0usize;
            if crate::params::OSSL_PARAM_get_size_t(p, &mut sz) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_388);
            }
            /* IV len must be 1 to 15 */
            if !(OCB_MIN_IV_LEN..=OCB_MAX_IV_LEN).contains(&sz) {
                return fail();
            }
            if (*ctx).base.ivlen != sz {
                (*ctx).base.ivlen = sz;
                (*ctx).iv_state = IV_STATE_UNINITIALISED;
            }
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() {
            let mut keylen = 0usize;
            if crate::params::OSSL_PARAM_get_size_t(p, &mut keylen) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_404);
            }
            if (*ctx).base.keylen != keylen {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_408);
            }
        }
        1
    }
}

/// `aes_ocb_get_ctx_params` — `cipher_aes_ocb.c:415-473`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ocb_get_ctx_params(vctx: *mut c_void, params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesOcbCtx>();

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).base.ivlen) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_OCB_422);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).base.keylen) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_OCB_427);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).taglen) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_OCB_433);
        }

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
        if !p.is_null() {
            if (*ctx).base.ivlen > (*p).data_size {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_441);
            }
            if crate::params::OSSL_PARAM_set_octet_string_or_ptr(
                p,
                (*ctx).base.oiv.as_ptr().cast(),
                (*ctx).base.ivlen,
            ) == 0
            {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_445);
            }
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UPDATED_IV);
        if !p.is_null() {
            if (*ctx).base.ivlen > (*p).data_size {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_452);
            }
            if crate::params::OSSL_PARAM_set_octet_string_or_ptr(
                p,
                (*ctx).base.iv.as_ptr().cast(),
                (*ctx).base.ivlen,
            ) == 0
            {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_456);
            }
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_463);
            }
            if (*ctx).base.enc_int() == 0 || (*p).data_size != (*ctx).taglen {
                return fail_at(&err_sites::PROV_CIPHER_AES_OCB_467);
            }
            ptr::copy_nonoverlapping(
                (*ctx).tag.as_ptr(),
                (*p).data.cast::<c_uchar>(),
                (*ctx).taglen,
            );
        }
        1
    }
}

/// `cipher_ocb_known_gettable_ctx_params` — `cipher_aes_ocb.c:475-483`.
static OCB_GETTABLE_CTX_PARAMS: [OsslParam; 7] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN),
    param_octet_string(OSSL_CIPHER_PARAM_IV),
    param_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    END,
];

/// `cipher_ocb_gettable_ctx_params` — `cipher_aes_ocb.c:484-488`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn cipher_ocb_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    OCB_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `cipher_ocb_known_settable_ctx_params` — `cipher_aes_ocb.c:490-495`.
static OCB_SETTABLE_CTX_PARAMS: [OsslParam; 4] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    END,
];

/// `cipher_ocb_settable_ctx_params` — `cipher_aes_ocb.c:496-500`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn cipher_ocb_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    OCB_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `aes_ocb_cipher` — `cipher_aes_ocb.c:502-539`. A NULL input is `Final`, which generates or
/// checks the tag; otherwise the key and IV are checked before the mode runs.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ocb_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesOcbCtx>();

        if is_running() == 0 {
            return fail();
        }

        /* NULL input indicates Final, which must generate or check the tag. */
        if in_.is_null() {
            return aes_ocb_block_final(vctx, out, outl, outsize);
        }

        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHER_AES_OCB_515);
        }

        if (*ctx).key_set == 0 || update_iv(ctx) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_OCB_528);
        }

        if aes_generic_ocb_cipher(ctx, in_, out, inl) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_OCB_533);
        }

        *outl = inl;
        1
    }
}

/// `IMPLEMENT_cipher` — `cipher_aes_ocb.c:541-578`, the three rows' dispatch tables. Each has
/// fourteen entries; the one-shot `CIPHER` is this row's own `aes_ocb_cipher`.
macro_rules! ocb_row {
    ($newctx:ident, $getparams:ident, $table:ident, $kbits:expr) => {
        unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
            // SAFETY: the dispatch contract.
            unsafe {
                aes_ocb_newctx(
                    provctx,
                    $kbits,
                    AES_OCB_BLOCK_BITS,
                    OCB_DEFAULT_IV_LEN * 8,
                    EVP_CIPH_OCB_MODE,
                    AES_OCB_FLAGS,
                )
            }
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe {
                ossl_cipher_generic_get_params(
                    params,
                    EVP_CIPH_OCB_MODE,
                    AES_OCB_FLAGS,
                    $kbits,
                    AES_OCB_BLOCK_BITS,
                    OCB_DEFAULT_IV_LEN * 8,
                )
            }
        }

        pub(crate) static $table: [OsslDispatch; 15] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: aes_ocb_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: aes_ocb_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: aes_ocb_block_update as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: aes_ocb_block_final as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
                function: aes_ocb_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: aes_ocb_freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: aes_ocb_dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: aes_ocb_get_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: aes_ocb_set_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: cipher_ocb_gettable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: cipher_ocb_settable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

ocb_row!(
    aes256ocb_newctx,
    aes256ocb_get_params,
    AES256OCB_FUNCTIONS,
    256
);
ocb_row!(
    aes192ocb_newctx,
    aes192ocb_get_params,
    AES192OCB_FUNCTIONS,
    192
);
ocb_row!(
    aes128ocb_newctx,
    aes128ocb_get_params,
    AES128OCB_FUNCTIONS,
    128
);

// One direct `cipher_row!` per row: no wrapper macro, so `prototype_court.py`'s macro plane
// can read every `fn $newctx(` and substitute the identifier this invocation supplies.
cipher_row!(
    aes256ecb_newctx,
    aes256ecb_get_params,
    AES256ECB_FUNCTIONS,
    ProvAesCtx,
    AES_ECB_HW,
    256,
    128,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes192ecb_newctx,
    aes192ecb_get_params,
    AES192ECB_FUNCTIONS,
    ProvAesCtx,
    AES_ECB_HW,
    192,
    128,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes128ecb_newctx,
    aes128ecb_get_params,
    AES128ECB_FUNCTIONS,
    ProvAesCtx,
    AES_ECB_HW,
    128,
    128,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes256cbc_newctx,
    aes256cbc_get_params,
    AES256CBC_FUNCTIONS,
    ProvAesCtx,
    AES_CBC_HW,
    256,
    128,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes192cbc_newctx,
    aes192cbc_get_params,
    AES192CBC_FUNCTIONS,
    ProvAesCtx,
    AES_CBC_HW,
    192,
    128,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes128cbc_newctx,
    aes128cbc_get_params,
    AES128CBC_FUNCTIONS,
    ProvAesCtx,
    AES_CBC_HW,
    128,
    128,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes256ofb_newctx,
    aes256ofb_get_params,
    AES256OFB_FUNCTIONS,
    ProvAesCtx,
    AES_OFB_HW,
    256,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes192ofb_newctx,
    aes192ofb_get_params,
    AES192OFB_FUNCTIONS,
    ProvAesCtx,
    AES_OFB_HW,
    192,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes128ofb_newctx,
    aes128ofb_get_params,
    AES128OFB_FUNCTIONS,
    ProvAesCtx,
    AES_OFB_HW,
    128,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes256cfb_newctx,
    aes256cfb_get_params,
    AES256CFB_FUNCTIONS,
    ProvAesCtx,
    AES_CFB_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes192cfb_newctx,
    aes192cfb_get_params,
    AES192CFB_FUNCTIONS,
    ProvAesCtx,
    AES_CFB_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes128cfb_newctx,
    aes128cfb_get_params,
    AES128CFB_FUNCTIONS,
    ProvAesCtx,
    AES_CFB_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes256cfb1_newctx,
    aes256cfb1_get_params,
    AES256CFB1_FUNCTIONS,
    ProvAesCtx,
    AES_CFB1_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes192cfb1_newctx,
    aes192cfb1_get_params,
    AES192CFB1_FUNCTIONS,
    ProvAesCtx,
    AES_CFB1_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes128cfb1_newctx,
    aes128cfb1_get_params,
    AES128CFB1_FUNCTIONS,
    ProvAesCtx,
    AES_CFB1_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes256cfb8_newctx,
    aes256cfb8_get_params,
    AES256CFB8_FUNCTIONS,
    ProvAesCtx,
    AES_CFB8_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes192cfb8_newctx,
    aes192cfb8_get_params,
    AES192CFB8_FUNCTIONS,
    ProvAesCtx,
    AES_CFB8_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes128cfb8_newctx,
    aes128cfb8_get_params,
    AES128CFB8_FUNCTIONS,
    ProvAesCtx,
    AES_CFB8_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes256ctr_newctx,
    aes256ctr_get_params,
    AES256CTR_FUNCTIONS,
    ProvAesCtx,
    AES_CTR_HW,
    256,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes192ctr_newctx,
    aes192ctr_get_params,
    AES192CTR_FUNCTIONS,
    ProvAesCtx,
    AES_CTR_HW,
    192,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    aes128ctr_newctx,
    aes128ctr_get_params,
    AES128CTR_FUNCTIONS,
    ProvAesCtx,
    AES_CTR_HW,
    128,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    aes_freectx,
    aes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_AES
);

cipher_row!(
    camellia256ecb_newctx,
    camellia256ecb_get_params,
    CAMELLIA256ECB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_ECB_HW,
    256,
    128,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia192ecb_newctx,
    camellia192ecb_get_params,
    CAMELLIA192ECB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_ECB_HW,
    192,
    128,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia128ecb_newctx,
    camellia128ecb_get_params,
    CAMELLIA128ECB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_ECB_HW,
    128,
    128,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia256cbc_newctx,
    camellia256cbc_get_params,
    CAMELLIA256CBC_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CBC_HW,
    256,
    128,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia192cbc_newctx,
    camellia192cbc_get_params,
    CAMELLIA192CBC_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CBC_HW,
    192,
    128,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia128cbc_newctx,
    camellia128cbc_get_params,
    CAMELLIA128CBC_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CBC_HW,
    128,
    128,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia256ofb_newctx,
    camellia256ofb_get_params,
    CAMELLIA256OFB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_OFB_HW,
    256,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia192ofb_newctx,
    camellia192ofb_get_params,
    CAMELLIA192OFB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_OFB_HW,
    192,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia128ofb_newctx,
    camellia128ofb_get_params,
    CAMELLIA128OFB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_OFB_HW,
    128,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia256cfb_newctx,
    camellia256cfb_get_params,
    CAMELLIA256CFB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia192cfb_newctx,
    camellia192cfb_get_params,
    CAMELLIA192CFB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia128cfb_newctx,
    camellia128cfb_get_params,
    CAMELLIA128CFB_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia256cfb1_newctx,
    camellia256cfb1_get_params,
    CAMELLIA256CFB1_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB1_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia192cfb1_newctx,
    camellia192cfb1_get_params,
    CAMELLIA192CFB1_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB1_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia128cfb1_newctx,
    camellia128cfb1_get_params,
    CAMELLIA128CFB1_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB1_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia256cfb8_newctx,
    camellia256cfb8_get_params,
    CAMELLIA256CFB8_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB8_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia192cfb8_newctx,
    camellia192cfb8_get_params,
    CAMELLIA192CFB8_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB8_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia128cfb8_newctx,
    camellia128cfb8_get_params,
    CAMELLIA128CFB8_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CFB8_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia256ctr_newctx,
    camellia256ctr_get_params,
    CAMELLIA256CTR_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CTR_HW,
    256,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia192ctr_newctx,
    camellia192ctr_get_params,
    CAMELLIA192CTR_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CTR_HW,
    192,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    camellia128ctr_newctx,
    camellia128ctr_get_params,
    CAMELLIA128CTR_FUNCTIONS,
    ProvCamelliaCtx,
    CAMELLIA_CTR_HW,
    128,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    camellia_freectx,
    camellia_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_CAMELLIA
);

cipher_row!(
    tdes_ede3_ecb_newctx,
    tdes_ede3_ecb_get_params,
    TDES_EDE3_ECB_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE3_ECB_HW,
    192,
    64,
    0,
    EVP_CIPH_ECB_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede3_cbc_newctx,
    tdes_ede3_cbc_get_params,
    TDES_EDE3_CBC_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE3_CBC_HW,
    192,
    64,
    64,
    EVP_CIPH_CBC_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede3_ofb_newctx,
    tdes_ede3_ofb_get_params,
    TDES_EDE3_OFB_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE3_OFB_HW,
    192,
    8,
    64,
    EVP_CIPH_OFB_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede3_cfb_newctx,
    tdes_ede3_cfb_get_params,
    TDES_EDE3_CFB_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE3_CFB_HW,
    192,
    8,
    64,
    EVP_CIPH_CFB_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede3_cfb1_newctx,
    tdes_ede3_cfb1_get_params,
    TDES_EDE3_CFB1_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE3_CFB1_HW,
    192,
    8,
    64,
    EVP_CIPH_CFB_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede3_cfb8_newctx,
    tdes_ede3_cfb8_get_params,
    TDES_EDE3_CFB8_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE3_CFB8_HW,
    192,
    8,
    64,
    EVP_CIPH_CFB_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede2_ecb_newctx,
    tdes_ede2_ecb_get_params,
    TDES_EDE2_ECB_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE2_ECB_HW,
    128,
    64,
    0,
    EVP_CIPH_ECB_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede2_cbc_newctx,
    tdes_ede2_cbc_get_params,
    TDES_EDE2_CBC_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE2_CBC_HW,
    128,
    64,
    64,
    EVP_CIPH_CBC_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede2_ofb_newctx,
    tdes_ede2_ofb_get_params,
    TDES_EDE2_OFB_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE2_OFB_HW,
    128,
    8,
    64,
    EVP_CIPH_OFB_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

cipher_row!(
    tdes_ede2_cfb_newctx,
    tdes_ede2_cfb_get_params,
    TDES_EDE2_CFB_FUNCTIONS,
    ProvTdesCtx,
    TDES_EDE2_CFB_HW,
    128,
    8,
    64,
    EVP_CIPH_CFB_MODE,
    TDES_FLAGS,
    tdes_freectx,
    tdes_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_tdes_get_params,
    ossl_tdes_get_ctx_params,
    ossl_tdes_set_ctx_params,
    ossl_tdes_gettable_ctx_params,
    ossl_tdes_settable_ctx_params,
    FILE_TDES
);

// ---------------------------------------------------------------------------------------------
// `ciphercommon_ccm.c` / `cipher_aes_ccm.c` / `cipher_aes_ccm_hw.c` — the three AES-CCM rows
// ---------------------------------------------------------------------------------------------

// CCM is a self-contained engine over the landed `crypto/modes/ccm128.c` (`src/modes/ccm.rs`):
// the row owns the AEAD length bookkeeping that CCM's construction requires -- the message length
// is fixed *before* the AAD, so `L` and `M` and `len` are context state rather than call
// arguments -- the TLS-record arm, and the tag emit/verify. `ciphercommon_ccm.c` is one of the
// build-generated `.c.in` templates (`produce_param_decoder` expands its two decoders into ~130
// lines), so the hand-written locate-each-key form stands in for them exactly as it does for
// `ciphercommon.c`'s and `cipher_aes_ocb.c`'s.
//
// **The AESNI hardware arm is declined, not compared.** `ossl_prov_aes_hw_ccm`
// (`cipher_aes_ccm_hw.c:70-73`) answers `AESNI_CAPABLE ? &aesni_ccm : &aes_ccm`, and
// `AESNI_CAPABLE` is `OPENSSL_ia32cap_P[1] & (1 << 25)` (`include/crypto/aes_platform.h:185`) --
// a property of the host CPU, which is D213's class exactly. The two arms differ in one place:
// `AES_HW_CCM_SET_KEY_FN` stores `ctx->str`, and the AESNI arm stores
// `aesni_ccm64_encrypt_blocks`/`_decrypt_blocks` there while the portable arm stores the `NULL`
// it is handed. `str` selects `CRYPTO_ccm128_encrypt_ccm64` over `CRYPTO_ccm128_encrypt` in
// `ossl_ccm_generic_auth_encrypt`/`_decrypt`; those two functions differ only in *how* the counter
// advances (`n` calls to `ctr64_inc` versus one `ctr64_add(..., n)`) and in nothing else -- the
// CMAC, the keystream, the `blocks` accounting, the tag and every refusal are identical, so the
// selection is not observable through any surface. This transcription is the portable arm;
// `RT-CIPHER` compares the provider's ciphertext and tag against the authority running the AESNI
// arm, which is what proves the choice unobservable rather than assuming it.

/// `EVP_AEAD_TLS1_AAD_LEN` — `include/openssl/evp.h:461`.
const EVP_AEAD_TLS1_AAD_LEN: usize = 13;
/// `EVP_CCM_TLS_FIXED_IV_LEN` — `include/openssl/evp.h:480`.
const EVP_CCM_TLS_FIXED_IV_LEN: usize = 4;
/// `EVP_CCM_TLS_EXPLICIT_IV_LEN` — `include/openssl/evp.h:482`.
const EVP_CCM_TLS_EXPLICIT_IV_LEN: usize = 8;
/// `AEAD_FLAGS` — `prov/ciphercommon_aead.h:16`, the flag pair every `IMPLEMENT_aead_cipher` row
/// passes: `PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_CUSTOM_IV`.
///
/// **Shared, not AES's.** The AES, ARIA and SM4 CCM rows and the AES-SIV rows all pass it, so it is
/// named for the macro rather than for its first user (D271).
const AEAD_FLAGS: u64 = PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_CUSTOM_IV;
/// `EVP_CIPH_CCM_MODE` — `include/openssl/evp.h:317`.
const EVP_CIPH_CCM_MODE: c_uint = 0x7;
/// The CCM rows' `blkbits` — every `IMPLEMENT_aead_cipher(..., ccm, CCM, ...)` invocation's sixth
/// argument, in `cipher_aes_ccm.c`, `cipher_aria_ccm.c` and `cipher_sm4_ccm.c` alike.
const CCM_BLOCK_BITS: usize = 8;
/// The CCM rows' `ivbits` — the same invocations' seventh argument.
const CCM_IV_BITS: usize = 96;
/// `UNINITIALISED_SIZET` — `prov/ciphercommon_aead.h:14`.
const UNINITIALISED_SIZET: usize = usize::MAX;
/// `OSSL_CIPHER_PARAM_AEAD_TLS1_AAD` — `core_names.h:181` (`"tlsaad"`).
const OSSL_CIPHER_PARAM_AEAD_TLS1_AAD: *const c_char = c"tlsaad".as_ptr();
/// `OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD` — `core_names.h:182` (`"tlsaadpad"`).
const OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD: *const c_char = c"tlsaadpad".as_ptr();
/// `OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED` — `core_names.h:184` (`"tlsivfixed"`).
const OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED: *const c_char = c"tlsivfixed".as_ptr();

/// The authority's run of five `unsigned int : 1` fields at the head of `PROV_CCM_CTX`
/// (`prov/ciphercommon_ccm.h:35-40`).
///
/// **The ABI packs them.** Consecutive bitfields of one type share an allocation unit on the x86-64
/// System V ABI, so the five bits occupy **four** bytes, not twenty. That is not a tidiness point:
/// the whole context is `OPENSSL_zalloc`'d, so its size is the allocation request an application's
/// `CRYPTO_set_mem_functions` receives, and modelling the five as five `unsigned int`s made every
/// CCM context eight bytes too large (D269). The bits are named after the authority's fields; the
/// positions are this crate's own, because the authority never exposes them.
#[repr(C)]
pub(crate) struct CcmFlags {
    /// The packed flag bits.
    pub bits: c_uint,
}

impl CcmFlags {
    /// `enc == 1`.
    const ENC: c_uint = 1 << 0;
    /// `key_set == 1`.
    const KEY_SET: c_uint = 1 << 1;
    /// `iv_set == 1`.
    const IV_SET: c_uint = 1 << 2;
    /// `tag_set == 1`.
    const TAG_SET: c_uint = 1 << 3;
    /// `len_set == 1`.
    const LEN_SET: c_uint = 1 << 4;

    /// `ctx->enc` as a `c_uint`, so the authority's `== 0`/`!= 0` tests read unchanged.
    fn enc(&self) -> c_uint {
        c_uint::from(self.bits & Self::ENC != 0)
    }
    /// `ctx->enc = ...`.
    fn set_enc(&mut self, value: c_int) {
        self.bits = set_bit(self.bits, Self::ENC, value != 0);
    }
    /// `ctx->key_set` as a `c_uint`.
    fn key_set(&self) -> c_uint {
        c_uint::from(self.bits & Self::KEY_SET != 0)
    }
    /// `ctx->key_set = ...`.
    fn set_key_set(&mut self, value: bool) {
        self.bits = set_bit(self.bits, Self::KEY_SET, value);
    }
    /// `ctx->iv_set` as a `c_uint`.
    fn iv_set(&self) -> c_uint {
        c_uint::from(self.bits & Self::IV_SET != 0)
    }
    /// `ctx->iv_set = ...`.
    fn set_iv_set(&mut self, value: bool) {
        self.bits = set_bit(self.bits, Self::IV_SET, value);
    }
    /// `ctx->tag_set` as a `c_uint`.
    fn tag_set(&self) -> c_uint {
        c_uint::from(self.bits & Self::TAG_SET != 0)
    }
    /// `ctx->tag_set = ...`.
    fn set_tag_set(&mut self, value: bool) {
        self.bits = set_bit(self.bits, Self::TAG_SET, value);
    }
    /// `ctx->len_set` as a `c_uint`.
    fn len_set(&self) -> c_uint {
        c_uint::from(self.bits & Self::LEN_SET != 0)
    }
    /// `ctx->len_set = ...`.
    fn set_len_set(&mut self, value: bool) {
        self.bits = set_bit(self.bits, Self::LEN_SET, value);
    }
}

/// The clear-or-set one bitfield assignment needs.
fn set_bit(bits: c_uint, mask: c_uint, value: bool) -> c_uint {
    if value {
        bits | mask
    } else {
        bits & !mask
    }
}

/// `ccm128_f` — `include/openssl/modes.h:40-44`, the block-stream entry point the `CCM64` assembly
/// path installs. Both arms this profile can select leave `PROV_CCM_CTX::str` NULL.
pub(crate) type Ccm128Fn = unsafe extern "C" fn(
    *const c_uchar,
    *mut c_uchar,
    usize,
    *const c_void,
    *const c_uchar,
    *mut c_uchar,
);

/// `PROV_CCM_CTX` — `prov/ciphercommon_ccm.h:34-55`, the base shared by the AES and ARIA CCM rows.
///
/// Both `flags` and `str` are load-bearing for the **size**: `str` is the `ccm128_f` the `CCM64`
/// assembly path would install, and although the crate reaches CCM through `crypto/modes/ccm128.c`'s
/// scalar path and leaves it NULL, it is eight bytes of a 416-byte allocation request.
#[repr(C)]
pub(crate) struct ProvCcmCtx {
    /// The five `unsigned int : 1` fields, packed.
    pub flags: CcmFlags,
    /// `size_t l` — the RFC 3610 `L` parameter.
    pub l: usize,
    /// `size_t m` — the RFC 3610 `M` parameter, the tag length.
    pub m: usize,
    /// `size_t keylen`.
    pub keylen: usize,
    /// `size_t tls_aad_len` — `UNINITIALISED_SIZET` until a TLS AAD arrives.
    pub tls_aad_len: usize,
    /// `size_t tls_aad_pad_sz`.
    pub tls_aad_pad_sz: usize,
    /// `unsigned char iv[GENERIC_BLOCK_SIZE]`.
    pub iv: [c_uchar; GENERIC_BLOCK_SIZE],
    /// `unsigned char buf[GENERIC_BLOCK_SIZE]` — the tag buffer, and the saved TLS AAD.
    pub buf: [c_uchar; GENERIC_BLOCK_SIZE],
    /// `CCM128_CONTEXT ccm_ctx` — the landed `crypto/modes/ccm128.c` context.
    pub ccm_ctx: CcmCtx,
    /// `ccm128_f str` — NULL here; see the struct's doc comment.
    #[allow(dead_code)] // size-only member: see the struct's doc comment
    pub str: Option<Ccm128Fn>,
    /// `const PROV_CCM_HW *hw`.
    pub hw: *const ProvCcmHw,
}

/// The authority's `union { OSSL_UNION_ALIGN; struct { unsigned char pad[16]; AES_KEY ks; } ks; }`
/// from `cipher_aes_ccm.h:17-38`.
///
/// Two things make this one larger than the plain `AES_KEY` union. The `pad[16]` exists so that the
/// s390x arm's `kmac.k` and `fc` overlap `ks.ks` and `ks.ks.rounds` -- the header says so -- and
/// although neither that arm nor its union member is compiled here, the sixteen bytes are still the
/// first member of the compiled union and still part of the object. Then `OSSL_UNION_ALIGN` adds the
/// usual eight-alignment, so the union is 260 rounded up to **264**, and the whole context is
/// `sizeof(PROV_CCM_CTX)` + 264 = 416 (D269).
#[repr(C, align(8))]
pub(crate) struct AesCcmKeyUnion {
    /// `unsigned char pad[16]`.
    #[allow(dead_code)] // size-only member: see the struct's doc comment
    pub pad: [c_uchar; 16],
    /// `AES_KEY ks` — at offset sixteen, as in the authority.
    pub ks: AesKey,
}

/// `PROV_AES_CCM_CTX` — `cipher_aes_ccm.h:15-46`.
#[repr(C)]
pub(crate) struct ProvAesCcmCtx {
    /// `PROV_CCM_CTX base` — must be first.
    pub base: ProvCcmCtx,
    /// `union { OSSL_UNION_ALIGN; struct { unsigned char pad[16]; AES_KEY ks; } ks; } ccm`.
    pub ks: AesCcmKeyUnion,
}

/// `PROV_CIPHER_FUNC(int, CCM_setkey, ...)` — `prov/ciphercommon_ccm.h:59`.
type CcmSetkeyFn = unsafe fn(*mut ProvCcmCtx, *const c_uchar, usize) -> c_int;
/// `PROV_CIPHER_FUNC(int, CCM_setiv, ...)` — `prov/ciphercommon_ccm.h:61`.
type CcmSetivFn = unsafe fn(*mut ProvCcmCtx, *const c_uchar, usize, usize) -> c_int;
/// `PROV_CIPHER_FUNC(int, CCM_setaad, ...)` — `prov/ciphercommon_ccm.h:62`.
type CcmSetaadFn = unsafe fn(*mut ProvCcmCtx, *const c_uchar, usize) -> c_int;
/// `PROV_CIPHER_FUNC(int, CCM_auth_encrypt, ...)` / `..._auth_decrypt` — the two share a shape.
type CcmAuthFn =
    unsafe fn(*mut ProvCcmCtx, *const c_uchar, *mut c_uchar, usize, *mut c_uchar, usize) -> c_int;
/// `PROV_CIPHER_FUNC(int, CCM_gettag, ...)` — `prov/ciphercommon_ccm.h:66`.
type CcmGettagFn = unsafe fn(*mut ProvCcmCtx, *mut c_uchar, usize) -> c_int;

/// `struct prov_ccm_hw_st` — `prov/ciphercommon_ccm.h:69-76`, the per-algorithm method table.
///
/// The authority also carries a `ccm128_f str` field on the *context* rather than here; it is
/// absent because both arms this profile can select leave it `NULL` (see the section note above).
pub(crate) struct ProvCcmHw {
    /// `OSSL_CCM_setkey_fn setkey`.
    pub setkey: CcmSetkeyFn,
    /// `OSSL_CCM_setiv_fn setiv`.
    pub setiv: CcmSetivFn,
    /// `OSSL_CCM_setaad_fn setaad`.
    pub setaad: CcmSetaadFn,
    /// `OSSL_CCM_auth_encrypt_fn auth_encrypt`.
    pub auth_encrypt: CcmAuthFn,
    /// `OSSL_CCM_auth_decrypt_fn auth_decrypt`.
    pub auth_decrypt: CcmAuthFn,
    /// `OSSL_CCM_gettag_fn gettag`.
    pub gettag: CcmGettagFn,
}

// ---------------------------------------------------------------------------------------------
// `ciphercommon_ccm.c` — the shared engine
// ---------------------------------------------------------------------------------------------

/// `ccm_get_ivlen` — `ciphercommon_ccm.c:68-71`: the nonce length `15 - L`.
///
/// # Safety
/// `ctx` is a live context.
unsafe fn ccm_get_ivlen(ctx: *const ProvCcmCtx) -> usize {
    // SAFETY: the caller's contract.
    // `l` is only ever written inside `ossl_ccm_set_ctx_params`'s validated `[2, 8]` window and
    // by `ossl_ccm_initctx`, so this cannot wrap; `wrapping_sub` states the authority's `size_t`
    // semantics rather than relying on that invariant, and `overflow-checks` is on in this
    // profile so a plain `-` would be a panic rather than a wrong number if it ever changed.
    unsafe { 15usize.wrapping_sub((*ctx).l) }
}

/// `ccm_tls_init` — `ciphercommon_ccm.c:26-55`.
///
/// # Safety
/// `ctx` is live; `aad` is readable for `alen` bytes.
unsafe fn ccm_tls_init(ctx: *mut ProvCcmCtx, aad: *const c_uchar, alen: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 || alen != EVP_AEAD_TLS1_AAD_LEN {
            return 0;
        }

        /* Save the aad for later use. `alen` is exactly the thirteen-byte TLS AAD, so the
         * thirteen-byte `buf` prefix is always in range; the fallible forms state that rather
         * than relying on the length check above. */
        let src = core::slice::from_raw_parts(aad, alen);
        let Some(dst) = (*ctx).buf.get_mut(..alen) else {
            return 0;
        };
        dst.copy_from_slice(src);
        (*ctx).tls_aad_len = alen;

        let Some(len_bytes) = dst.get(alen - 2..alen) else {
            return 0;
        };
        let mut len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
        if len < EVP_CCM_TLS_EXPLICIT_IV_LEN {
            return 0;
        }

        /* Correct length for explicit iv. */
        len -= EVP_CCM_TLS_EXPLICIT_IV_LEN;

        if (*ctx).flags.enc() == 0 {
            if len < (*ctx).m {
                return 0;
            }
            /* Correct length for tag. */
            len -= (*ctx).m;
        }
        let Some(slot) = dst.get_mut(alen - 2..alen) else {
            return 0;
        };
        slot.copy_from_slice(&(len as u16).to_be_bytes());

        /* Extra padding: tag appended to record. */
        (*ctx).m as c_int
    }
}

/// `ccm_tls_iv_set_fixed` — `ciphercommon_ccm.c:57-66`.
///
/// # Safety
/// `ctx` is live; `fixed` is readable for `flen` bytes.
unsafe fn ccm_tls_iv_set_fixed(ctx: *mut ProvCcmCtx, fixed: *const c_uchar, flen: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if flen != EVP_CCM_TLS_FIXED_IV_LEN {
            return 0;
        }

        /* Copy to first part of the iv. `flen` is exactly the four-byte fixed IV and `iv` is
         * sixteen bytes, so the fallible prefix is a restatement, not a reachable failure. */
        let src = core::slice::from_raw_parts(fixed, flen);
        let Some(dst) = (*ctx).iv.get_mut(..flen) else {
            return 0;
        };
        dst.copy_from_slice(src);
        1
    }
}

/// The four keys `ossl_cipher_ccm_set_ctx_params_decoder` locates, each with the site of its own
/// repeated-parameter raise (`ciphercommon_ccm.c:108-153`). The first row's key is
/// `OSSL_CIPHER_PARAM_AEAD_IVLEN`, which `core_names.h:176` aliases to
/// `OSSL_CIPHER_PARAM_IVLEN` (`"ivlen"`) -- it is that alias rather than a second spelling, so
/// that is the constant used here.
const CCM_SET_CTX_PARAMS_DECODER_KEYS: [(&err_sites::ErrSite, *const c_char); 4] = [
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_108,
        OSSL_CIPHER_PARAM_IVLEN,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_123,
        OSSL_CIPHER_PARAM_AEAD_TAG,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_142,
        OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_153,
        OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED,
    ),
];

/// The seven keys `ossl_cipher_ccm_get_ctx_params_decoder` locates, each with its raise site
/// (`ciphercommon_ccm.c:298-375`).
const CCM_GET_CTX_PARAMS_DECODER_KEYS: [(&err_sites::ErrSite, *const c_char); 7] = [
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_298,
        OSSL_CIPHER_PARAM_IVLEN,
    ),
    (&err_sites::PROV_CIPHERCOMMON_CCM_307, OSSL_CIPHER_PARAM_IV),
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_319,
        OSSL_CIPHER_PARAM_KEYLEN,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_342,
        OSSL_CIPHER_PARAM_AEAD_TAGLEN,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_351,
        OSSL_CIPHER_PARAM_AEAD_TAG,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_363,
        OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD,
    ),
    (
        &err_sites::PROV_CIPHERCOMMON_CCM_375,
        OSSL_CIPHER_PARAM_UPDATED_IV,
    ),
];

/// `ossl_ccm_settable_ctx_params` — `ciphercommon_ccm.c:169-173`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn ossl_ccm_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CCM_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `ossl_ccm_set_ctx_params` — `ciphercommon_ccm.c:175-247`.
///
/// The tag arm is where CCM's ordering shows: on the encryption side a *tag value* is refused
/// (`PROV_R_TAG_NOT_NEEDED`) because the tag is an output, while a *tag length* with a `NULL`
/// data pointer is how the caller sets `M`. The IV-length arm is the L window: the parameter
/// carries the nonce length and the context keeps `L = 15 - sz`, refused outside `L in [2, 8]`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_ccm_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if vctx.is_null() {
            return 0;
        }
        if let Some(site) = repeated_param_site(params, &CCM_SET_CTX_PARAMS_DECODER_KEYS) {
            return fail_at(site);
        }
        let ctx = vctx.cast::<ProvCcmCtx>();

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_186);
            }
            if (*p).data_size & 1 != 0 || (*p).data_size < 4 || (*p).data_size > 16 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_190);
            }

            if !(*p).data.is_null() {
                if (*ctx).flags.enc() != 0 {
                    return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_196);
                }
                // `data_size` was checked into `[4, 16]` and `buf` is sixteen bytes.
                let src = core::slice::from_raw_parts((*p).data.cast::<c_uchar>(), (*p).data_size);
                let Some(dst) = (*ctx).buf.get_mut(..(*p).data_size) else {
                    return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_190);
                };
                dst.copy_from_slice(src);
                (*ctx).flags.set_tag_set(true);
            }
            (*ctx).m = (*p).data_size;
        }

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() {
            let mut sz = 0usize;
            if crate::params::OSSL_PARAM_get_size_t(p, &mut sz) == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_207);
            }
            let ivlen = 15usize.wrapping_sub(sz);
            if !(2..=8).contains(&ivlen) {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_212);
            }
            if (*ctx).l != ivlen {
                (*ctx).l = ivlen;
                (*ctx).flags.set_iv_set(false);
            }
        }

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_223);
            }
            let sz = ccm_tls_init(ctx, (*p).data.cast::<c_uchar>(), (*p).data_size);
            if sz == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_228);
            }
            (*ctx).tls_aad_pad_sz = sz as usize;
        }

        let p =
            crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_236);
            }
            if ccm_tls_iv_set_fixed(ctx, (*p).data.cast::<c_uchar>(), (*p).data_size) == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_240);
            }
        }
        1
    }
}

/// `ossl_ccm_gettable_ctx_params` — `ciphercommon_ccm.c:388-392`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn ossl_ccm_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CCM_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `ossl_ccm_get_ctx_params` — `ciphercommon_ccm.c:394-461`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_ccm_get_ctx_params(vctx: *mut c_void, params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if vctx.is_null() {
            return 0;
        }
        if let Some(site) = repeated_param_site(params, &CCM_GET_CTX_PARAMS_DECODER_KEYS) {
            return fail_at(site);
        }
        let ctx = vctx.cast::<ProvCcmCtx>();

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, ccm_get_ivlen(ctx)) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_403);
        }

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).m) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_408);
        }

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
        if !p.is_null() {
            if ccm_get_ivlen(ctx) > (*p).data_size {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_414);
            }
            if crate::params::OSSL_PARAM_set_octet_string_or_ptr(
                p,
                (*ctx).iv.as_ptr().cast(),
                (*p).data_size,
            ) == 0
            {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_418);
            }
        }

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UPDATED_IV);
        if !p.is_null() {
            if ccm_get_ivlen(ctx) > (*p).data_size {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_425);
            }
            if crate::params::OSSL_PARAM_set_octet_string_or_ptr(
                p,
                (*ctx).iv.as_ptr().cast(),
                (*p).data_size,
            ) == 0
            {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_429);
            }
        }

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).keylen) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_435);
        }

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).tls_aad_pad_sz) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_440);
        }

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() {
            if (*ctx).flags.enc() == 0 || (*ctx).flags.tag_set() == 0 {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_446);
            }
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_450);
            }
            let hw = (*ctx).hw;
            if ((*hw).gettag)(ctx, (*p).data.cast::<c_uchar>(), (*p).data_size) == 0 {
                return fail();
            }
            (*ctx).flags.set_tag_set(false);
            (*ctx).flags.set_iv_set(false);
            (*ctx).flags.set_len_set(false);
        }

        1
    }
}

/// `ccm_init` — `ciphercommon_ccm.c:463-491`.
///
/// # Safety
/// The dispatch contract.
unsafe fn ccm_init(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
    enc: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCcmCtx>();

        if is_running() == 0 {
            return 0;
        }

        (*ctx).flags.set_enc(enc);

        if !iv.is_null() {
            if ivlen != ccm_get_ivlen(ctx) {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_476);
            }
            // `ivlen == 15 - ctx->l` is in `[2, 8]` and `iv` is sixteen bytes.
            let src = core::slice::from_raw_parts(iv, ivlen);
            let Some(dst) = (*ctx).iv.get_mut(..ivlen) else {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_476);
            };
            dst.copy_from_slice(src);
            (*ctx).flags.set_iv_set(true);
        }
        if !key.is_null() {
            if keylen != (*ctx).keylen {
                return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_484);
            }
            let hw = (*ctx).hw;
            if ((*hw).setkey)(ctx, key, keylen) == 0 {
                return 0;
            }
        }
        ossl_ccm_set_ctx_params(ctx.cast(), params)
    }
}

/// `ossl_ccm_einit` — `ciphercommon_ccm.c:493-498`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_ccm_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { ccm_init(vctx, key, keylen, iv, ivlen, params, 1) }
}

/// `ossl_ccm_dinit` — `ciphercommon_ccm.c:500-505`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_ccm_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { ccm_init(vctx, key, keylen, iv, ivlen, params, 0) }
}

/// `ossl_ccm_stream_update` — `ciphercommon_ccm.c:507-523`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_ccm_stream_update(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_514);
        }

        if ccm_cipher_internal(vctx.cast(), out, outl, in_, inl) == 0 {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_519);
        }
        1
    }
}

/// `ossl_ccm_stream_final` — `ciphercommon_ccm.c:525-546`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_ccm_stream_final(
    vctx: *mut c_void,
    _out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCcmCtx>();
        let dummy_in: c_uchar = 0;
        let mut dummy_out: c_uchar = 0;

        if is_running() == 0 {
            return 0;
        }

        /*
         * Encryption sets tag_set after processing the payload, while successful
         * decryption clears iv_set. Use those transitions to avoid processing an
         * operation twice.
         */
        if (*ctx).flags.key_set() == 0
            || ((*ctx).flags.iv_set() != 0
                && ((*ctx).flags.enc() == 0 || (*ctx).flags.tag_set() == 0)
                && ccm_cipher_internal(
                    ctx,
                    ptr::addr_of_mut!(dummy_out),
                    outl,
                    ptr::addr_of!(dummy_in),
                    0,
                ) <= 0)
        {
            return 0;
        }

        *outl = 0;
        1
    }
}

/// `ossl_ccm_cipher` — `ciphercommon_ccm.c:548-570`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_ccm_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCcmCtx>();

        if is_running() == 0 {
            return 0;
        }

        if in_.is_null() {
            return ossl_ccm_stream_final(vctx, out, outl, outsize);
        }

        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHERCOMMON_CCM_560);
        }

        if ccm_cipher_internal(ctx, out, outl, in_, inl) <= 0 {
            return 0;
        }

        *outl = inl;
        1
    }
}

/// `ccm_set_iv` — `ciphercommon_ccm.c:572-580`.
///
/// # Safety
/// `ctx` is a live context.
unsafe fn ccm_set_iv(ctx: *mut ProvCcmCtx, mlen: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let hw = (*ctx).hw;

        if ((*hw).setiv)(ctx, (*ctx).iv.as_ptr(), ccm_get_ivlen(ctx), mlen) == 0 {
            return 0;
        }
        (*ctx).flags.set_len_set(true);
        1
    }
}

/// `ccm_tls_cipher` — `ciphercommon_ccm.c:582-626`.
///
/// # Safety
/// `ctx` is live; `in`/`out` follow the dispatch contract.
unsafe fn ccm_tls_cipher(
    ctx: *mut ProvCcmCtx,
    out: *mut c_uchar,
    padlen: *mut usize,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut rv = 0;
        let mut olen = 0usize;

        'arm: {
            if is_running() == 0 {
                break 'arm;
            }

            /* Encrypt/decrypt must be performed in place */
            if in_.is_null()
                || out != in_.cast_mut()
                || len < EVP_CCM_TLS_EXPLICIT_IV_LEN + (*ctx).m
            {
                break 'arm;
            }

            // The record is one writable region: explicit IV, payload, tag. Deriving the three
            // parts by `split_at_mut` means every later store is inside the region the dispatch
            // contract declared writable, with no offset arithmetic on a raw pointer.
            let buf = core::slice::from_raw_parts_mut(out, len);

            /* If encrypting set explicit IV from sequence number (start of AAD) */
            if (*ctx).flags.enc() != 0 {
                let Some(src) = (*ctx).buf.get(..EVP_CCM_TLS_EXPLICIT_IV_LEN) else {
                    break 'arm;
                };
                let Some(dst) = buf.get_mut(..EVP_CCM_TLS_EXPLICIT_IV_LEN) else {
                    break 'arm;
                };
                dst.copy_from_slice(src);
            }
            /* Get rest of IV from explicit IV */
            {
                let Some(src) = buf.get(..EVP_CCM_TLS_EXPLICIT_IV_LEN) else {
                    break 'arm;
                };
                let Some(dst) = (*ctx).iv.get_mut(
                    EVP_CCM_TLS_FIXED_IV_LEN
                        ..EVP_CCM_TLS_FIXED_IV_LEN + EVP_CCM_TLS_EXPLICIT_IV_LEN,
                ) else {
                    break 'arm;
                };
                dst.copy_from_slice(src);
            }
            /* Correct length value */
            let plen = len - (EVP_CCM_TLS_EXPLICIT_IV_LEN + (*ctx).m);
            if ccm_set_iv(ctx, plen) == 0 {
                break 'arm;
            }

            /* Use saved AAD */
            let hw = (*ctx).hw;
            let Some(aad) = (*ctx).buf.get(..(*ctx).tls_aad_len) else {
                break 'arm;
            };
            if ((*hw).setaad)(ctx, aad.as_ptr(), aad.len()) == 0 {
                break 'arm;
            }

            /* Fix buffer to point to payload, with the tag at its exact full-record offset. */
            let (_explicit_iv, rest) = buf.split_at_mut(EVP_CCM_TLS_EXPLICIT_IV_LEN);
            let (payload, tag_slot) = rest.split_at_mut(plen);
            if (*ctx).flags.enc() != 0 {
                if ((*hw).auth_encrypt)(
                    ctx,
                    payload.as_ptr(),
                    payload.as_mut_ptr(),
                    plen,
                    tag_slot.as_mut_ptr(),
                    (*ctx).m,
                ) == 0
                {
                    break 'arm;
                }
                olen = len;
            } else {
                // The expected tag sits where the payload ends, at the same offset in the
                // in-place record. `auth_decrypt` cleanses `payload` itself when the tag differs.
                if ((*hw).auth_decrypt)(
                    ctx,
                    payload.as_ptr(),
                    payload.as_mut_ptr(),
                    plen,
                    tag_slot.as_mut_ptr(),
                    (*ctx).m,
                ) == 0
                {
                    break 'arm;
                }
                olen = plen;
            }
            rv = 1;
            break 'arm;
        }

        *padlen = olen;
        rv
    }
}

/// `ccm_cipher_internal` — `ciphercommon_ccm.c:629-...`.
///
/// # Safety
/// `ctx` is live; `out`/`in_` follow the dispatch contract.
unsafe fn ccm_cipher_internal(
    ctx: *mut ProvCcmCtx,
    out: *mut c_uchar,
    padlen: *mut usize,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut rv = 0;
        let mut olen = 0usize;
        let hw = (*ctx).hw;

        /* If no key set, return error */
        if (*ctx).flags.key_set() == 0 {
            return 0;
        }

        if (*ctx).tls_aad_len != UNINITIALISED_SIZET {
            return ccm_tls_cipher(ctx, out, padlen, in_, len);
        }

        'arm: {
            /* EVP_*Final() doesn't return any data */
            if in_.is_null() && !out.is_null() {
                break 'arm;
            }

            if (*ctx).flags.iv_set() == 0 {
                break 'arm;
            }

            if out.is_null() {
                if in_.is_null() {
                    if ccm_set_iv(ctx, len) == 0 {
                        break 'arm;
                    }
                } else {
                    /* If we have AAD, we need a message length */
                    if (*ctx).flags.len_set() == 0 && len != 0 {
                        break 'arm;
                    }
                    if ((*hw).setaad)(ctx, in_, len) == 0 {
                        break 'arm;
                    }
                }
            } else {
                /* If not set length yet do it */
                if (*ctx).flags.len_set() == 0 && ccm_set_iv(ctx, len) == 0 {
                    break 'arm;
                }

                if (*ctx).flags.enc() != 0 {
                    if ((*hw).auth_encrypt)(ctx, in_, out, len, ptr::null_mut(), 0) == 0 {
                        break 'arm;
                    }
                    (*ctx).flags.set_tag_set(true);
                } else {
                    /* The tag must be set before actually decrypting data */
                    if (*ctx).flags.tag_set() == 0 {
                        break 'arm;
                    }

                    // `m` was checked into `[4, 16]` and `buf` is sixteen bytes.
                    let Some(tag) = (*ctx).buf.get_mut(..(*ctx).m) else {
                        break 'arm;
                    };
                    if ((*hw).auth_decrypt)(ctx, in_, out, len, tag.as_mut_ptr(), tag.len()) == 0 {
                        break 'arm;
                    }
                    /* Finished - reset flags so calling this method again will fail */
                    (*ctx).flags.set_iv_set(false);
                    (*ctx).flags.set_tag_set(false);
                    (*ctx).flags.set_len_set(false);
                }
            }
            olen = len;
            rv = 1;
            break 'arm;
        }

        *padlen = olen;
        rv
    }
}

/// `ossl_ccm_initctx` — `ciphercommon_ccm.c:476-487`.
///
/// # Safety
/// `ctx` is a live, zeroed context.
unsafe fn ossl_ccm_initctx(ctx: *mut ProvCcmCtx, keybits: usize, hw: *const ProvCcmHw) {
    // SAFETY: the caller's contract.
    unsafe {
        (*ctx).keylen = keybits / 8;
        (*ctx).flags.set_key_set(false);
        (*ctx).flags.set_iv_set(false);
        (*ctx).flags.set_tag_set(false);
        (*ctx).flags.set_len_set(false);
        (*ctx).l = 8;
        (*ctx).m = 12;
        (*ctx).tls_aad_len = UNINITIALISED_SIZET;
        (*ctx).hw = hw;
    }
}

/// `cipher_ccm_known_settable_ctx_params` — `ciphercommon_ccm.c:74-79`.
static CCM_SETTABLE_CTX_PARAMS: [OsslParam; 5] = [
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED),
    END,
];

/// `cipher_ccm_known_gettable_ctx_params` — `ciphercommon_ccm.c:250-258`.
static CCM_GETTABLE_CTX_PARAMS: [OsslParam; 8] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN),
    param_octet_string(OSSL_CIPHER_PARAM_IV),
    param_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    param_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD),
    END,
];

// ---------------------------------------------------------------------------------------------
// `cipher_aes_ccm.c` / `cipher_aes_ccm_hw.c` — the AES-specific arm
// ---------------------------------------------------------------------------------------------

/// `ccm_generic_aes_initkey` — `cipher_aes_ccm_hw.c:28-48`'s portable arm, which is the
/// `AES_HW_CCM_SET_KEY_FN(AES_set_encrypt_key, AES_encrypt, NULL, NULL)` expansion: set the
/// encryption schedule, initialise the CCM context over it, store `ctx->str = enc ? NULL : NULL`
/// (see the section note on the declined AESNI arm), and mark the key set.
///
/// # Safety
/// `ctx` is a `PROV_AES_CCM_CTX`; `key` is readable for `keylen` bytes.
unsafe fn ccm_generic_aes_initkey(
    ctx: *mut ProvCcmCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let actx = ctx.cast::<ProvAesCcmCtx>();
        let ks = ptr::addr_of_mut!((*actx).ks.ks);

        AES_set_encrypt_key(key, (keylen * 8) as c_int, ks);
        CRYPTO_ccm128_init(
            ptr::addr_of_mut!((*ctx).ccm_ctx),
            (*ctx).m as c_uint,
            (*ctx).l as c_uint,
            ks.cast(),
            aes_block_encrypt,
        );
        (*ctx).flags.set_key_set(true);
        1
    }
}

/// `int ossl_ccm_generic_setiv(PROV_CCM_CTX *, const unsigned char *, size_t, size_t)` —
/// `ciphercommon_ccm_hw.c:13-17`.
///
/// # Safety
/// The `PROV_CCM_HW::setiv` contract.
unsafe fn ossl_ccm_generic_setiv(
    ctx: *mut ProvCcmCtx,
    nonce: *const c_uchar,
    nlen: usize,
    mlen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        c_int::from(CRYPTO_ccm128_setiv(ptr::addr_of_mut!((*ctx).ccm_ctx), nonce, nlen, mlen) == 0)
    }
}

/// `int ossl_ccm_generic_setaad(PROV_CCM_CTX *, const unsigned char *, size_t)` —
/// `ciphercommon_ccm_hw.c:19-24`. `CRYPTO_ccm128_aad` returns nothing, so this always answers 1.
///
/// # Safety
/// The `PROV_CCM_HW::setaad` contract.
unsafe fn ossl_ccm_generic_setaad(ctx: *mut ProvCcmCtx, aad: *const c_uchar, alen: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        CRYPTO_ccm128_aad(ptr::addr_of_mut!((*ctx).ccm_ctx), aad, alen);
        1
    }
}

/// `int ossl_ccm_generic_gettag(PROV_CCM_CTX *, unsigned char *, size_t)` —
/// `ciphercommon_ccm_hw.c:26-29`.
///
/// # Safety
/// The `PROV_CCM_HW::gettag` contract.
unsafe fn ossl_ccm_generic_gettag(ctx: *mut ProvCcmCtx, tag: *mut c_uchar, tlen: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { c_int::from(CRYPTO_ccm128_tag(ptr::addr_of_mut!((*ctx).ccm_ctx), tag, tlen) > 0) }
}

/// `int ossl_ccm_generic_auth_encrypt(...)` — `ciphercommon_ccm_hw.c:31-47`. The `ctx->str != NULL`
/// arm is the declined AESNI one, so the `CRYPTO_ccm128_encrypt` arm is the whole function here.
///
/// # Safety
/// The `PROV_CCM_HW::auth_encrypt` contract.
unsafe fn ossl_ccm_generic_auth_encrypt(
    ctx: *mut ProvCcmCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
    tag: *mut c_uchar,
    taglen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut rv = c_int::from(
            CRYPTO_ccm128_encrypt(ptr::addr_of_mut!((*ctx).ccm_ctx), in_, out, len) == 0,
        );

        if rv == 1 && !tag.is_null() {
            rv = c_int::from(CRYPTO_ccm128_tag(ptr::addr_of_mut!((*ctx).ccm_ctx), tag, taglen) > 0);
        }
        rv
    }
}

/// `int ossl_ccm_generic_auth_decrypt(...)` — `ciphercommon_ccm_hw.c:49-71`. A tag mismatch
/// **cleanses the output** before answering 0, which is an observable side effect the court sees.
///
/// # Safety
/// The `PROV_CCM_HW::auth_decrypt` contract.
unsafe fn ossl_ccm_generic_auth_decrypt(
    ctx: *mut ProvCcmCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
    expected_tag: *mut c_uchar,
    taglen: usize,
) -> c_int {
    // SAFETY: the caller's contract, plus the local tag buffer below.
    unsafe {
        let mut rv = c_int::from(
            CRYPTO_ccm128_decrypt(ptr::addr_of_mut!((*ctx).ccm_ctx), in_, out, len) == 0,
        );

        if rv != 0 {
            let mut tag = [0u8; 16];

            if CRYPTO_ccm128_tag(ptr::addr_of_mut!((*ctx).ccm_ctx), tag.as_mut_ptr(), taglen) == 0
                || CRYPTO_memcmp(tag.as_ptr().cast(), expected_tag.cast(), taglen) != 0
            {
                rv = 0;
            }
            // Deliberate safety improvement over the authority, which leaves this stack buffer to
            // be recycled: the computed tag is secret-dependent and is cleansed on both outcomes.
            OPENSSL_cleanse(tag.as_mut_ptr().cast(), tag.len());
        }
        if rv == 0 {
            OPENSSL_cleanse(out.cast(), len);
        }
        rv
    }
}

/// `static const PROV_CCM_HW aes_ccm` — `cipher_aes_ccm_hw.c:50-57`.
static AES_CCM_HW: ProvCcmHw = ProvCcmHw {
    setkey: ccm_generic_aes_initkey,
    setiv: ossl_ccm_generic_setiv,
    setaad: ossl_ccm_generic_setaad,
    auth_encrypt: ossl_ccm_generic_auth_encrypt,
    auth_decrypt: ossl_ccm_generic_auth_decrypt,
    gettag: ossl_ccm_generic_gettag,
};

/// `const PROV_CCM_HW *ossl_prov_aes_hw_ccm(size_t keybits)` — `cipher_aes_ccm_hw.c:70-73`, the
/// portable arm. The AESNI arm's selection is declined (see the section note); its
/// `ossl_ccm_generic_*` methods are the same five, so only `setkey` differs.
///
fn ossl_prov_aes_hw_ccm(_keybits: usize) -> *const ProvCcmHw {
    ptr::addr_of!(AES_CCM_HW)
}

#[cfg(test)]
const _: fn(usize) -> *const ProvCcmHw = ossl_prov_aes_hw_ccm;

/// `aes_ccm_newctx` — `cipher_aes_ccm.c:23-34`.
///
/// # Safety
/// The dispatch contract.
unsafe fn aes_ccm_newctx(_provctx: *mut c_void, keybits: usize) -> *mut c_void {
    // SAFETY: the caller's contract; `ossl_ccm_initctx` writes only within the allocation.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        // The context block, allocated through the crate's allocator seam and owned by `ctx`
        // until it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvAesCcmCtx>::new() else {
            return ptr::null_mut();
        };
        ossl_ccm_initctx(ctx.as_ptr().cast(), keybits, ossl_prov_aes_hw_ccm(keybits));
        ctx.into_raw().cast()
    }
}

/// `aes_ccm_dupctx` — `cipher_aes_ccm.c:36-57`. The shallow copy's `ccm_ctx.key` still points at
/// the *original* schedule, so it is re-pointed at the copy's own.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ccm_dupctx(provctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        let ctx = provctx.cast::<ProvAesCcmCtx>();
        if ctx.is_null() {
            return ptr::null_mut();
        }
        let dupctx = CRYPTO_memdup(
            provctx,
            core::mem::size_of::<ProvAesCcmCtx>(),
            FILE_CCM,
            LINE,
        );
        if dupctx.is_null() {
            return ptr::null_mut();
        }
        let dup = dupctx.cast::<ProvAesCcmCtx>();
        (*dup)
            .base
            .ccm_ctx
            .repoint_key(ptr::addr_of_mut!((*dup).ks).cast());

        dupctx
    }
}

/// `aes_ccm_freectx` — `cipher_aes_ccm.c:59-65`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_ccm_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAesCcmCtx>::from_raw(vctx.cast())) };
}

/// The allocation-tracking `file` argument for this section's allocations: `cipher_aes_ccm.c`.
const FILE_CCM: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aes_ccm.c".as_ptr();

/// `IMPLEMENT_aead_cipher` — `prov/ciphercommon_aead.h:18-67`, the CCM rows' dispatch tables. Each
/// has fourteen entries; `CIPHER` is the shared `ossl_ccm_cipher`, `UPDATE` and `FINAL` the shared
/// stream pair, and `GET_PARAMS` is the row's own `blkbits`/`ivbits` triple.
///
/// **The three per-family items are parameters, not fixed**, because the AES, ARIA and SM4 CCM rows
/// differ in exactly those three: the `newctx`/`dupctx`/`freectx` trio each `cipher_<alg>_ccm.c`
/// declares and the context type behind them. Everything else — including `blkbits` and `ivbits`,
/// which all three families pass as `8` and `96` — is shared, which is what makes one macro the
/// honest expansion of one authority macro rather than three transcriptions of it.
///
/// The expansion writes only `pub(crate)` function items and a `'static` table — no exported
/// symbol — so the project's ban on `macro_rules!`-generated exports is not engaged.
macro_rules! ccm_row {
    ($newctx:ident, $getparams:ident, $table:ident, $kbits:expr, $newctx_impl:path,
     $freectx:path, $dupctx:path) => {
        unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
            // SAFETY: the dispatch contract.
            unsafe { $newctx_impl(provctx, $kbits) }
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe {
                ossl_cipher_generic_get_params(
                    params,
                    EVP_CIPH_CCM_MODE,
                    AEAD_FLAGS,
                    $kbits,
                    CCM_BLOCK_BITS,
                    CCM_IV_BITS,
                )
            }
        }

        pub(crate) static $table: [OsslDispatch; 15] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: $freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: $dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: ossl_ccm_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: ossl_ccm_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: ossl_ccm_stream_update as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: ossl_ccm_stream_final as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
                function: ossl_ccm_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: ossl_ccm_get_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: ossl_ccm_set_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: ossl_ccm_gettable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: ossl_ccm_settable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

ccm_row!(
    aes128ccm_newctx,
    aes128ccm_get_params,
    AES128CCM_FUNCTIONS,
    128,
    aes_ccm_newctx,
    aes_ccm_freectx,
    aes_ccm_dupctx
);
ccm_row!(
    aes192ccm_newctx,
    aes192ccm_get_params,
    AES192CCM_FUNCTIONS,
    192,
    aes_ccm_newctx,
    aes_ccm_freectx,
    aes_ccm_dupctx
);
ccm_row!(
    aes256ccm_newctx,
    aes256ccm_get_params,
    AES256CCM_FUNCTIONS,
    256,
    aes_ccm_newctx,
    aes_ccm_freectx,
    aes_ccm_dupctx
);

// ---------------------------------------------------------------------------------------------
// `cipher_aria_ccm*.c` and `cipher_sm4_ccm*.c` — the ARIA and SM4 CCM rows
// ---------------------------------------------------------------------------------------------
//
// Both families are the AES-CCM shape one algorithm over: the same `ciphercommon_ccm.c` engine, the
// same six `ossl_ccm_generic_*` methods, and a `ccm_row!` invocation whose only differences are the
// three per-family items the macro takes as parameters.
//
// Three things are worth stating where they can be seen.
//
// **`str` is written, not merely absent.** `ccm_aria_initkey` sets `ctx->str = NULL`
// (`cipher_aria_ccm_hw.c:25`) and the SM4 macro sets `ctx->str = ctx->enc ? fn_ccm_enc : fn_ccm_dec`
// with both call sites passing `NULL` (`cipher_sm4_ccm_hw.c:22`) -- so the value the authority
// produces is NULL on every path, which is what the context's `zalloc` already leaves. The crate
// assigns it anyway, because `PROV_CCM_CTX::str` is a field the authority writes and a transcription
// that relied on the allocator would be right by accident rather than by construction.
//
// **Neither hw table has an assembly arm in this profile.** `cipher_sm4_ccm_hw.c:63-72` selects
// `cipher_sm4_ccm_hw_x86_64.inc`'s `hw_x86_64_sm4_ccm` when `HWSM4_CAPABLE_X86_64` reports the
// extension, and the `.inc`'s `initkey` is the same `SM4_HW_CCM_SET_KEY_FN` expansion with
// `hw_x86_64_sm4_set_key`/`hw_x86_64_sm4_encrypt` in place of the C pair. The assembly is declined
// for the reason D266 records for SM4 generally, so `ossl_prov_sm4_hw_ccm` answers the C table and
// the capability test is not transcribed: a function that always returns the same pointer would be
// a branch the crate cannot take either way.
//
// **`cipher_aria_ccm.c` and `cipher_sm4_ccm.c` are source-tree files**, so their `__FILE__` carries
// the `../../src/openssl-3.6.4/` prefix, as every other provider cipher row's here does.

/// The allocation-tracking `file` argument for the ARIA CCM rows' allocations.
const FILE_ARIA_CCM: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aria_ccm.c".as_ptr();
/// The allocation-tracking `file` argument for the SM4 CCM row's allocation.
const FILE_SM4_CCM: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_sm4_ccm.c".as_ptr();

/// `PROV_ARIA_CCM_CTX` — `cipher_aria_ccm.h:14-20`. Unlike the AES-CCM union this one has no
/// leading `unsigned char pad[16]`, so `ARIA_KEY`'s 276 bytes are the whole union's content and the
/// eight-alignment rounds them to 280: 152 + 280 = **432**, which the unit test binds (D269).
#[repr(C)]
pub(crate) struct ProvAriaCcmCtx {
    /// `PROV_CCM_CTX base; /* Must be first */`.
    pub base: ProvCcmCtx,
    /// `union { OSSL_UNION_ALIGN; ARIA_KEY ks; } ks`.
    pub ks: crate::aria::AriaKey,
}

/// `PROV_SM4_CCM_CTX` — `cipher_sm4_ccm.h:15-22`. `SM4_KEY` is 128 bytes and already a multiple of
/// eight, so the union adds no padding and this is 152 + 128 = **280**.
#[repr(C)]
pub(crate) struct ProvSm4CcmCtx {
    /// `PROV_CCM_CTX base; /* Must be first */`.
    pub base: ProvCcmCtx,
    /// `union { OSSL_UNION_ALIGN; SM4_KEY ks; } ks`.
    pub ks: crate::sm4::Sm4Key,
}

/// `ccm_aria_initkey` — `cipher_aria_ccm_hw.c:16-28`.
///
/// **The schedule setter's return value is ignored.** `cipher_aria_ccm_hw.c` does not test
/// `ossl_aria_set_encrypt_key`'s answer and answers 1 unconditionally, which is why the ARIA CCM
/// rows add no raise site even though the same setter has one in `cipher_aria_hw.c` (D270).
///
/// # Safety
/// `ctx` is a `PROV_ARIA_CCM_CTX`; `key` is readable for `keylen` bytes.
unsafe fn ccm_aria_initkey(ctx: *mut ProvCcmCtx, key: *const c_uchar, keylen: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let actx = ctx.cast::<ProvAriaCcmCtx>();
        let ks: *mut crate::aria::AriaKey = ptr::addr_of_mut!((*actx).ks);

        crate::aria::ossl_aria_set_encrypt_key(key, (keylen * 8) as c_int, ks);
        CRYPTO_ccm128_init(
            ptr::addr_of_mut!((*ctx).ccm_ctx),
            (*ctx).m as c_uint,
            (*ctx).l as c_uint,
            ks.cast(),
            aria_block_encrypt,
        );
        (*ctx).str = None;
        (*ctx).flags.set_key_set(true);
        1
    }
}

/// `ccm_sm4_initkey` — `cipher_sm4_ccm_hw.c:25-52`'s portable arm, which is the
/// `SM4_HW_CCM_SET_KEY_FN(ossl_sm4_set_key, ossl_sm4_encrypt, NULL, NULL)` expansion.
///
/// **`ossl_sm4_set_key` takes no bit count**, unlike every other schedule setter on this surface:
/// SM4 has one key size and the function's own signature says so.
///
/// # Safety
/// `ctx` is a `PROV_SM4_CCM_CTX`; `key` is readable for sixteen bytes.
unsafe fn ccm_sm4_initkey(ctx: *mut ProvCcmCtx, key: *const c_uchar, _keylen: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let actx = ctx.cast::<ProvSm4CcmCtx>();
        let ks: *mut crate::sm4::Sm4Key = ptr::addr_of_mut!((*actx).ks);

        crate::sm4::ossl_sm4_set_key(key, ks);
        CRYPTO_ccm128_init(
            ptr::addr_of_mut!((*ctx).ccm_ctx),
            (*ctx).m as c_uint,
            (*ctx).l as c_uint,
            ks.cast(),
            sm4_block_encrypt,
        );
        // `ctx->enc ? NULL : NULL` -- both arms of the authority's ternary are NULL here.
        (*ctx).str = None;
        (*ctx).flags.set_key_set(true);
        1
    }
}

/// `static const PROV_CCM_HW ccm_aria` — `cipher_aria_ccm_hw.c:30-37`.
static ARIA_CCM_HW: ProvCcmHw = ProvCcmHw {
    setkey: ccm_aria_initkey,
    setiv: ossl_ccm_generic_setiv,
    setaad: ossl_ccm_generic_setaad,
    auth_encrypt: ossl_ccm_generic_auth_encrypt,
    auth_decrypt: ossl_ccm_generic_auth_decrypt,
    gettag: ossl_ccm_generic_gettag,
};

/// `static const PROV_CCM_HW ccm_sm4` — `cipher_sm4_ccm_hw.c:54-61`.
static SM4_CCM_HW: ProvCcmHw = ProvCcmHw {
    setkey: ccm_sm4_initkey,
    setiv: ossl_ccm_generic_setiv,
    setaad: ossl_ccm_generic_setaad,
    auth_encrypt: ossl_ccm_generic_auth_encrypt,
    auth_decrypt: ossl_ccm_generic_auth_decrypt,
    gettag: ossl_ccm_generic_gettag,
};

/// `const PROV_CCM_HW *ossl_prov_aria_hw_ccm(size_t keybits)` — `cipher_aria_ccm_hw.c:38-41`.
/// ARIA has one CCM table and ignores `keybits`.
///
fn ossl_prov_aria_hw_ccm(_keybits: usize) -> *const ProvCcmHw {
    ptr::addr_of!(ARIA_CCM_HW)
}

#[cfg(test)]
const _: fn(usize) -> *const ProvCcmHw = ossl_prov_aria_hw_ccm;

/// `const PROV_CCM_HW *ossl_prov_sm4_hw_ccm(size_t keybits)` — `cipher_sm4_ccm_hw_x86_64.inc:28-34`.
/// The C table is the answer on both sides of the extension test this profile declines.
///
fn ossl_prov_sm4_hw_ccm(_keybits: usize) -> *const ProvCcmHw {
    ptr::addr_of!(SM4_CCM_HW)
}

#[cfg(test)]
const _: fn(usize) -> *const ProvCcmHw = ossl_prov_sm4_hw_ccm;

/// `aria_ccm_newctx` — `cipher_aria_ccm.c:18-29`.
///
/// # Safety
/// The dispatch contract.
unsafe fn aria_ccm_newctx(_provctx: *mut c_void, keybits: usize) -> *mut c_void {
    // SAFETY: the caller's contract; `ossl_ccm_initctx` writes only within the allocation.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        // The context block, allocated through the crate's allocator seam and owned by `ctx`
        // until it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvAriaCcmCtx>::new() else {
            return ptr::null_mut();
        };
        ossl_ccm_initctx(ctx.as_ptr().cast(), keybits, ossl_prov_aria_hw_ccm(keybits));
        ctx.into_raw().cast()
    }
}

/// `aria_ccm_dupctx` — `cipher_aria_ccm.c:31-44`. The shallow copy's `ccm_ctx.key` still points at
/// the *original* schedule, so it is re-pointed at the copy's own.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aria_ccm_dupctx(provctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        let ctx = provctx.cast::<ProvAriaCcmCtx>();
        if ctx.is_null() {
            return ptr::null_mut();
        }
        let dupctx = CRYPTO_memdup(
            provctx,
            core::mem::size_of::<ProvAriaCcmCtx>(),
            FILE_ARIA_CCM,
            LINE,
        );
        if dupctx.is_null() {
            return ptr::null_mut();
        }
        let dup = dupctx.cast::<ProvAriaCcmCtx>();
        (*dup)
            .base
            .ccm_ctx
            .repoint_key(ptr::addr_of_mut!((*dup).ks).cast());

        dupctx
    }
}

/// `aria_ccm_freectx` — `cipher_aria_ccm.c:46-51`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aria_ccm_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAriaCcmCtx>::from_raw(vctx.cast())) };
}

/// `sm4_ccm_newctx` — `cipher_sm4_ccm.c:18-29`.
///
/// # Safety
/// The dispatch contract.
unsafe fn sm4_ccm_newctx(_provctx: *mut c_void, keybits: usize) -> *mut c_void {
    // SAFETY: the caller's contract; `ossl_ccm_initctx` writes only within the allocation.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        // The context block, allocated through the crate's allocator seam and owned by `ctx`
        // until it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvSm4CcmCtx>::new() else {
            return ptr::null_mut();
        };
        ossl_ccm_initctx(ctx.as_ptr().cast(), keybits, ossl_prov_sm4_hw_ccm(keybits));
        ctx.into_raw().cast()
    }
}

/// `sm4_ccm_dupctx` — `cipher_sm4_ccm.c:31-44`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_ccm_dupctx(provctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        let ctx = provctx.cast::<ProvSm4CcmCtx>();
        if ctx.is_null() {
            return ptr::null_mut();
        }
        let dupctx = CRYPTO_memdup(
            provctx,
            core::mem::size_of::<ProvSm4CcmCtx>(),
            FILE_SM4_CCM,
            LINE,
        );
        if dupctx.is_null() {
            return ptr::null_mut();
        }
        let dup = dupctx.cast::<ProvSm4CcmCtx>();
        (*dup)
            .base
            .ccm_ctx
            .repoint_key(ptr::addr_of_mut!((*dup).ks).cast());

        dupctx
    }
}

/// `sm4_ccm_freectx` — `cipher_sm4_ccm.c:46-51`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_ccm_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvSm4CcmCtx>::from_raw(vctx.cast())) };
}

// `IMPLEMENT_aead_cipher(aria, ccm, CCM, AEAD_FLAGS, <kbits>, 8, 96)` — `cipher_aria_ccm.c:53-58`,
// and `IMPLEMENT_aead_cipher(sm4, ccm, CCM, AEAD_FLAGS, 128, 8, 96)` — `cipher_sm4_ccm.c:53`.
ccm_row!(
    aria128ccm_newctx,
    aria128ccm_get_params,
    ARIA128CCM_FUNCTIONS,
    128,
    aria_ccm_newctx,
    aria_ccm_freectx,
    aria_ccm_dupctx
);
ccm_row!(
    aria192ccm_newctx,
    aria192ccm_get_params,
    ARIA192CCM_FUNCTIONS,
    192,
    aria_ccm_newctx,
    aria_ccm_freectx,
    aria_ccm_dupctx
);
ccm_row!(
    aria256ccm_newctx,
    aria256ccm_get_params,
    ARIA256CCM_FUNCTIONS,
    256,
    aria_ccm_newctx,
    aria_ccm_freectx,
    aria_ccm_dupctx
);
ccm_row!(
    sm4128ccm_newctx,
    sm4128ccm_get_params,
    SM4128CCM_FUNCTIONS,
    128,
    sm4_ccm_newctx,
    sm4_ccm_freectx,
    sm4_ccm_dupctx
);

// ---------------------------------------------------------------------------------------------
// `cipher_aes_siv.c` / `cipher_aes_siv_hw.c` — the three AES-SIV rows
// ---------------------------------------------------------------------------------------------

// SIV is not a mode over the generic engine: the row is a thin shell over the landed
// `crypto/modes/siv128.c` transcription (`src/modes/siv128.rs`), which itself drives the crate's
// own CMAC and AES-CTR through EVP. What the shell owns is the **key split** (a 2n-octet key is n
// octets of CMAC key and n octets of CTR key), the two fetches that split implies, the tag
// get/set pair, and the `speed` parameter that lifts S2V's one-operation limit.
//
// Two things are worth reading twice. `siv_init` **ignores `iv` and `ivlen` entirely** — SIV's
// synthetic IV is the tag, so there is nothing for a caller's IV to do, and the row's `ivbits`
// is 0 — and the `UPDATE` and `CIPHER` dispatch entries are the *same function* (the authority's
// `#define siv_stream_update siv_cipher`), because the AAD arm is selected by `out == NULL`
// rather than by a separate call.

/// `SIV_FLAGS` — `cipher_aes_siv.c:32`, which is `AEAD_FLAGS` (`prov/ciphercommon_aead.h:16`).
const AES_SIV_FLAGS: u64 = PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_CUSTOM_IV;
/// `EVP_CIPH_SIV_MODE` — `include/openssl/evp.h:321`.
const EVP_CIPH_SIV_MODE: c_uint = 0x10004;
/// The SIV rows' `blkbits` — `cipher_aes_siv.c:258-260`'s sixth argument.
const AES_SIV_BLOCK_BITS: usize = 8;
/// The SIV rows' `ivbits` — `cipher_aes_siv.c:258-260`'s seventh argument, and 0 is the point.
const AES_SIV_IV_BITS: usize = 0;
/// `OSSL_CIPHER_PARAM_SPEED` — `core_names.h:208` (`"speed"`).
const OSSL_CIPHER_PARAM_SPEED: *const c_char = c"speed".as_ptr();

/// `PROV_AES_SIV_CTX` — `cipher_aes_siv.h:26-37`, with `enc` as the `unsigned int : 1` run's own
/// allocation unit (as in `ProvAesOcbCtx`).
#[repr(C)]
pub(crate) struct ProvAesSivCtx {
    /// `unsigned int mode`.
    pub mode: c_uint,
    /// `unsigned int enc : 1`.
    pub enc: c_uint,
    /// `size_t keylen` — the input key length, **twice** the underlying cipher's.
    pub keylen: usize,
    /// `size_t taglen` — `SIV_LEN`, and not settable.
    pub taglen: usize,
    /// `SIV128_CONTEXT siv` — the embedded `src/modes/siv128.rs` context.
    pub siv: Siv128Context,
    /// `EVP_CIPHER *ctr` — fetched, so it must be freed.
    pub ctr: *mut EvpCipher,
    /// `EVP_CIPHER *cbc` — fetched, so it must be freed.
    pub cbc: *mut EvpCipher,
    /// `const PROV_CIPHER_HW_AES_SIV *hw`.
    pub hw: *const ProvSivHw,
    /// `OSSL_LIB_CTX *libctx`.
    pub libctx: *mut c_void,
}

/// `PROV_CIPHER_HW_AES_SIV` — `cipher_aes_siv.h:16-23`.
pub(crate) struct ProvSivHw {
    /// `int (*initkey)(void *ctx, const uint8_t *key, size_t keylen)`.
    pub initkey: unsafe fn(*mut c_void, *const c_uchar, usize) -> c_int,
    /// `int (*cipher)(void *ctx, unsigned char *out, const unsigned char *in, size_t len)`.
    pub cipher: unsafe fn(*mut c_void, *mut c_uchar, *const c_uchar, usize) -> c_int,
    /// `void (*setspeed)(void *ctx, int speed)`.
    pub setspeed: unsafe fn(*mut c_void, c_int),
    /// `int (*settag)(void *ctx, const unsigned char *tag, size_t tagl)`.
    pub settag: unsafe fn(*mut c_void, *const c_uchar, usize) -> c_int,
    /// `void (*cleanup)(void *ctx)`.
    pub cleanup: unsafe fn(*mut c_void),
    /// `int (*dupctx)(void *src, void *dst)`.
    pub dupctx: unsafe fn(*mut c_void, *mut c_void) -> c_int,
}

/// The allocation-tracking `file` argument for this section's allocations: `cipher_aes_siv.c`.
const FILE_SIV: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aes_siv.c".as_ptr();

/// `aes_siv_newctx` — `cipher_aes_siv.c:37-54`.
///
/// `keybits` is already the **doubled** value: `IMPLEMENT_cipher`'s `newctx` wrapper passes
/// `2 * kbits`, so `AES-128-SIV` arrives as 256 and `ctx->keylen` is 32.
///
/// **SIV sets `ctx->libctx` at `newctx`, not at `initkey`, and that is why this assignment is
/// load-bearing.** `aes_siv_initkey` is the row's own (`cipher_aes_siv_hw.c`), so it never reaches
/// `ossl_cipher_generic_initkey`'s `if (provctx != NULL) ctx->libctx = PROV_LIBCTX_OF(provctx)`:
/// nothing else in this row would set the field. It is read by `aes_siv_initkey`'s two
/// `EVP_CIPHER_fetch(ctx->libctx, …)` calls and by the `EVP_MAC_fetch(libctx, "CMAC", NULL)` inside
/// `ossl_siv128_init`, so a NULL here does not fail the operation — it silently redirects both
/// sub-fetches into the **global** `OSSL_LIB_CTX`, and the row's ciphertext is unchanged. That is
/// the divergence `RT-CIPHER`'s `defltsiv.libctx.*` arm makes observable, and the default
/// provider now publishes a real `PROV_CTX` (D241), so the macro's argument is no longer NULL.
///
/// # Safety
/// The dispatch contract.
unsafe fn aes_siv_newctx(
    provctx: *mut c_void,
    keybits: usize,
    mode: c_uint,
    _flags: u64,
) -> *mut c_void {
    // SAFETY: the caller's contract; `ossl_siv128_init` is only reached through `siv_init`.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        // The context block, allocated through the crate's allocator seam and owned by `owner`
        // until it is handed to the caller below.
        let Some(owner) = OwnedCtx::<ProvAesSivCtx>::new() else {
            return ptr::null_mut();
        };
        let ctx = owner.as_ptr();
        (*ctx).taglen = SIV_LEN;
        (*ctx).mode = mode;
        (*ctx).keylen = keybits / 8;
        (*ctx).hw = ossl_prov_cipher_hw_aes_siv();
        /* Unconditional, as the authority's line is: `PROV_LIBCTX_OF` is itself NULL-safe. */
        (*ctx).libctx = crate::provider::ctx::prov_libctx_of(provctx);
        owner.into_raw().cast()
    }
}

/// `aes_siv_freectx` — `cipher_aes_siv.c:56-63`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_siv_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAesSivCtx>::from_raw(vctx.cast())) };
}

/// `siv_dupctx` — `cipher_aes_siv.c:65-82`. The copy is made by the hw's `dupctx`, which
/// up-refs the two ciphers and repairs the embedded context's pointers.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn siv_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }

        let in_ = vctx.cast::<ProvAesSivCtx>();
        // The copy, allocated through the crate's allocator seam; if the hardware duplicate fails
        // it is released through the owner's `Drop` (the authority's plain `CRYPTO_free`).
        let Some(ret) = OwnedRaw::<ProvAesSivCtx>::adopt(
            CRYPTO_malloc(core::mem::size_of::<ProvAesSivCtx>(), FILE_SIV, LINE).cast(),
        ) else {
            return ptr::null_mut();
        };
        if ((*(*in_).hw).dupctx)(vctx, ret.as_ptr().cast()) == 0 {
            return ptr::null_mut();
        }
        ret.into_raw().cast()
    }
}

/// `siv_init` — `cipher_aes_siv.c:84-103`. `iv`/`ivlen` are accepted and ignored; the key
/// length must be the row's own, and `keylen` handed to the hw is `ctx->keylen` (the whole
/// doubled key) rather than the caller's argument, which is the same value by then.
///
/// # Safety
/// The dispatch contract.
unsafe fn siv_init(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    _iv: *const c_uchar,
    _ivlen: usize,
    params: *const OsslParam,
    enc: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();

        if is_running() == 0 {
            return 0;
        }

        (*ctx).enc = c_uint::from(enc != 0);

        if !key.is_null() {
            if keylen != (*ctx).keylen {
                return fail_at(&err_sites::PROV_CIPHER_AES_SIV_90);
            }
            if ((*(*ctx).hw).initkey)(vctx, key, (*ctx).keylen) == 0 {
                return 0;
            }
        }
        aes_siv_set_ctx_params(vctx, params)
    }
}

/// `siv_einit` — `cipher_aes_siv.c:105-111`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn siv_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { siv_init(vctx, key, keylen, iv, ivlen, params, 1) }
}

/// `siv_dinit` — `cipher_aes_siv.c:113-119`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn siv_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { siv_init(vctx, key, keylen, iv, ivlen, params, 0) }
}

/// `siv_cipher` — `cipher_aes_siv.c:121-140`, and the `UPDATE` entry as well.
///
/// The `out != NULL` guard on the size check matters: the AAD call passes `out == NULL` and the
/// final call passes `in == NULL`, and neither is a buffered write to be sized.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn siv_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();

        if is_running() == 0 {
            return 0;
        }

        if !out.is_null() && outsize < inl {
            return fail_at(&err_sites::PROV_CIPHER_AES_SIV_122);
        }

        if ((*(*ctx).hw).cipher)(vctx, out, in_, inl) <= 0 {
            return 0;
        }

        if !outl.is_null() {
            *outl = inl;
        }
        1
    }
}

/// `siv_stream_final` — `cipher_aes_siv.c:142-155`. The final call is the hw's `cipher` with a
/// NULL input, which is `ossl_siv128_finish` — the tag computed by the encryption, or the
/// verdict on the tag the decryption verified.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn siv_stream_final(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();

        if is_running() == 0 {
            return 0;
        }

        if ((*(*ctx).hw).cipher)(vctx, out, ptr::null(), 0) == 0 {
            return 0;
        }

        if !outl.is_null() {
            *outl = 0;
        }
        1
    }
}

/// `aes_siv_get_ctx_params` — `cipher_aes_siv.c:157-183`.
///
/// The tag arm refuses three different things with one reason: a decryption context has no tag
/// to hand back, a size that is not `taglen` is wrong, and a `set_octet_string` failure is the
/// caller's buffer.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_siv_get_ctx_params(vctx: *mut c_void, params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() && (*p).data_type == OSSL_PARAM_OCTET_STRING {
            let refuse = (*ctx).enc == 0
                || (*p).data_size != (*ctx).taglen
                || crate::params::OSSL_PARAM_set_octet_string(
                    p,
                    ptr::addr_of!((*ctx).siv.tag).cast::<c_void>(),
                    (*ctx).taglen,
                ) == 0;
            if refuse {
                return fail_at(&err_sites::PROV_CIPHER_AES_SIV_161);
            }
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).taglen) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_SIV_167);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).keylen) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_SIV_172);
        }
        1
    }
}

/// `cipher_siv_known_gettable_ctx_params` — `cipher_aes_siv.c:185-190`.
static SIV_GETTABLE_CTX_PARAMS: [OsslParam; 4] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    END,
];

/// `aes_siv_gettable_ctx_params` — `cipher_aes_siv.c:191-196`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn aes_siv_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    SIV_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `aes_siv_set_ctx_params` — `cipher_aes_siv.c:198-233`.
///
/// Three asymmetries are contract rather than accident: a tag on an **encryption** context is
/// ignored with success (`return 1`, not a refusal); a `keylen` that differs from the row's is a
/// bare `return 0` with **no raise**; and the function always ends by resetting
/// `sctx->final_ret` to `-1`, which is what makes a re-init of a used context behave like a new
/// one.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_siv_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();
        let mut speed: c_uint = 0;

        if ossl_param_is_empty(params) {
            return 1;
        }

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() {
            if (*ctx).enc != 0 {
                return 1;
            }
            if (*p).data_type != OSSL_PARAM_OCTET_STRING
                || ((*(*ctx).hw).settag)(vctx, (*p).data.cast::<c_uchar>(), (*p).data_size) == 0
            {
                return fail_at(&err_sites::PROV_CIPHER_AES_SIV_206);
            }
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_SPEED);
        if !p.is_null() {
            if crate::params::OSSL_PARAM_get_uint(p, &mut speed) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_SIV_213);
            }
            ((*(*ctx).hw).setspeed)(vctx, speed as c_int);
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() {
            let mut keylen = 0usize;

            if crate::params::OSSL_PARAM_get_size_t(p, &mut keylen) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_SIV_223);
            }
            /* The key length can not be modified */
            if keylen != (*ctx).keylen {
                return 0;
            }
        }
        (*ctx).siv.final_ret = -1;

        1
    }
}

/// `cipher_siv_known_settable_ctx_params` — `cipher_aes_siv.c:235-241`.
static SIV_SETTABLE_CTX_PARAMS: [OsslParam; 4] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_uint(OSSL_CIPHER_PARAM_SPEED),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    END,
];

/// `aes_siv_settable_ctx_params` — `cipher_aes_siv.c:242-247`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn aes_siv_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    SIV_SETTABLE_CTX_PARAMS.as_ptr()
}

// ---------------------------------------------------------------------------------------------
// `cipher_aes_siv_hw.c` — the portable arm
// ---------------------------------------------------------------------------------------------

/// `aes_siv_initkey` — `cipher_aes_siv_hw.c:18-58`: free any previous ciphers, fetch the
/// CBC/CTR pair for **half** the key, and hand the whole key to `ossl_siv128_init` with the half
/// length.
///
/// The `default: break` arm leaves both fetches NULL, which the following test turns into a 0.
///
/// # Safety
/// The `PROV_CIPHER_HW_AES_SIV::initkey` contract; `ctx` is a `PROV_AES_SIV_CTX` and `key` is
/// readable for `keylen` bytes.
unsafe fn aes_siv_initkey(vctx: *mut c_void, key: *const c_uchar, keylen: usize) -> c_int {
    // SAFETY: the caller's contract; `vctx` is a `PROV_AES_SIV_CTX`.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();
        let klen = keylen / 2;
        let libctx = (*ctx).libctx;
        let propq: *const c_char = ptr::null();

        EVP_CIPHER_free((*ctx).cbc);
        EVP_CIPHER_free((*ctx).ctr);
        (*ctx).cbc = ptr::null_mut();
        (*ctx).ctr = ptr::null_mut();

        match klen {
            16 => {
                (*ctx).cbc = EVP_CIPHER_fetch(libctx, c"AES-128-CBC".as_ptr(), propq);
                (*ctx).ctr = EVP_CIPHER_fetch(libctx, c"AES-128-CTR".as_ptr(), propq);
            }
            24 => {
                (*ctx).cbc = EVP_CIPHER_fetch(libctx, c"AES-192-CBC".as_ptr(), propq);
                (*ctx).ctr = EVP_CIPHER_fetch(libctx, c"AES-192-CTR".as_ptr(), propq);
            }
            32 => {
                (*ctx).cbc = EVP_CIPHER_fetch(libctx, c"AES-256-CBC".as_ptr(), propq);
                (*ctx).ctr = EVP_CIPHER_fetch(libctx, c"AES-256-CTR".as_ptr(), propq);
            }
            _ => {}
        }
        if (*ctx).cbc.is_null() || (*ctx).ctr.is_null() {
            return 0;
        }
        /*
         * klen is the length of the underlying cipher, not the input key,
         * which should be twice as long
         */
        ossl_siv128_init(
            ptr::addr_of_mut!((*ctx).siv),
            key,
            klen as c_int,
            (*ctx).cbc,
            (*ctx).ctr,
            libctx,
            propq,
        )
    }
}

/// `aes_siv_dupctx` — `cipher_aes_siv_hw.c:61-79`. The ciphers are up-ref'd *before* the struct
/// copy, so the copy owns them too; the embedded context's three pointers are then cleared and
/// rebuilt by `ossl_siv128_copy_ctx`, which is the whole reason they are cleared.
///
/// # Safety
/// The `PROV_CIPHER_HW_AES_SIV::dupctx` contract; `in_vctx` and `out_vctx` are live
/// `PROV_AES_SIV_CTX`es. A self-duplicate returns 0 before acquiring anything, because the struct
/// copy would clear the source's embedded pointers.
unsafe fn aes_siv_dupctx(in_vctx: *mut c_void, out_vctx: *mut c_void) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let in_ = in_vctx.cast::<ProvAesSivCtx>();
        let out = out_vctx.cast::<ProvAesSivCtx>();

        if core::ptr::eq(in_, out) {
            return 0;
        }

        if !(*in_).cbc.is_null() && EVP_CIPHER_up_ref((*in_).cbc) == 0 {
            return 0;
        }
        if !(*in_).ctr.is_null() && EVP_CIPHER_up_ref((*in_).ctr) == 0 {
            EVP_CIPHER_free((*in_).cbc);
            return 0;
        }

        // SAFETY: the bitwise copy C's `*out = *in` performs; both are live `PROV_AES_SIV_CTX`es
        // and the identity case was refused above.
        ptr::copy(in_, out, 1);
        (*out).siv.cipher_ctx = ptr::null_mut();
        (*out).siv.mac_ctx_init = ptr::null_mut();
        (*out).siv.mac = ptr::null_mut();
        if ossl_siv128_copy_ctx(ptr::addr_of_mut!((*out).siv), ptr::addr_of_mut!((*in_).siv)) == 0 {
            // The caller releases the failed duplicate with a plain `CRYPTO_free` (`OwnedRaw`),
            // which does not run `aes_siv_cleanup`. Release everything this attempt acquired:
            // the two cipher references and the partially built embedded context. On every
            // failure return of `ossl_siv128_copy_ctx`, `siv.mac` is either NULL or the source's
            // unowned pointer, so it is deliberately not freed here.
            EVP_MAC_CTX_free((*out).siv.mac_ctx_init);
            EVP_CIPHER_CTX_free((*out).siv.cipher_ctx);
            EVP_CIPHER_free((*out).cbc);
            EVP_CIPHER_free((*out).ctr);
            return 0;
        }

        1
    }
}

/// `aes_siv_settag` — `cipher_aes_siv_hw.c:81-87`.
///
/// # Safety
/// The `PROV_CIPHER_HW_AES_SIV::settag` contract.
unsafe fn aes_siv_settag(vctx: *mut c_void, tag: *const c_uchar, tagl: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();
        ossl_siv128_set_tag(ptr::addr_of_mut!((*ctx).siv), tag, tagl)
    }
}

/// `aes_siv_setspeed` — `cipher_aes_siv_hw.c:89-95`.
///
/// # Safety
/// The `PROV_CIPHER_HW_AES_SIV::setspeed` contract.
unsafe fn aes_siv_setspeed(vctx: *mut c_void, speed: c_int) {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();
        ossl_siv128_speed(ptr::addr_of_mut!((*ctx).siv), speed);
    }
}

/// `aes_siv_cleanup` — `cipher_aes_siv_hw.c:97-105`.
///
/// # Safety
/// The `PROV_CIPHER_HW_AES_SIV::cleanup` contract.
unsafe fn aes_siv_cleanup(vctx: *mut c_void) {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();
        ossl_siv128_cleanup(ptr::addr_of_mut!((*ctx).siv));
        EVP_CIPHER_free((*ctx).cbc);
        EVP_CIPHER_free((*ctx).ctr);
    }
}

/// `aes_siv_cipher` — `cipher_aes_siv_hw.c:107-125`. The three arms are the whole SIV protocol:
/// a NULL input is the finish, a NULL output is AAD, and anything else is the payload — through
/// `ossl_siv128_encrypt` or `ossl_siv128_decrypt` depending on the direction. Note that the
/// underlying answers are `-1`-or-`0` (`final_ret`) and `0`-or-`1`, so the comparisons are `== 0`
/// and `> 0` respectively rather than a uniform truth test.
///
/// # Safety
/// The `PROV_CIPHER_HW_AES_SIV::cipher` contract.
unsafe fn aes_siv_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesSivCtx>();
        let sctx = ptr::addr_of_mut!((*ctx).siv);

        /* EncryptFinal or DecryptFinal */
        if in_.is_null() {
            return c_int::from(ossl_siv128_finish(sctx) == 0);
        }

        /* Deal with associated data */
        if out.is_null() {
            return c_int::from(ossl_siv128_aad(sctx, in_, len) == 1);
        }

        if (*ctx).enc != 0 {
            return c_int::from(ossl_siv128_encrypt(sctx, in_, out, len) > 0);
        }

        c_int::from(ossl_siv128_decrypt(sctx, in_, out, len) > 0)
    }
}

/// `static const PROV_CIPHER_HW_AES_SIV aes_siv_hw` — `cipher_aes_siv_hw.c:127-134`.
static AES_SIV_HW: ProvSivHw = ProvSivHw {
    initkey: aes_siv_initkey,
    cipher: aes_siv_cipher,
    setspeed: aes_siv_setspeed,
    settag: aes_siv_settag,
    cleanup: aes_siv_cleanup,
    dupctx: aes_siv_dupctx,
};

/// `const PROV_CIPHER_HW_AES_SIV *ossl_prov_cipher_hw_aes_siv(size_t keybits)` —
/// `cipher_aes_siv_hw.c:136-139`. The authority has one arm for all key lengths; the AES-NI
/// machinery is inside the fetched AES method, not here.
fn ossl_prov_cipher_hw_aes_siv() -> *const ProvSivHw {
    ptr::addr_of!(AES_SIV_HW)
}

/// `IMPLEMENT_cipher` — `cipher_aes_siv.c:249-306`, the three AES-SIV rows' dispatch tables.
///
/// Each has fourteen entries, and `UPDATE` and `CIPHER` are the *same* function pointer because
/// the authority's `#define siv_stream_update siv_cipher` makes them one. As with `ccm_row!`,
/// the expansion writes only `pub(crate)` items and a `'static` table.
macro_rules! siv_row {
    ($newctx:ident, $getparams:ident, $table:ident, $kbits:expr) => {
        unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
            // SAFETY: the dispatch contract.
            unsafe { aes_siv_newctx(provctx, 2 * $kbits, EVP_CIPH_SIV_MODE, AES_SIV_FLAGS) }
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe {
                ossl_cipher_generic_get_params(
                    params,
                    EVP_CIPH_SIV_MODE,
                    AES_SIV_FLAGS,
                    2 * $kbits,
                    AES_SIV_BLOCK_BITS,
                    AES_SIV_IV_BITS,
                )
            }
        }

        pub(crate) static $table: [OsslDispatch; 15] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: aes_siv_freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: siv_dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: siv_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: siv_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: siv_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: siv_stream_final as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
                function: siv_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: aes_siv_get_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: aes_siv_gettable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: aes_siv_set_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: aes_siv_settable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

siv_row!(
    aes128siv_newctx,
    aes128siv_get_params,
    AES128SIV_FUNCTIONS,
    128
);
siv_row!(
    aes192siv_newctx,
    aes192siv_get_params,
    AES192SIV_FUNCTIONS,
    192
);
siv_row!(
    aes256siv_newctx,
    aes256siv_get_params,
    AES256SIV_FUNCTIONS,
    256
);

// ---------------------------------------------------------------------------------------------
// `cipher_null.c`
// ---------------------------------------------------------------------------------------------

/// `PROV_CIPHER_NULL_CTX` — `cipher_null.c:18-22`.
#[repr(C)]
struct ProvNullCtx {
    /// `int enc`.
    enc: c_int,
    /// `size_t tlsmacsize`.
    tlsmacsize: usize,
    /// `const unsigned char *tlsmac`.
    tlsmac: *const c_uchar,
}

/// `null_newctx` — `cipher_null.c:24-31`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn null_newctx(_provctx: *mut c_void) -> *mut c_void {
    if is_running() == 0 {
        return ptr::null_mut();
    }
    // The context block, allocated through the crate's allocator seam; it is handed to the caller
    // as this function's result, so no owner outlives it.
    match OwnedCtx::<ProvNullCtx>::new() {
        Some(ctx) => ctx.into_raw().cast(),
        None => ptr::null_mut(),
    }
}

/// `null_freectx` — `cipher_null.c:33-37`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn null_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvNullCtx>::from_raw(vctx.cast())) };
}

/// `null_einit` — `cipher_null.c:39-51`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn null_einit(
    vctx: *mut c_void,
    _key: *const c_uchar,
    _keylen: usize,
    _iv: *const c_uchar,
    _ivlen: usize,
    _params: *const OsslParam,
) -> c_int {
    if is_running() == 0 {
        return fail();
    }
    // SAFETY: the caller's contract.
    unsafe {
        (*vctx.cast::<ProvNullCtx>()).enc = 1;
    }
    1
}

/// `null_dinit` — `cipher_null.c:53-62`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn null_dinit(
    _vctx: *mut c_void,
    _key: *const c_uchar,
    _keylen: usize,
    _iv: *const c_uchar,
    _ivlen: usize,
    _params: *const OsslParam,
) -> c_int {
    if is_running() == 0 {
        return fail();
    }
    1
}

/// `null_cipher` — `cipher_null.c:64-89`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn null_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return fail();
        }
        let ctx = vctx.cast::<ProvNullCtx>();
        let mut inl = inl;
        if (*ctx).enc == 0 && (*ctx).tlsmacsize > 0 {
            if inl < (*ctx).tlsmacsize {
                return fail();
            }
            (*ctx).tlsmac = in_.add(inl - (*ctx).tlsmacsize);
            inl -= (*ctx).tlsmacsize;
        }
        if outsize < inl {
            return fail();
        }
        if !out.is_null() && in_ != out {
            ptr::copy_nonoverlapping(in_, out, inl);
        }
        *outl = inl;
        1
    }
}

/// `null_final` — `cipher_null.c:91-100`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn null_final(
    _vctx: *mut c_void,
    _out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    if is_running() == 0 {
        return fail();
    }
    // SAFETY: the out-parameter is the caller's.
    unsafe {
        *outl = 0;
    }
    1
}

/// `null_get_params` — `cipher_null.c:102-106`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn null_get_params(params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { ossl_cipher_generic_get_params(params, 0, 0, 0, 8, 0) }
}

/// `null_known_gettable_ctx_params` — `cipher_null.c:108-113`.
static NULL_GETTABLE_CTX_PARAMS: [OsslParam; 4] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC),
    END,
];

/// `null_gettable_ctx_params` — `cipher_null.c:115-120`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn null_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    NULL_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `null_get_ctx_params` — `cipher_null.c:122-145`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn null_get_ctx_params(vctx: *mut c_void, params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvNullCtx>();
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, 0) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_NULL_130);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, 0) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_NULL_135);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS_MAC);
        if !p.is_null()
            && crate::params::OSSL_PARAM_set_octet_ptr(p, (*ctx).tlsmac.cast(), (*ctx).tlsmacsize)
                == 0
        {
            return fail_at(&err_sites::PROV_CIPHER_NULL_141);
        }
        1
    }
}

/// `null_known_settable_ctx_params` — `cipher_null.c:147-150`.
static NULL_SETTABLE_CTX_PARAMS: [OsslParam; 2] =
    [param_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE), END];

/// `null_settable_ctx_params` — `cipher_null.c:152-157`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn null_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    NULL_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `null_set_ctx_params` — `cipher_null.c:159-174`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn null_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvNullCtx>();
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_MAC_SIZE);
        if !p.is_null() && crate::params::OSSL_PARAM_get_size_t(p, &mut (*ctx).tlsmacsize) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_NULL_168);
        }
        1
    }
}

/// `ossl_null_functions` — `cipher_null.c:176-196`.
pub(crate) static NULL_FUNCTIONS: [OsslDispatch; 15] = [
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_NEWCTX,
        function: null_newctx as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_FREECTX,
        function: null_freectx as *mut c_void,
    },
    OsslDispatch {
        function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
        function: null_newctx as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
        function: null_einit as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
        function: null_dinit as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_UPDATE,
        function: null_cipher as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_FINAL,
        function: null_final as *mut c_void,
    },
    OsslDispatch {
        function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
        function: null_cipher as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
        function: null_get_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
        function: ossl_cipher_generic_gettable_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
        function: null_get_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
        function: null_gettable_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
        function: null_set_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
        function: null_settable_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_DISPATCH_END,
        function: ptr::null_mut(),
    },
];

// =============================================================================================
// The `AES-*-CBC-HMAC-*` rows — `cipher_aes_cbc_hmac_sha.c`, `cipher_aes_cbc_hmac_sha.h`,
// `cipher_aes_cbc_hmac_sha1_hw.c`, `cipher_aes_cbc_hmac_sha256_hw.c` and the nine `*_etm_*`
// units (D274, D276)
// =============================================================================================
//
// The thirteen `ALGC(...)` rows `defltprov.c:220-245` carries are a stitched AES-CBC + HMAC over
// the TLS record layout, with `set_tls1_aad` and the `EVP_CTRL_TLS1_1_MULTIBLOCK_*` family as their
// row-specific surface. This section is the whole family on this profile.
//
// ## Why the construction is written here rather than selected from an authority arm
//
// For the four non-ETM rows the authority's `#if` arm is a stub that returns `0`/`NULL` and the
// `#else` arm -- the only implementation that exists -- calls `sha1_block_data_order` and
// `aesni_cbc_sha1_enc`, both **perlasm** (`crypto/aes/asm/aesni-sha1-x86_64.pl`). Declining the
// assembly therefore leaves the row with nothing, which inverts the pattern every earlier AES-NI
// decline used (D274). The row's contract is its observable behaviour, so the construction is
// written out: AES-CBC over the record with the MAC in the layout `set_tls1_aad` defines, the
// constant-time tag comparison, and the `multiblock` control paths.
//
// The two perlasm calls collapse into ordinary operations, and that collapse is *measured* rather
// than approximated. `aesni_cbc_sha1_enc(in, out, blocks, ks, iv, md, in+iv+off)` hashes
// `blocks*SHA_CBLOCK` bytes from `in+iv+off` into `md` while encrypting `blocks*SHA_CBLOCK` bytes
// from `in`; the `sha1_update` calls around it cover `[iv, plen)` contiguously, and the stitched
// call's own advance of `Nh`/`Nl` is what `SHA1_Update` does for the same bytes. So the pair is
// `SHA1_Update(md, in+iv, plen-iv)` followed by `AES_cbc_encrypt(in, out, len, ks, iv, 1)` -- which
// is what this section writes. The stitched form exists for speed; the bytes are the same, and AES
// and SHA touch disjoint state so their interleaving is not observable.
//
// ## The nine ETM rows are dropped by the capability filter on this profile
//
// `HWAES_CBC_HMAC_SHA1_ETM_CAPABLE` and its siblings are **aarch64-only**
// (`include/crypto/aes_platform.h:114-121`) and `AES_CBC_HMAC_SHA_ETM_CAPABLE` is defined only
// inside that block, so on x86-64 `cipher_aes_cbc_hmac_sha_etm.c:16-20` compiles the stub branch:
// every ETM dispatch table is `{ OSSL_DISPATCH_END }` and every ETM predicate returns 0. Measured
// against the pinned authority, `EVP_CIPHER_fetch` answers 1 for the four non-ETM names and 0 for
// all nine ETM ones. The nine are therefore modelled as what they are -- rows present in
// `deflt_ciphers[]` with an empty dispatch table and a predicate that refuses -- and
// `ossl_prov_cache_exported_algorithms` drops them exactly as the authority's does. D274's claim
// that "on this host the authority publishes all thirteen" was wrong; D276 records the measurement.

use crate::digest::sha1::{SHA1_Final, SHA1_Init, SHA1_Update, ShaCtx};
use crate::digest::sha2::{SHA256_Final, SHA256_Init, SHA256_Update, Sha256Ctx};
use crate::params::{
    OSSL_PARAM_get_size_t, OSSL_PARAM_get_uint, OSSL_PARAM_locate, OSSL_PARAM_locate_const,
    OSSL_PARAM_set_octet_string_or_ptr, OSSL_PARAM_set_size_t, OSSL_PARAM_set_uint,
};
use crate::rand::rand_lib::RAND_bytes_ex;
use crate::runtime::constant_time::{constant_time_ge_s, constant_time_select};

/// `NO_PAYLOAD_LENGTH` — `cipher_aes_cbc_hmac_sha.h:63`: `((size_t)-1)`.
const NO_PAYLOAD_LENGTH: usize = usize::MAX;

/// `SHA_DIGEST_LENGTH` — `include/openssl/sha.h:28`.
const SHA_DIGEST_LENGTH: usize = 20;
/// `SHA256_DIGEST_LENGTH` — `include/openssl/sha.h:50`.
const SHA256_DIGEST_LENGTH: usize = 32;
/// `SSL3_VERSION` — `include/openssl/prov_ssl.h:23`.
const SSL3_VERSION: c_uint = 0x0300;
/// `TLS1_VERSION` — `include/openssl/prov_ssl.h:24`.
const TLS1_VERSION: c_uint = 0x0301;
/// `TLS1_1_VERSION` — `include/openssl/prov_ssl.h:25`.
const TLS1_1_VERSION: c_uint = 0x0302;

/// `OSSL_CIPHER_PARAM_AEAD_MAC_KEY` — `core_names.h:178` (`"mackey"`).
const OSSL_CIPHER_PARAM_AEAD_MAC_KEY: *const c_char = c"mackey".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_MAX_BUFSIZE` — `core_names.h:216`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_MAX_BUFSIZE: *const c_char = c"tls1multi_maxbufsz".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_MAX_SEND_FRAGMENT` — `core_names.h:217`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_MAX_SEND_FRAGMENT: *const c_char =
    c"tls1multi_maxsndfrag".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE` — `core_names.h:215`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE: *const c_char =
    c"tls1multi_interleave".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD` — `core_names.h:210`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD: *const c_char = c"tls1multi_aad".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD_PACKLEN` — `core_names.h:211`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD_PACKLEN: *const c_char =
    c"tls1multi_aadpacklen".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC` — `core_names.h:212`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC: *const c_char = c"tls1multi_enc".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC_IN` — `core_names.h:213`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC_IN: *const c_char = c"tls1multi_encin".as_ptr();
/// `OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC_LEN` — `core_names.h:214`.
const OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC_LEN: *const c_char = c"tls1multi_enclen".as_ptr();

/// `-AES_BLOCK_SIZE` for an `int`, the mask both `..._set_tls1_aad` bodies and the payload-length
/// test use.
const AES_BLOCK_MASK: usize = !(AES_BLOCK_SIZE - 1);

// ---------------------------------------------------------------------------------------------
// `OPENSSL_ia32cap_P`'s two bits, which are this family's capability predicates
// ---------------------------------------------------------------------------------------------

/// `OPENSSL_ia32cap_P[1] & (1 << 25)` — `include/crypto/aes_platform.h:171`, `:185`, read
/// through [`crate::runtime::cpu::has_aes`].
///
/// **It is a runtime bit, and that is observable.** `AESNI_CAPABLE` and `AESNI_CBC_HMAC_SHA_CAPABLE`
/// are the same expression, and `ossl_cipher_capable_aes_cbc_hmac_sha1` returns it, so on a host
/// without AES-NI the four non-ETM rows are not published at all. A consumer that clears the
/// AES-NI bit through `OPENSSL_ia32cap` (in any of the documented forms) therefore drops all
/// four rows on both the authority and this crate, which is the compatibility this predicate
/// exists to preserve.
///
/// `int ossl_cipher_capable_aes_cbc_hmac_sha1(void)` — `cipher_aes_cbc_hmac_sha1_hw.c:40-43`.
extern "C" fn ossl_cipher_capable_aes_cbc_hmac_sha1() -> c_int {
    crate::runtime::cpu::has_aes() as c_int
}

/// `int ossl_cipher_capable_aes_cbc_hmac_sha256(void)` — the same predicate in its own unit.
extern "C" fn ossl_cipher_capable_aes_cbc_hmac_sha256() -> c_int {
    crate::runtime::cpu::has_aes() as c_int
}

/// `int ossl_cipher_capable_aes_cbc_hmac_sha1_etm(void)` — `cipher_aes_cbc_hmac_sha1_etm_hw.c:13-16`,
/// the `#if !defined(AES_CBC_HMAC_SHA_ETM_CAPABLE)` stub this profile compiles.
///
/// The three ETM predicates are **not** the AES-NI bit. `HWAES_CBC_HMAC_SHA*_ETM_CAPABLE` is
/// aarch64-only (`aes_platform.h:116-118`), so on x86-64 the hw files' `#else` arm does not exist
/// and each predicate is the constant 0. Its observable is the fetch, and all nine rows are dropped.
extern "C" fn ossl_cipher_capable_aes_cbc_hmac_sha1_etm() -> c_int {
    0
}

/// `int ossl_cipher_capable_aes_cbc_hmac_sha256_etm(void)` — the same stub.
extern "C" fn ossl_cipher_capable_aes_cbc_hmac_sha256_etm() -> c_int {
    0
}

/// `int ossl_cipher_capable_aes_cbc_hmac_sha512_etm(void)` — the same stub.
extern "C" fn ossl_cipher_capable_aes_cbc_hmac_sha512_etm() -> c_int {
    0
}

// ---------------------------------------------------------------------------------------------
// The contexts — `cipher_aes_cbc_hmac_sha.h:43-65`
// ---------------------------------------------------------------------------------------------

/// `PROV_AES_HMAC_SHA_CTX` — `cipher_aes_cbc_hmac_sha.h:43-56`.
///
/// Measured by `courts/layout/measure-cbc-hmac-ctxs.c`: **504** bytes, with `ks` at 192 (the
/// eight-aligned `AES_KEY` union -- 244 bytes of `AES_KEY` in 248 of object, D269),
/// `payload_length` at 440, `aux` at 448, `hw` at 464 and the four multiblock members and
/// `tls_aad_pad` from 472 to 504.
#[repr(C)]
pub(crate) struct ProvAesHmacShaCtx {
    /// `PROV_CIPHER_CTX base`.
    pub base: ProvCipherCtx,
    /// `AES_KEY ks`.
    pub ks: AesKeyUnion,
    /// `size_t payload_length` — the AAD length in the decrypt case, `NO_PAYLOAD_LENGTH` otherwise.
    pub payload_length: usize,
    /// `union { unsigned int tls_ver; unsigned char tls_aad[16]; } aux`.
    ///
    /// The sixteen bytes, because both members are read at offset zero and never at the same time:
    /// `set_tls1_aad`'s encrypting arm writes the version as a 32-bit word there and its decrypting
    /// arm `memcpy`s the thirteen-byte AAD over it. `aux_tls_ver`/`aux_set_tls_ver` are the word
    /// accessors the cipher body uses; the AAD bytes are read directly.
    pub aux: [c_uchar; 16],
    /// `const PROV_CIPHER_HW_AES_HMAC_SHA *hw` — the extended vtable, which is `base.hw` under a
    /// wider type. `base_init` is what makes the two agree.
    pub hw: *const ProvCipherHwAesHmacSha,
    /// `unsigned int multiblock_interleave`.
    pub multiblock_interleave: c_uint,
    /// `unsigned int multiblock_aad_packlen`.
    pub multiblock_aad_packlen: c_uint,
    /// `size_t multiblock_max_send_fragment`.
    pub multiblock_max_send_fragment: usize,
    /// `size_t multiblock_encrypt_len`.
    pub multiblock_encrypt_len: usize,
    /// `size_t tls_aad_pad`.
    pub tls_aad_pad: usize,
}

/// `PROV_AES_HMAC_SHA1_CTX` — `cipher_aes_cbc_hmac_sha.h:58-61`. Measured **792** bytes, the three
/// `SHA_CTX` members at 504, 600 and 696.
#[repr(C)]
pub(crate) struct ProvAesHmacSha1Ctx {
    /// `PROV_AES_HMAC_SHA_CTX base_ctx`.
    pub base_ctx: ProvAesHmacShaCtx,
    /// `SHA_CTX head` — the HMAC inner state, seeded with the ipad block.
    pub head: ShaCtx,
    /// `SHA_CTX tail` — the HMAC outer state, seeded with the opad block.
    pub tail: ShaCtx,
    /// `SHA_CTX md` — the running state the record's payload is hashed into.
    pub md: ShaCtx,
}

/// `PROV_AES_HMAC_SHA256_CTX` — `cipher_aes_cbc_hmac_sha.h:63-65`. Measured **840** bytes, the
/// three `SHA256_CTX` members at 504, 616 and 728.
#[repr(C)]
pub(crate) struct ProvAesHmacSha256Ctx {
    /// `PROV_AES_HMAC_SHA_CTX base_ctx`.
    pub base_ctx: ProvAesHmacShaCtx,
    /// `SHA256_CTX head`.
    pub head: Sha256Ctx,
    /// `SHA256_CTX tail`.
    pub tail: Sha256Ctx,
    /// `SHA256_CTX md`.
    pub md: Sha256Ctx,
}

/// `PROV_CIPHER_HW_AES_HMAC_SHA` — `cipher_aes_cbc_hmac_sha.h:19-31`: the generic `PROV_CIPHER_HW`
/// first (which is why a `PROV_CIPHER_CTX::hw` and this pointer are interchangeable), then the four
/// row-specific members. Measured **64** bytes.
#[repr(C)]
pub(crate) struct ProvCipherHwAesHmacSha {
    /// `PROV_CIPHER_HW base` — `{ init, cipher, copyctx }`. `copyctx` is NULL: the authority's
    /// vtable initialiser supplies only the first two members, and this row's `dupctx` is an
    /// `OPENSSL_memdup` of the whole context rather than a `copyctx` call.
    pub base: ProvCipherHw,
    /// `void (*init_mac_key)(void *ctx, const unsigned char *inkey, size_t inlen)`.
    pub init_mac_key: unsafe extern "C" fn(*mut c_void, *const c_uchar, usize),
    /// `int (*set_tls1_aad)(void *ctx, unsigned char *aad_rec, int aad_len)`.
    pub set_tls1_aad: unsafe extern "C" fn(*mut c_void, *mut c_uchar, c_int) -> c_int,
    /// `int (*tls1_multiblock_max_bufsize)(void *ctx)`.
    pub tls1_multiblock_max_bufsize: unsafe extern "C" fn(*mut c_void) -> c_int,
    /// `int (*tls1_multiblock_aad)(void *vctx, EVP_CTRL_TLS1_1_MULTIBLOCK_PARAM *param)`.
    pub tls1_multiblock_aad:
        unsafe extern "C" fn(*mut c_void, *mut EvpCtrlTls11MultiblockParam) -> c_int,
    /// `int (*tls1_multiblock_encrypt)(void *ctx, EVP_CTRL_TLS1_1_MULTIBLOCK_PARAM *param)`.
    pub tls1_multiblock_encrypt:
        unsafe extern "C" fn(*mut c_void, *mut EvpCtrlTls11MultiblockParam) -> c_int,
}

/// `EVP_CTRL_TLS1_1_MULTIBLOCK_PARAM` — `include/openssl/evp.h:463-468`.
#[repr(C)]
pub(crate) struct EvpCtrlTls11MultiblockParam {
    /// `unsigned char *out`.
    pub out: *mut c_uchar,
    /// `const unsigned char *inp`.
    pub inp: *const c_uchar,
    /// `size_t len`.
    pub len: usize,
    /// `unsigned int interleave`.
    pub interleave: c_uint,
}

const _: () = {
    assert!(core::mem::size_of::<ProvAesHmacShaCtx>() == 504);
    assert!(core::mem::offset_of!(ProvAesHmacShaCtx, ks) == 192);
    assert!(core::mem::offset_of!(ProvAesHmacShaCtx, payload_length) == 440);
    assert!(core::mem::offset_of!(ProvAesHmacShaCtx, aux) == 448);
    assert!(core::mem::offset_of!(ProvAesHmacShaCtx, hw) == 464);
    assert!(core::mem::offset_of!(ProvAesHmacShaCtx, tls_aad_pad) == 496);
    assert!(core::mem::size_of::<ProvAesHmacSha1Ctx>() == 792);
    assert!(core::mem::offset_of!(ProvAesHmacSha1Ctx, head) == 504);
    assert!(core::mem::offset_of!(ProvAesHmacSha1Ctx, md) == 696);
    assert!(core::mem::size_of::<ProvAesHmacSha256Ctx>() == 840);
    assert!(core::mem::offset_of!(ProvAesHmacSha256Ctx, head) == 504);
    assert!(core::mem::offset_of!(ProvAesHmacSha256Ctx, md) == 728);
    assert!(core::mem::size_of::<ProvCipherHwAesHmacSha>() == 64);
};

/// `ctx->aux.tls_ver` — the 32-bit member of the `aux` union, at offset zero.
///
/// # Safety
/// `ctx` is a live `PROV_AES_HMAC_SHA_CTX`.
unsafe fn aux_tls_ver(ctx: *const ProvAesHmacShaCtx) -> c_uint {
    // SAFETY: the caller's contract; these four bytes are in bounds of the sixteen.
    unsafe {
        let b = (*ctx).aux;
        u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
    }
}

/// `ctx->aux.tls_ver = v` — the assignment `set_tls1_aad` makes on its encrypting arm.
///
/// # Safety
/// `ctx` is a live `PROV_AES_HMAC_SHA_CTX`.
unsafe fn aux_set_tls_ver(ctx: *mut ProvAesHmacShaCtx, v: c_uint) {
    // SAFETY: the caller's contract.
    unsafe {
        ptr::copy_nonoverlapping(v.to_ne_bytes().as_ptr(), (*ctx).aux.as_mut_ptr(), 4);
    }
}

/// `ctx->base.enc` — the `enc` bitfield.
///
/// # Safety
/// `ctx` is a live, aligned `ProvCipherCtx` that this call may read for the duration of the
/// borrow.
#[inline]
unsafe fn ctx_enc(ctx: *const ProvCipherCtx) -> bool {
    // SAFETY: the caller's contract.
    unsafe { bits(ctx) & CTX_ENC != 0 }
}

// ---------------------------------------------------------------------------------------------
// `cipher_aes_cbc_hmac_sha1_hw.c` and `cipher_aes_cbc_hmac_sha256_hw.c`
// ---------------------------------------------------------------------------------------------

/// The `sha1_update` the hw file uses — `cipher_aes_cbc_hmac_sha1_hw.c:69-98`.
///
/// A wrapper that hashes whole blocks through `sha1_block_data_order` and the tail through
/// `SHA1_Update`, adjusting `Nh`/`Nl` by hand. Its net effect is `SHA1_Update(c, data, len)`
/// exactly, so the crate calls `SHA1_Update` and the length bookkeeping disappears with the speed.
///
/// # Safety
/// `c` is a live `SHA_CTX`; `data` is readable for `len` bytes.
unsafe fn sha1_update(c: *mut ShaCtx, data: *const c_void, len: usize) {
    // SAFETY: the caller's contract.
    unsafe { SHA1_Update(c, data, len) };
}

/// The same wrapper for SHA-256 — `cipher_aes_cbc_hmac_sha256_hw.c:73-...`.
///
/// # Safety
/// `c` is a live `SHA256_CTX`; `data` is readable for `len` bytes.
unsafe fn sha256_update(c: *mut Sha256Ctx, data: *const c_void, len: usize) {
    // SAFETY: the caller's contract.
    unsafe { SHA256_Update(c, data, len) };
}

/// `dst = src` for the digest states, which are `#[repr(C)]` but not `Copy`.
///
/// `(*sctx).md = (*sctx).head` is a move out of a raw pointer, which Rust refuses for a type that
/// is not `Copy`; the authority's assignment is a memcpy of the state, which is what this is.
///
/// # Safety
/// `dst` and `src` are live, distinct, aligned `T`s.
unsafe fn copy_state<T>(dst: *mut T, src: *const T) {
    // SAFETY: the caller's contract.
    unsafe { ptr::copy_nonoverlapping(src, dst, 1) };
}

/// `aesni_cbc_hmac_sha1_init_key` — `cipher_aes_cbc_hmac_sha1_hw.c:45-67`.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha1_init_key(
    vctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `vctx` is a `PROV_AES_HMAC_SHA1_CTX`.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha1Ctx>();
        let ks = ptr::addr_of_mut!((*ctx).ks.ks);
        let ret = if ctx_enc(vctx) {
            AES_set_encrypt_key(key, (keylen * 8) as c_int, ks)
        } else {
            AES_set_decrypt_key(key, (keylen * 8) as c_int, ks)
        };
        SHA1_Init(ptr::addr_of_mut!((*sctx).head));
        copy_state(ptr::addr_of_mut!((*sctx).tail), ptr::addr_of!((*sctx).head));
        copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).head));
        (*ctx).payload_length = NO_PAYLOAD_LENGTH;
        (*vctx).removetlspad = 1;
        (*vctx).removetlsfixed = SHA_DIGEST_LENGTH + AES_BLOCK_SIZE;
        if ret < 0 {
            return 0;
        }
        1
    }
}

/// The body of `aesni_cbc_hmac_sha1_set_mac_key` — `cipher_aes_cbc_hmac_sha1_hw.c:628-656` —
/// with the 64-byte ipad/opad scratch supplied by the caller so a test can observe its final
/// state. The authority's final `OPENSSL_cleanse(hmac_key, sizeof(hmac_key))` is the crate's
/// volatile-write primitive, not a removable `write_bytes` dead store.
///
/// # Safety
/// `ctx` is a live `PROV_AES_HMAC_SHA1_CTX`; `mac` is readable for `len` bytes.
unsafe fn aesni_cbc_hmac_sha1_set_mac_key_body(
    ctx: *mut ProvAesHmacSha1Ctx,
    mac: *const c_uchar,
    len: usize,
    hmac_key: &mut [u8; 64],
) {
    // SAFETY: the caller's contract.
    unsafe {
        if len > hmac_key.len() {
            SHA1_Init(ptr::addr_of_mut!((*ctx).head));
            sha1_update(ptr::addr_of_mut!((*ctx).head), mac.cast(), len);
            SHA1_Final(hmac_key.as_mut_ptr(), ptr::addr_of_mut!((*ctx).head));
        } else {
            // SAFETY: `len <= 64` and `mac` is readable for `len`.
            ptr::copy_nonoverlapping(mac, hmac_key.as_mut_ptr(), len);
        }

        for b in hmac_key.iter_mut() {
            *b ^= 0x36;
        }
        SHA1_Init(ptr::addr_of_mut!((*ctx).head));
        sha1_update(
            ptr::addr_of_mut!((*ctx).head),
            hmac_key.as_ptr().cast(),
            hmac_key.len(),
        );

        for b in hmac_key.iter_mut() {
            *b ^= 0x36 ^ 0x5c;
        }
        SHA1_Init(ptr::addr_of_mut!((*ctx).tail));
        sha1_update(
            ptr::addr_of_mut!((*ctx).tail),
            hmac_key.as_ptr().cast(),
            hmac_key.len(),
        );

        // `OPENSSL_cleanse(hmac_key, sizeof(hmac_key))` — the volatile-write primitive, so the
        // compiler cannot turn the last use into a removable dead store.
        OPENSSL_cleanse(hmac_key.as_mut_ptr().cast(), hmac_key.len());
    }
}

/// `aesni_cbc_hmac_sha1_set_mac_key` — `cipher_aes_cbc_hmac_sha1_hw.c:628-656`.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA1_CTX`; `mac` is readable for `len` bytes.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha1_set_mac_key(
    vctx: *mut c_void,
    mac: *const c_uchar,
    len: usize,
) {
    // SAFETY: the caller's contract; `hmac_key` is this frame's scratch and is cleansed before it
    // goes out of scope.
    unsafe {
        let mut hmac_key = [0u8; 64];
        aesni_cbc_hmac_sha1_set_mac_key_body(vctx.cast(), mac, len, &mut hmac_key);
    }
}

/// `aesni_cbc_hmac_sha1_set_tls1_aad` — `cipher_aes_cbc_hmac_sha1_hw.c:659-692`.
///
/// Returns `-1` for a wrong `aad_len`, `0` when the version needs an explicit IV the payload cannot
/// hold, and `1` otherwise. The `-1` is reachable through the parameter surface: `set_ctx_params`
/// answers 0 for it, because the dispatch layer tests `<= 0`.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA1_CTX`; `aad_rec` is writable for `aad_len` bytes.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha1_set_tls1_aad(
    vctx: *mut c_void,
    aad_rec: *mut c_uchar,
    aad_len: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha1Ctx>();
        let p = aad_rec;
        let aad_len = aad_len as usize;

        if aad_len != EVP_AEAD_TLS1_AAD_LEN {
            return -1;
        }

        let mut len = ((*p.add(aad_len - 2)) as c_uint) << 8 | (*p.add(aad_len - 1)) as c_uint;

        if ctx_enc(ctx.cast()) {
            // The raw record length, *before* the explicit IV is taken out of it.
            (*ctx).payload_length = len as usize;
            let ver = ((*p.add(aad_len - 4)) as c_uint) << 8 | (*p.add(aad_len - 3)) as c_uint;
            aux_set_tls_ver(ctx, ver);
            if ver >= TLS1_1_VERSION {
                if (len as usize) < AES_BLOCK_SIZE {
                    return 0;
                }
                len -= AES_BLOCK_SIZE as c_uint;
                *p.add(aad_len - 2) = (len >> 8) as c_uchar;
                *p.add(aad_len - 1) = len as c_uchar;
            }
            copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).head));
            sha1_update(ptr::addr_of_mut!((*sctx).md), p.cast(), aad_len);
            (*ctx).tls_aad_pad = (((len as usize) + SHA_DIGEST_LENGTH + AES_BLOCK_SIZE)
                & AES_BLOCK_MASK)
                - len as usize;
            1
        } else {
            ptr::copy_nonoverlapping(p, (*ctx).aux.as_mut_ptr(), aad_len);
            (*ctx).payload_length = aad_len;
            (*ctx).tls_aad_pad = SHA_DIGEST_LENGTH;
            1
        }
    }
}

/// `aesni_cbc_hmac_sha1_tls1_multiblock_max_bufsize` — `cipher_aes_cbc_hmac_sha1_hw.c:697-704`.
///
/// `OPENSSL_assert(ctx->multiblock_max_send_fragment != 0)` is a no-op in the pinned build
/// (`NDEBUG`), so the arithmetic is what a caller observes. With the member still zero it is
/// `5 + 16 + ((0 + 20 + 16) & -16)` = **53**, which `RT-CIPHER` measures on both sides.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA_CTX`.
unsafe extern "C" fn aesni_cbc_hmac_sha1_tls1_multiblock_max_bufsize(vctx: *mut c_void) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let frag = (*ctx).multiblock_max_send_fragment as c_int;
        (5 + 16 + ((frag + 20 + 16) & !(AES_BLOCK_SIZE as c_int - 1))) as c_int
    }
}

/// `aesni_cbc_hmac_sha1_tls1_multiblock_aad` — `cipher_aes_cbc_hmac_sha1_hw.c:707-757`.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA_CTX`; `param` is a live parameter block whose `inp` is readable
/// for at least thirteen bytes.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha1_tls1_multiblock_aad(
    vctx: *mut c_void,
    param: *mut EvpCtrlTls11MultiblockParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha1Ctx>();
        let mut n4x: c_uint = 1;

        let inp = (*param).inp;
        let mut inp_len = ((*inp.add(11)) as c_uint) << 8 | (*inp.add(12)) as c_uint;
        (*ctx).multiblock_interleave = (*param).interleave;

        if !ctx_enc(ctx.cast()) {
            return -1;
        }
        if (((*inp.add(9)) as c_uint) << 8 | (*inp.add(10)) as c_uint) < TLS1_1_VERSION {
            return -1;
        }

        if inp_len != 0 {
            if inp_len < 4096 {
                return 0; // too short
            }
            if inp_len >= 8192 && crate::runtime::cpu::has_avx2() {
                n4x = 2; // AVX2
            }
        } else {
            n4x = (*param).interleave / 4;
            if n4x != 0 && n4x <= 2 {
                inp_len = (*param).len as c_uint;
            } else {
                return -1;
            }
        }

        copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).head));
        sha1_update(
            ptr::addr_of_mut!((*sctx).md),
            inp.cast(),
            EVP_AEAD_TLS1_AAD_LEN,
        );

        let x4: c_uint = 4 * n4x;
        n4x += 1;

        let mut frag = inp_len >> n4x;
        let mut last = inp_len + frag - (frag << n4x);
        if last > frag && ((last + 13 + 9) % 64) < (x4 - 1) {
            frag += 1;
            last -= x4 - 1;
        }

        let mut packlen = 5 + 16 + ((frag + 20 + 16) & (c_uint::MAX - 15));
        packlen = (packlen << n4x) - packlen;
        packlen += 5 + 16 + ((last + 20 + 16) & (c_uint::MAX - 15));

        (*param).interleave = x4;
        (*ctx).multiblock_interleave = x4;
        (*ctx).multiblock_aad_packlen = packlen;
        1
    }
}

/// The SHA-1 body of `tls1_multi_block_encrypt` — `cipher_aes_cbc_hmac_sha1_hw.c:121-369`.
///
/// **This is the construction `D-CBCHMAC-MULTIBLOCK-ENC-1` withheld, and Phase 9's RAND is what
/// lands it.** The authority draws its per-record explicit IVs in bulk
/// (`RAND_bytes_ex(ctx->base.libctx, blocks[0].c, 16 * x4, 0)`, `:146`); the crate draws the same
/// `16 * x4` bytes through its own `RAND_bytes_ex` in the same library context the row carries
/// (`ctx->base.libctx`, the acquisition D240/D241 measured), so the *bytes* differ between the two
/// sides -- as every random draw does -- while their length, placement and use are the authority's.
///
/// **The perlasm collapses to byte-identical ordinary operations.** `sha1_multi_block` runs four or
/// eight independent SHA-1 chains over the per-lane descriptors and `aesni_multi_cbc_encrypt` the
/// same number of independent CBC chains; each lane's digest is the state the single-block path
/// would reach, and `head`/`tail`/`md` are ordinary `SHA_CTX`s. So the lane MAC is
/// `HMAC-SHA1(mac_key, header_lane || payload_lane)` computed with `SHA1_Update`/`SHA1_Final` from
/// `head` and `tail`, and the lane ciphertext is one `AES_cbc_encrypt` under the lane's drawn IV.
/// The `MAXCHUNKSIZE` interleaving and the explicit padding-block construction are speed, not
/// bytes: both sides hash the same `ipad || header || payload` and pad the same records.
///
/// The layout, per lane: `[5-byte header][16-byte explicit IV][ciphertext]`, where the header is
/// `md.data[8..11]` (the AAD's type and version) followed by the 16-bit length of
/// `payload || mac || padding || iv`, and the MAC covers `header_lane || payload_lane` with the
/// header's length field set to the *payload* length, exactly as `set_tls1_aad` defines.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA1_CTX`; `out` is writable for the returned number of bytes;
/// `inp` is readable for `inp_len` bytes.
unsafe fn tls1_multi_block_encrypt_sha1(
    vctx: *mut c_void,
    out: *mut c_uchar,
    inp: *const c_uchar,
    inp_len: usize,
    n4x: c_int,
) -> usize {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha1Ctx>();

        // `x4 = 4 * n4x`, and the authority's `/* n4x is 1 or 2 */` contract is what sizes its IV
        // scratch (`blocks[0].c`, 128 bytes). An argument outside that range indexes past the
        // scratch there; answering 0 here is the safe side of an out-of-contract call rather than
        // a claim about it.
        let x4 = (n4x as u32).wrapping_mul(4);
        if x4 == 0 || x4 > 8 {
            return 0;
        }
        let x4 = x4 as usize;

        let mut ivs = [0u8; 128];
        // SAFETY: `ivs` is writable for `16 * x4 <= 128` bytes and `libctx` is the row's own.
        if RAND_bytes_ex((*ctx).base.libctx, ivs.as_mut_ptr(), 16 * x4, 0) <= 0 {
            return 0;
        }

        let shift = 1 + n4x as u32;
        let mut frag = (inp_len as u32) >> shift;
        let mut last = (inp_len as u32)
            .wrapping_add(frag)
            .wrapping_sub(frag << shift);
        if last > frag && (last.wrapping_add(13).wrapping_add(9) % 64) < (x4 as u32 - 1) {
            frag += 1;
            last -= x4 as u32 - 1;
        }
        let packlen = 5 + 16 + ((frag.wrapping_add(20).wrapping_add(16)) & (u32::MAX - 15));

        let md_data = (*sctx).md.data.as_ptr().cast::<u8>();
        let mut ret: usize = 0;
        let mut seq_off: usize = 0;
        for i in 0..x4 {
            let lane_len = if i == x4 - 1 { last } else { frag } as usize;
            let ciph = out.add(5 + 16 + i * packlen as usize);
            let rec = out.add(seq_off);

            // The thirteen-byte MAC header: `md.data`'s sequence number incremented by the lane
            // index, its type and version, and this lane's payload length.
            let mut hdr = [0u8; 13];
            ptr::copy_nonoverlapping(md_data, hdr.as_mut_ptr(), 8);
            let mut carry = i as u32;
            let mut j = 8usize;
            while j != 0 {
                j -= 1;
                let v = hdr[j] as u32 + carry;
                hdr[j] = v as u8;
                carry = (hdr[j] as u32).wrapping_sub(carry) >> 31;
            }
            hdr[8] = *md_data.add(8);
            hdr[9] = *md_data.add(9);
            hdr[10] = *md_data.add(10);
            hdr[11] = (lane_len >> 8) as u8;
            hdr[12] = lane_len as u8;

            // `H(ipad || hm)`, then `HMAC = H(opad || H(ipad || hm))`.
            let lane_in = inp.add(i * frag as usize);
            let mut mac = [0u8; SHA_DIGEST_LENGTH];
            let mut st: ShaCtx = core::mem::zeroed();
            copy_state(ptr::addr_of_mut!(st), ptr::addr_of!((*sctx).head));
            SHA1_Update(ptr::addr_of_mut!(st), hdr.as_ptr().cast(), 13);
            SHA1_Update(ptr::addr_of_mut!(st), lane_in.cast(), lane_len);
            SHA1_Final(mac.as_mut_ptr(), ptr::addr_of_mut!(st));
            copy_state(ptr::addr_of_mut!(st), ptr::addr_of!((*sctx).tail));
            SHA1_Update(
                ptr::addr_of_mut!(st),
                mac.as_ptr().cast(),
                SHA_DIGEST_LENGTH,
            );
            SHA1_Final(mac.as_mut_ptr(), ptr::addr_of_mut!(st));

            // `memcpy(ciph_d[i].out, ciph_d[i].inp, len)`: the payload goes to the encryption
            // start, `out + 5 + 16 + i*packlen`.
            ptr::copy_nonoverlapping(lane_in, ciph, lane_len);

            // The MAC and the padding go at the *sequential* `out` position, as the authority's
            // own `out` pointer writes them; `seq_off` tracks that pointer.
            let macp = rec.add(5 + 16 + lane_len);
            ptr::copy_nonoverlapping(mac.as_ptr(), macp, SHA_DIGEST_LENGTH);
            let mut plen = lane_len + SHA_DIGEST_LENGTH;
            let pad = (15 - (plen % 16)) as u8;
            for j in 0..=(pad as usize) {
                *macp.add(SHA_DIGEST_LENGTH + j) = pad;
            }
            plen += pad as usize + 1;
            let wire_len = plen + AES_BLOCK_SIZE;

            // Arrange the header. Bytes 8..11 of `md.data` are the AAD's type and version.
            *rec.add(0) = *md_data.add(8);
            *rec.add(1) = *md_data.add(9);
            *rec.add(2) = *md_data.add(10);
            *rec.add(3) = (wire_len >> 8) as u8;
            *rec.add(4) = wire_len as u8;

            // The explicit IV is stored at `ciph - 16` and used as the CBC IV through a copy, so
            // `AES_cbc_encrypt`'s write-back does not overwrite the stored value.
            ptr::copy_nonoverlapping(ivs.as_ptr().add(i * 16), ciph.sub(16), 16);
            let mut ivec = [0u8; AES_BLOCK_SIZE];
            ptr::copy_nonoverlapping(ivs.as_ptr().add(i * 16), ivec.as_mut_ptr(), AES_BLOCK_SIZE);
            AES_cbc_encrypt(
                ciph,
                ciph,
                plen,
                ptr::addr_of_mut!((*ctx).ks.ks),
                ivec.as_mut_ptr(),
                1,
            );

            ret += wire_len + 5;
            seq_off += wire_len + 5;
        }

        (*ctx).multiblock_encrypt_len = ret;
        ret
    }
}

/// `aesni_cbc_hmac_sha1_tls1_multiblock_encrypt` — `cipher_aes_cbc_hmac_sha1_hw.c:760-766`.
///
/// # Safety
/// As `aesni_cbc_hmac_sha1_tls1_multiblock_aad`.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha1_tls1_multiblock_encrypt(
    vctx: *mut c_void,
    param: *mut EvpCtrlTls11MultiblockParam,
) -> c_int {
    // SAFETY: the caller's contract; `param` is a live parameter block.
    unsafe {
        tls1_multi_block_encrypt_sha1(
            vctx,
            (*param).out,
            (*param).inp,
            (*param).len,
            ((*param).interleave / 4) as c_int,
        ) as c_int
    }
}

/// `aesni_cbc_hmac_sha1_cipher` — `cipher_aes_cbc_hmac_sha1_hw.c:372-625`.
///
/// **The arms are the C's arm for arm, including the ones that look redundant.** The three
/// `sha1_update` calls and the stitched `aesni_cbc_sha1_enc` collapse into one `SHA1_Update` plus
/// one `AES_cbc_encrypt` (see this section's header), and the tag comparison is the authority's
/// masked loop rather than an equality, because that loop *is* the row's constant-time property
/// and a plain `memcmp` would be a security regression wearing the same answer.
///
/// The decrypting arm's pointer shifts and the order of the decrypt against the length check are the
/// SHA-1 variant's: it copies the explicit IV out of the input, shifts both pointers past it, *then*
/// decrypts. `cipher_aes_cbc_hmac_sha256_hw.c` does neither, so the two variants leave different
/// bytes in `out[0..16)` on a refusal -- which is why they cannot share a body.
///
/// # Safety
/// The `PROV_CIPHER_HW::cipher` contract.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha1_cipher(
    vctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha1Ctx>();
        let mut plen = (*ctx).payload_length;

        (*ctx).payload_length = NO_PAYLOAD_LENGTH;

        if !len.is_multiple_of(AES_BLOCK_SIZE) {
            return 0;
        }

        if ctx_enc(vctx) {
            let mut iv: usize = 0;

            if plen == NO_PAYLOAD_LENGTH {
                plen = len;
            } else if len != ((plen + SHA_DIGEST_LENGTH + AES_BLOCK_SIZE) & AES_BLOCK_MASK) {
                return 0;
            } else if aux_tls_ver(ctx) >= TLS1_1_VERSION {
                iv = AES_BLOCK_SIZE;
            }

            // The collapse of `sha1_update` + `aesni_cbc_sha1_enc` + `sha1_update`: the three
            // pieces cover `[iv, plen)` contiguously. `wrapping_sub` because the authority's own
            // `plen - sha_off` is a `size_t` subtraction that a caller who ignores a failed
            // `set_tls1_aad` can drive negative; both sides then read out of bounds rather than
            // one of them panicking.
            sha1_update(
                ptr::addr_of_mut!((*sctx).md),
                in_.add(iv).cast(),
                plen.wrapping_sub(iv),
            );

            if plen != len {
                // "TLS" mode of operation.
                if in_ != out {
                    ptr::copy_nonoverlapping(in_, out, plen);
                }

                // `H(payload)`, then `HMAC = H(opad || H(ipad || payload))`.
                SHA1_Final(out.add(plen), ptr::addr_of_mut!((*sctx).md));
                copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).tail));
                sha1_update(
                    ptr::addr_of_mut!((*sctx).md),
                    out.add(plen).cast(),
                    SHA_DIGEST_LENGTH,
                );
                SHA1_Final(out.add(plen), ptr::addr_of_mut!((*sctx).md));

                // Pad the payload|hmac; every padding byte is `len - plen - 1`.
                plen += SHA_DIGEST_LENGTH;
                let l = (len - plen - 1) as c_uchar;
                while plen < len {
                    *out.add(plen) = l;
                    plen += 1;
                }
                AES_cbc_encrypt(
                    out,
                    out,
                    len,
                    ptr::addr_of_mut!((*ctx).ks.ks),
                    (*vctx).iv.as_mut_ptr(),
                    1,
                );
            } else {
                AES_cbc_encrypt(
                    in_,
                    out,
                    len,
                    ptr::addr_of_mut!((*ctx).ks.ks),
                    (*vctx).iv.as_mut_ptr(),
                    1,
                );
            }
            1
        } else {
            // `union { unsigned int u[5]; unsigned char c[32 + SHA_DIGEST_LENGTH]; } mac`, which the
            // authority cache-line aligns. The alignment is a performance property; the fifty-two
            // bytes and their contents are the contract.
            let mut mac = [0u8; 32 + SHA_DIGEST_LENGTH];

            if plen == NO_PAYLOAD_LENGTH {
                // Not TLS mode: decrypt and keep hashing the plaintext.
                AES_cbc_encrypt(
                    in_,
                    out,
                    len,
                    ptr::addr_of_mut!((*ctx).ks.ks),
                    (*vctx).iv.as_mut_ptr(),
                    0,
                );
                sha1_update(ptr::addr_of_mut!((*sctx).md), out.cast(), len);
                return 1;
            }

            // "TLS" mode of operation.
            let mut ret: c_int = 1;
            let mut in_ = in_;
            let mut out = out;
            let mut len = len;

            if (aux_aad_byte(ctx, plen - 4) as c_uint) << 8 | aux_aad_byte(ctx, plen - 3) as c_uint
                >= TLS1_1_VERSION
            {
                if len < (AES_BLOCK_SIZE + SHA_DIGEST_LENGTH + 1) {
                    return 0;
                }
                // Omit the explicit IV: it becomes the context's IV, and both pointers move past it.
                ptr::copy_nonoverlapping(in_, (*vctx).iv.as_mut_ptr(), AES_BLOCK_SIZE);
                in_ = in_.add(AES_BLOCK_SIZE);
                out = out.add(AES_BLOCK_SIZE);
                len -= AES_BLOCK_SIZE;
            } else if len < (SHA_DIGEST_LENGTH + 1) {
                return 0;
            }

            // Decrypt HMAC|padding at once.
            AES_cbc_encrypt(
                in_,
                out,
                len,
                ptr::addr_of_mut!((*ctx).ks.ks),
                (*vctx).iv.as_mut_ptr(),
                0,
            );

            // Figure out the payload length. `maxpad` is clamped to 255 with the same mask
            // arithmetic the authority uses, so a record longer than 276 bytes gets 255 rather
            // than a truncation.
            let raw_pad = *out.add(len - 1) as c_uint;
            let mut maxpad = (len - (SHA_DIGEST_LENGTH + 1)) as c_uint;
            maxpad |= 255u32.wrapping_sub(maxpad) >> 24;
            maxpad &= 255;

            let mask = constant_time_ge_s(maxpad as usize, raw_pad as usize) as c_uint;
            ret &= mask as c_int;
            // An invalid pad continues anyway, in constant time, using `maxpad` so the pointer
            // arithmetic below stays well defined.
            let pad =
                constant_time_select(mask as usize, raw_pad as usize, maxpad as usize) as c_uchar;

            let inp_len = len - (SHA_DIGEST_LENGTH + pad as usize + 1);

            (*ctx).aux[plen - 2] = (inp_len >> 8) as c_uchar;
            (*ctx).aux[plen - 1] = inp_len as c_uchar;

            // `H(ipad || aad || payload)`.
            copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).head));
            sha1_update(
                ptr::addr_of_mut!((*sctx).md),
                (*ctx).aux.as_ptr().cast(),
                plen,
            );
            sha1_update(ptr::addr_of_mut!((*sctx).md), out.cast(), inp_len);
            SHA1_Final(mac.as_mut_ptr(), ptr::addr_of_mut!((*sctx).md));

            // The outer HMAC.
            copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).tail));
            sha1_update(
                ptr::addr_of_mut!((*sctx).md),
                mac.as_ptr().cast(),
                SHA_DIGEST_LENGTH,
            );
            SHA1_Final(mac.as_mut_ptr(), ptr::addr_of_mut!((*sctx).md));

            // Verify. `p` starts at the record's MAC, `off` is how many bytes of the clamped pad
            // precede it; the loop compares the MAC bytes against `mac` and the padding bytes
            // against `pad`, with the two masks choosing which, and ignores everything before `p`.
            let p = out.add(inp_len).sub((maxpad - pad as c_uint) as usize);
            let off = (maxpad - pad as c_uint) as usize;
            let mut res: c_uint = 0;
            let mut i: usize = 0;
            let mut j: usize = 0;
            while j < maxpad as usize + SHA_DIGEST_LENGTH {
                let c = *p.add(j) as c_uint;
                let cmask = ((j.wrapping_sub(off).wrapping_sub(SHA_DIGEST_LENGTH)) as u32 as i32
                    >> 31) as c_uint;
                res |= (c ^ pad as c_uint) & !cmask;
                let cmask2 =
                    cmask & (((off.wrapping_sub(1).wrapping_sub(j)) as u32 as i32 >> 31) as c_uint);
                res |= (c ^ *mac.as_ptr().add(i) as c_uint) & cmask2;
                i += (1 & cmask2) as usize;
                j += 1;
            }
            res = 0u32.wrapping_sub(0u32.wrapping_sub(res) >> 31);
            ret &= !res as c_int;
            ret
        }
    }
}

/// One byte of `ctx->aux.tls_aad`, the arm `set_tls1_aad` fills on the decrypting side.
///
/// # Safety
/// `ctx` is a live `PROV_AES_HMAC_SHA_CTX` and `i < 16`.
unsafe fn aux_aad_byte(ctx: *const ProvAesHmacShaCtx, i: usize) -> c_uchar {
    // SAFETY: the caller's contract.
    unsafe { (*ctx).aux[i] }
}

/// `static const PROV_CIPHER_HW_AES_HMAC_SHA cipher_hw_aes_hmac_sha1` —
/// `cipher_aes_cbc_hmac_sha1_hw.c:770-780`.
static CIPHER_HW_AES_HMAC_SHA1: ProvCipherHwAesHmacSha = ProvCipherHwAesHmacSha {
    base: ProvCipherHw {
        init: aesni_cbc_hmac_sha1_init_key,
        cipher: aesni_cbc_hmac_sha1_cipher,
        copyctx: None,
    },
    init_mac_key: aesni_cbc_hmac_sha1_set_mac_key,
    set_tls1_aad: aesni_cbc_hmac_sha1_set_tls1_aad,
    tls1_multiblock_max_bufsize: aesni_cbc_hmac_sha1_tls1_multiblock_max_bufsize,
    tls1_multiblock_aad: aesni_cbc_hmac_sha1_tls1_multiblock_aad,
    tls1_multiblock_encrypt: aesni_cbc_hmac_sha1_tls1_multiblock_encrypt,
};

/// `const PROV_CIPHER_HW_AES_HMAC_SHA *ossl_prov_cipher_hw_aes_cbc_hmac_sha1(void)` —
/// `cipher_aes_cbc_hmac_sha1_hw.c:782-785`.
///
fn ossl_prov_cipher_hw_aes_cbc_hmac_sha1() -> *const ProvCipherHwAesHmacSha {
    &CIPHER_HW_AES_HMAC_SHA1
}

#[cfg(test)]
const _: fn() -> *const ProvCipherHwAesHmacSha = ossl_prov_cipher_hw_aes_cbc_hmac_sha1;

/// `aesni_cbc_hmac_sha256_init_key`.
///
/// # Safety
/// The `PROV_CIPHER_HW::init` contract.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha256_init_key(
    vctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `vctx` is a `PROV_AES_HMAC_SHA256_CTX`.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha256Ctx>();
        let ks = ptr::addr_of_mut!((*ctx).ks.ks);
        let ret = if ctx_enc(vctx) {
            AES_set_encrypt_key(key, (keylen * 8) as c_int, ks)
        } else {
            AES_set_decrypt_key(key, (keylen * 8) as c_int, ks)
        };
        SHA256_Init(ptr::addr_of_mut!((*sctx).head));
        copy_state(ptr::addr_of_mut!((*sctx).tail), ptr::addr_of!((*sctx).head));
        copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).head));
        (*ctx).payload_length = NO_PAYLOAD_LENGTH;
        (*vctx).removetlspad = 1;
        (*vctx).removetlsfixed = SHA256_DIGEST_LENGTH + AES_BLOCK_SIZE;
        if ret < 0 {
            return 0;
        }
        1
    }
}

/// The body of `aesni_cbc_hmac_sha256_set_mac_key` — `cipher_aes_cbc_hmac_sha256_hw.c:679-708`.
/// The authority's `OPENSSL_cleanse` is kept as the crate's volatile-write primitive; the scratch
/// is caller-supplied so a test can observe that it is zeroed before return.
///
/// # Safety
/// `ctx` is a live `PROV_AES_HMAC_SHA256_CTX`; `mackey` is readable for `len` bytes.
unsafe fn aesni_cbc_hmac_sha256_set_mac_key_body(
    ctx: *mut ProvAesHmacSha256Ctx,
    mackey: *const c_uchar,
    len: usize,
    hmac_key: &mut [u8; 64],
) {
    // SAFETY: the caller's contract.
    unsafe {
        if len > hmac_key.len() {
            SHA256_Init(ptr::addr_of_mut!((*ctx).head));
            sha256_update(ptr::addr_of_mut!((*ctx).head), mackey.cast(), len);
            SHA256_Final(hmac_key.as_mut_ptr(), ptr::addr_of_mut!((*ctx).head));
        } else {
            // SAFETY: `len <= 64` and `mackey` is readable for `len`.
            ptr::copy_nonoverlapping(mackey, hmac_key.as_mut_ptr(), len);
        }

        for b in hmac_key.iter_mut() {
            *b ^= 0x36;
        }
        SHA256_Init(ptr::addr_of_mut!((*ctx).head));
        sha256_update(
            ptr::addr_of_mut!((*ctx).head),
            hmac_key.as_ptr().cast(),
            hmac_key.len(),
        );

        for b in hmac_key.iter_mut() {
            *b ^= 0x36 ^ 0x5c;
        }
        SHA256_Init(ptr::addr_of_mut!((*ctx).tail));
        sha256_update(
            ptr::addr_of_mut!((*ctx).tail),
            hmac_key.as_ptr().cast(),
            hmac_key.len(),
        );

        // `OPENSSL_cleanse(hmac_key, sizeof(hmac_key))`.
        OPENSSL_cleanse(hmac_key.as_mut_ptr().cast(), hmac_key.len());
    }
}

/// `aesni_cbc_hmac_sha256_set_mac_key` — `cipher_aes_cbc_hmac_sha256_hw.c:679-708`.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA256_CTX`; `mackey` is readable for `len` bytes.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha256_set_mac_key(
    vctx: *mut c_void,
    mackey: *const c_uchar,
    len: usize,
) {
    // SAFETY: the caller's contract; `hmac_key` is this frame's scratch and is cleansed before it
    // goes out of scope.
    unsafe {
        let mut hmac_key = [0u8; 64];
        aesni_cbc_hmac_sha256_set_mac_key_body(vctx.cast(), mackey, len, &mut hmac_key);
    }
}

/// `aesni_cbc_hmac_sha256_set_tls1_aad` — `cipher_aes_cbc_hmac_sha256_hw.c:711-744`.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA256_CTX`; `aad_rec` is writable for `aad_len` bytes.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha256_set_tls1_aad(
    vctx: *mut c_void,
    aad_rec: *mut c_uchar,
    aad_len: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha256Ctx>();
        let p = aad_rec;
        let aad_len = aad_len as usize;

        if aad_len != EVP_AEAD_TLS1_AAD_LEN {
            return -1;
        }

        let mut len = ((*p.add(aad_len - 2)) as c_uint) << 8 | (*p.add(aad_len - 1)) as c_uint;

        if ctx_enc(ctx.cast()) {
            (*ctx).payload_length = len as usize;
            let ver = ((*p.add(aad_len - 4)) as c_uint) << 8 | (*p.add(aad_len - 3)) as c_uint;
            aux_set_tls_ver(ctx, ver);
            if ver >= TLS1_1_VERSION {
                if (len as usize) < AES_BLOCK_SIZE {
                    return 0;
                }
                len -= AES_BLOCK_SIZE as c_uint;
                *p.add(aad_len - 2) = (len >> 8) as c_uchar;
                *p.add(aad_len - 1) = len as c_uchar;
            }
            copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).head));
            sha256_update(ptr::addr_of_mut!((*sctx).md), p.cast(), aad_len);
            (*ctx).tls_aad_pad = (((len as usize) + SHA256_DIGEST_LENGTH + AES_BLOCK_SIZE)
                & AES_BLOCK_MASK)
                - len as usize;
            1
        } else {
            ptr::copy_nonoverlapping(p, (*ctx).aux.as_mut_ptr(), aad_len);
            (*ctx).payload_length = aad_len;
            (*ctx).tls_aad_pad = SHA256_DIGEST_LENGTH;
            1
        }
    }
}

/// `aesni_cbc_hmac_sha256_tls1_multiblock_max_bufsize` — `:748-756`: `frag + 32 + 16`, twelve more
/// than its SHA-1 sibling's.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA_CTX`.
unsafe extern "C" fn aesni_cbc_hmac_sha256_tls1_multiblock_max_bufsize(vctx: *mut c_void) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let frag = (*ctx).multiblock_max_send_fragment as c_int;
        (5 + 16 + ((frag + 32 + 16) & !(AES_BLOCK_SIZE as c_int - 1))) as c_int
    }
}

/// `aesni_cbc_hmac_sha256_tls1_multiblock_aad`.
///
/// # Safety
/// As `aesni_cbc_hmac_sha1_tls1_multiblock_aad`.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha256_tls1_multiblock_aad(
    vctx: *mut c_void,
    param: *mut EvpCtrlTls11MultiblockParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha256Ctx>();
        let mut n4x: c_uint = 1;

        let inp = (*param).inp;
        let mut inp_len = ((*inp.add(11)) as c_uint) << 8 | (*inp.add(12)) as c_uint;
        (*ctx).multiblock_interleave = (*param).interleave;

        if !ctx_enc(ctx.cast()) {
            return -1;
        }
        if (((*inp.add(9)) as c_uint) << 8 | (*inp.add(10)) as c_uint) < TLS1_1_VERSION {
            return -1;
        }

        if inp_len != 0 {
            if inp_len < 4096 {
                return 0; // too short
            }
            if inp_len >= 8192 && crate::runtime::cpu::has_avx2() {
                n4x = 2; // AVX2
            }
        } else {
            n4x = (*param).interleave / 4;
            if n4x != 0 && n4x <= 2 {
                inp_len = (*param).len as c_uint;
            } else {
                return -1;
            }
        }

        copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).head));
        sha256_update(
            ptr::addr_of_mut!((*sctx).md),
            inp.cast(),
            EVP_AEAD_TLS1_AAD_LEN,
        );

        let x4: c_uint = 4 * n4x;
        n4x += 1;

        let mut frag = inp_len >> n4x;
        let mut last = inp_len + frag - (frag << n4x);
        if last > frag && ((last + 13 + 9) % 64) < (x4 - 1) {
            frag += 1;
            last -= x4 - 1;
        }

        let mut packlen = 5 + 16 + ((frag + 32 + 16) & (c_uint::MAX - 15));
        packlen = (packlen << n4x) - packlen;
        packlen += 5 + 16 + ((last + 32 + 16) & (c_uint::MAX - 15));

        (*param).interleave = x4;
        (*ctx).multiblock_interleave = x4;
        (*ctx).multiblock_aad_packlen = packlen;
        1
    }
}

/// The SHA-256 body of `tls1_multi_block_encrypt` — `cipher_aes_cbc_hmac_sha256_hw.c:125-392`.
///
/// The same construction as [`tls1_multi_block_encrypt_sha1`], differing only where the authority's
/// SHA-256 sibling differs: a 32-byte tag, `SHA256_Update`/`SHA256_Final` over a `SHA256_CTX`, and a
/// `frag + 32 + 16` pack length. The two bodies are kept apart rather than shared for the same
/// reason the two cipher bodies above are: the digest length and the state type are compile-time
/// facts in the authority's two translation units, and a shared generic would hide exactly the
/// per-row difference a shared assumption erases.
///
/// # Safety
/// `vctx` is a `PROV_AES_HMAC_SHA256_CTX`; `out` is writable for the returned number of bytes;
/// `inp` is readable for `inp_len` bytes.
unsafe fn tls1_multi_block_encrypt_sha256(
    vctx: *mut c_void,
    out: *mut c_uchar,
    inp: *const c_uchar,
    inp_len: usize,
    n4x: c_int,
) -> usize {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha256Ctx>();

        // As the SHA-1 body's guard: `x4 = 4 * n4x` with the authority's `n4x` 1-or-2 contract.
        let x4 = (n4x as u32).wrapping_mul(4);
        if x4 == 0 || x4 > 8 {
            return 0;
        }
        let x4 = x4 as usize;

        let mut ivs = [0u8; 128];
        // SAFETY: `ivs` is writable for `16 * x4 <= 128` bytes and `libctx` is the row's own.
        if RAND_bytes_ex((*ctx).base.libctx, ivs.as_mut_ptr(), 16 * x4, 0) <= 0 {
            return 0;
        }

        let shift = 1 + n4x as u32;
        let mut frag = (inp_len as u32) >> shift;
        let mut last = (inp_len as u32)
            .wrapping_add(frag)
            .wrapping_sub(frag << shift);
        if last > frag && (last.wrapping_add(13).wrapping_add(9) % 64) < (x4 as u32 - 1) {
            frag += 1;
            last -= x4 as u32 - 1;
        }
        let packlen = 5 + 16 + ((frag.wrapping_add(32).wrapping_add(16)) & (u32::MAX - 15));

        let md_data = (*sctx).md.data.as_ptr().cast::<u8>();
        let mut ret: usize = 0;
        let mut seq_off: usize = 0;
        for i in 0..x4 {
            let lane_len = if i == x4 - 1 { last } else { frag } as usize;
            let ciph = out.add(5 + 16 + i * packlen as usize);
            let rec = out.add(seq_off);

            let mut hdr = [0u8; 13];
            ptr::copy_nonoverlapping(md_data, hdr.as_mut_ptr(), 8);
            let mut carry = i as u32;
            let mut j = 8usize;
            while j != 0 {
                j -= 1;
                let v = hdr[j] as u32 + carry;
                hdr[j] = v as u8;
                carry = (hdr[j] as u32).wrapping_sub(carry) >> 31;
            }
            hdr[8] = *md_data.add(8);
            hdr[9] = *md_data.add(9);
            hdr[10] = *md_data.add(10);
            hdr[11] = (lane_len >> 8) as u8;
            hdr[12] = lane_len as u8;

            let lane_in = inp.add(i * frag as usize);
            let mut mac = [0u8; SHA256_DIGEST_LENGTH];
            let mut st: Sha256Ctx = core::mem::zeroed();
            copy_state(ptr::addr_of_mut!(st), ptr::addr_of!((*sctx).head));
            SHA256_Update(ptr::addr_of_mut!(st), hdr.as_ptr().cast(), 13);
            SHA256_Update(ptr::addr_of_mut!(st), lane_in.cast(), lane_len);
            SHA256_Final(mac.as_mut_ptr(), ptr::addr_of_mut!(st));
            copy_state(ptr::addr_of_mut!(st), ptr::addr_of!((*sctx).tail));
            SHA256_Update(
                ptr::addr_of_mut!(st),
                mac.as_ptr().cast(),
                SHA256_DIGEST_LENGTH,
            );
            SHA256_Final(mac.as_mut_ptr(), ptr::addr_of_mut!(st));

            ptr::copy_nonoverlapping(lane_in, ciph, lane_len);

            let macp = rec.add(5 + 16 + lane_len);
            ptr::copy_nonoverlapping(mac.as_ptr(), macp, SHA256_DIGEST_LENGTH);
            let mut plen = lane_len + SHA256_DIGEST_LENGTH;
            let pad = (15 - (plen % 16)) as u8;
            for j in 0..=(pad as usize) {
                *macp.add(SHA256_DIGEST_LENGTH + j) = pad;
            }
            plen += pad as usize + 1;
            let wire_len = plen + AES_BLOCK_SIZE;

            *rec.add(0) = *md_data.add(8);
            *rec.add(1) = *md_data.add(9);
            *rec.add(2) = *md_data.add(10);
            *rec.add(3) = (wire_len >> 8) as u8;
            *rec.add(4) = wire_len as u8;

            ptr::copy_nonoverlapping(ivs.as_ptr().add(i * 16), ciph.sub(16), 16);
            let mut ivec = [0u8; AES_BLOCK_SIZE];
            ptr::copy_nonoverlapping(ivs.as_ptr().add(i * 16), ivec.as_mut_ptr(), AES_BLOCK_SIZE);
            AES_cbc_encrypt(
                ciph,
                ciph,
                plen,
                ptr::addr_of_mut!((*ctx).ks.ks),
                ivec.as_mut_ptr(),
                1,
            );

            ret += wire_len + 5;
            seq_off += wire_len + 5;
        }

        (*ctx).multiblock_encrypt_len = ret;
        ret
    }
}

/// `aesni_cbc_hmac_sha256_tls1_multiblock_encrypt` — `cipher_aes_cbc_hmac_sha256_hw.c:811-817`.
///
/// # Safety
/// As `aesni_cbc_hmac_sha1_tls1_multiblock_encrypt`.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha256_tls1_multiblock_encrypt(
    vctx: *mut c_void,
    param: *mut EvpCtrlTls11MultiblockParam,
) -> c_int {
    // SAFETY: the caller's contract; `param` is a live parameter block.
    unsafe {
        tls1_multi_block_encrypt_sha256(
            vctx,
            (*param).out,
            (*param).inp,
            (*param).len,
            ((*param).interleave / 4) as c_int,
        ) as c_int
    }
}

/// `aesni_cbc_hmac_sha256_cipher` — `cipher_aes_cbc_hmac_sha256_hw.c:395-...`.
///
/// **Three arms are deliberately not the SHA-1 body's**, and all three are observable:
///
/// * the authority decrypts the whole buffer *before* it tests the payload length, so a refusal
///   leaves `D(C[0]) ^ IV` in the first block rather than the input ciphertext;
/// * it shifts `out`/`len` past the explicit IV *after* that decrypt, rather than copying the IV
///   out and shifting first; and
/// * its explicit-IV condition is a single `len < iv + 32 + 1` test with `iv` already set, where
///   SHA-1 has two.
///
/// A shared body would have erased all three, which is exactly the class of per-row difference that
/// a "the two variants are the same cipher" assumption hides.
///
/// # Safety
/// The `PROV_CIPHER_HW::cipher` contract.
pub(crate) unsafe extern "C" fn aesni_cbc_hmac_sha256_cipher(
    vctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let sctx = vctx.cast::<ProvAesHmacSha256Ctx>();
        let mut plen = (*ctx).payload_length;

        (*ctx).payload_length = NO_PAYLOAD_LENGTH;

        if !len.is_multiple_of(AES_BLOCK_SIZE) {
            return 0;
        }

        if ctx_enc(vctx) {
            let mut iv: usize = 0;

            if plen == NO_PAYLOAD_LENGTH {
                plen = len;
            } else if len != ((plen + SHA256_DIGEST_LENGTH + AES_BLOCK_SIZE) & AES_BLOCK_MASK) {
                return 0;
            } else if aux_tls_ver(ctx) >= TLS1_1_VERSION {
                iv = AES_BLOCK_SIZE;
            }

            sha1_style_sha256_update(
                ptr::addr_of_mut!((*sctx).md),
                in_.add(iv).cast(),
                plen.wrapping_sub(iv),
            );

            if plen != len {
                if in_ != out {
                    ptr::copy_nonoverlapping(in_, out, plen);
                }

                SHA256_Final(out.add(plen), ptr::addr_of_mut!((*sctx).md));
                copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).tail));
                sha256_update(
                    ptr::addr_of_mut!((*sctx).md),
                    out.add(plen).cast(),
                    SHA256_DIGEST_LENGTH,
                );
                SHA256_Final(out.add(plen), ptr::addr_of_mut!((*sctx).md));

                plen += SHA256_DIGEST_LENGTH;
                let l = (len - plen - 1) as c_uchar;
                while plen < len {
                    *out.add(plen) = l;
                    plen += 1;
                }
                AES_cbc_encrypt(
                    out,
                    out,
                    len,
                    ptr::addr_of_mut!((*ctx).ks.ks),
                    (*vctx).iv.as_mut_ptr(),
                    1,
                );
            } else {
                AES_cbc_encrypt(
                    in_,
                    out,
                    len,
                    ptr::addr_of_mut!((*ctx).ks.ks),
                    (*vctx).iv.as_mut_ptr(),
                    1,
                );
            }
            return 1;
        }

        // Decrypting: the whole buffer, including the explicit-IV block, and *before* the mode test.
        AES_cbc_encrypt(
            in_,
            out,
            len,
            ptr::addr_of_mut!((*ctx).ks.ks),
            (*vctx).iv.as_mut_ptr(),
            0,
        );

        if plen == NO_PAYLOAD_LENGTH {
            sha256_update(ptr::addr_of_mut!((*sctx).md), out.cast(), len);
            return 1;
        }

        let mut mac = [0u8; 64 + SHA256_DIGEST_LENGTH];
        let mut ret: c_int = 1;
        let mut iv: usize = 0;

        if (aux_aad_byte(ctx, plen - 4) as c_uint) << 8 | aux_aad_byte(ctx, plen - 3) as c_uint
            >= TLS1_1_VERSION
        {
            iv = AES_BLOCK_SIZE;
        }

        if len < (iv + SHA256_DIGEST_LENGTH + 1) {
            return 0;
        }

        // Omit the explicit IV, after the decrypt above.
        let out = out.add(iv);
        let len = len - iv;

        let raw_pad = *out.add(len - 1) as c_uint;
        let mut maxpad = (len - (SHA256_DIGEST_LENGTH + 1)) as c_uint;
        maxpad |= 255u32.wrapping_sub(maxpad) >> 24;
        maxpad &= 255;

        let mask = constant_time_ge_s(maxpad as usize, raw_pad as usize) as c_uint;
        ret &= mask as c_int;
        let pad = constant_time_select(mask as usize, raw_pad as usize, maxpad as usize) as c_uchar;

        let inp_len = len - (SHA256_DIGEST_LENGTH + pad as usize + 1);

        (*ctx).aux[plen - 2] = (inp_len >> 8) as c_uchar;
        (*ctx).aux[plen - 1] = inp_len as c_uchar;

        copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).head));
        sha256_update(
            ptr::addr_of_mut!((*sctx).md),
            (*ctx).aux.as_ptr().cast(),
            plen,
        );
        sha256_update(ptr::addr_of_mut!((*sctx).md), out.cast(), inp_len);
        SHA256_Final(mac.as_mut_ptr(), ptr::addr_of_mut!((*sctx).md));

        copy_state(ptr::addr_of_mut!((*sctx).md), ptr::addr_of!((*sctx).tail));
        sha256_update(
            ptr::addr_of_mut!((*sctx).md),
            mac.as_ptr().cast(),
            SHA256_DIGEST_LENGTH,
        );
        SHA256_Final(mac.as_mut_ptr(), ptr::addr_of_mut!((*sctx).md));

        let p = out.add(inp_len).sub((maxpad - pad as c_uint) as usize);
        let off = (maxpad - pad as c_uint) as usize;
        let mut res: c_uint = 0;
        let mut i: usize = 0;
        let mut j: usize = 0;
        while j < maxpad as usize + SHA256_DIGEST_LENGTH {
            let c = *p.add(j) as c_uint;
            let cmask = ((j.wrapping_sub(off).wrapping_sub(SHA256_DIGEST_LENGTH)) as u32 as i32
                >> 31) as c_uint;
            res |= (c ^ pad as c_uint) & !cmask;
            let cmask2 =
                cmask & (((off.wrapping_sub(1).wrapping_sub(j)) as u32 as i32 >> 31) as c_uint);
            res |= (c ^ *mac.as_ptr().add(i) as c_uint) & cmask2;
            i += (1 & cmask2) as usize;
            j += 1;
        }
        res = 0u32.wrapping_sub(0u32.wrapping_sub(res) >> 31);
        ret &= !res as c_int;
        ret
    }
}

/// The SHA-256 variant's `sha256_update`, named distinctly from the SHA-1 one only because both are
/// in this module; `cipher_aes_cbc_hmac_sha256_hw.c:73-...` is the same wrapper.
///
/// # Safety
/// `c` is a live `SHA256_CTX`; `data` is readable for `len` bytes.
unsafe fn sha1_style_sha256_update(c: *mut Sha256Ctx, data: *const c_void, len: usize) {
    // SAFETY: the caller's contract.
    unsafe { sha256_update(c, data, len) };
}

/// `static const PROV_CIPHER_HW_AES_HMAC_SHA cipher_hw_aes_hmac_sha256`.
static CIPHER_HW_AES_HMAC_SHA256: ProvCipherHwAesHmacSha = ProvCipherHwAesHmacSha {
    base: ProvCipherHw {
        init: aesni_cbc_hmac_sha256_init_key,
        cipher: aesni_cbc_hmac_sha256_cipher,
        copyctx: None,
    },
    init_mac_key: aesni_cbc_hmac_sha256_set_mac_key,
    set_tls1_aad: aesni_cbc_hmac_sha256_set_tls1_aad,
    tls1_multiblock_max_bufsize: aesni_cbc_hmac_sha256_tls1_multiblock_max_bufsize,
    tls1_multiblock_aad: aesni_cbc_hmac_sha256_tls1_multiblock_aad,
    tls1_multiblock_encrypt: aesni_cbc_hmac_sha256_tls1_multiblock_encrypt,
};

/// `const PROV_CIPHER_HW_AES_HMAC_SHA *ossl_prov_cipher_hw_aes_cbc_hmac_sha256(void)`.
///
fn ossl_prov_cipher_hw_aes_cbc_hmac_sha256() -> *const ProvCipherHwAesHmacSha {
    &CIPHER_HW_AES_HMAC_SHA256
}

#[cfg(test)]
const _: fn() -> *const ProvCipherHwAesHmacSha = ossl_prov_cipher_hw_aes_cbc_hmac_sha256;

// ---------------------------------------------------------------------------------------------
// The row layer — `cipher_aes_cbc_hmac_sha.c`
// ---------------------------------------------------------------------------------------------

/// `__FILE__` for this row's unit, which the allocation-tracking arguments carry.
///
/// The generic engine's `FILE` is `ciphercommon.c`'s, because that is where *its* `OPENSSL_zalloc`
/// calls live; these rows allocate from `cipher_aes_cbc_hmac_sha.c`, so a `CRYPTO_set_mem_functions`
/// application that reads the `file` argument sees this path. `LINE` is inert in this profile
/// (`OPENSSL_NO_CRYPTO_MDEBUG`), which is why one constant serves every site here.
const FILE_CBC_HMAC: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aes_cbc_hmac_sha.c".as_ptr();

/// `AES_CBC_HMAC_SHA_FLAGS` — `cipher_aes_cbc_hmac_sha.c:33-34`:
/// `PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_TLS1_MULTIBLOCK`.
const AES_CBC_HMAC_SHA_FLAGS: u64 = PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_TLS1_MULTIBLOCK;

/// `cipher_aes_known_settable_ctx_params` — `cipher_aes_cbc_hmac_sha.c:67-79`.
///
/// Eight keys and the terminator. The two `SIZE_T`/`UNSIGNED_INTEGER` pairs are what makes the
/// `data_size` distinction observable: `param_size_t` is 8 and `param_uint` is 4 on the same
/// `data_type`, and `RT-CIPHER` prints both.
static CBC_HMAC_SETTABLE_CTX_PARAMS: [OsslParam; 9] = [
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_MAC_KEY),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD),
    param_size_t(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_MAX_SEND_FRAGMENT),
    param_size_t(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD),
    param_uint(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE),
    param_octet_string(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC),
    param_octet_string(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC_IN),
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    END,
];

/// `aes_settable_ctx_params` — `cipher_aes_cbc_hmac_sha.c:80-84`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn aes_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CBC_HMAC_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `cipher_aes_known_gettable_ctx_params` — `cipher_aes_cbc_hmac_sha.c:285-298`.
static CBC_HMAC_GETTABLE_CTX_PARAMS: [OsslParam; 10] = [
    param_size_t(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_MAX_BUFSIZE),
    param_uint(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE),
    param_uint(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD_PACKLEN),
    param_size_t(OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC_LEN),
    param_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD),
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_octet_string(OSSL_CIPHER_PARAM_IV),
    param_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV),
    END,
];

/// `aes_gettable_ctx_params` — `cipher_aes_cbc_hmac_sha.c:299-303`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn aes_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CBC_HMAC_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `int aes_set_ctx_params(void *vctx, const OSSL_PARAM params[])` —
/// `cipher_aes_cbc_hmac_sha.c:86-217`.
///
/// The order matters: the mac key, the multiblock trio, then the TLS AAD, then `keylen`, then the
/// TLS version. Each arm that can fail returns `0` *after* raising the authority's own coordinate,
/// and `fail_at` is that pair.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();
        let hw = (*ctx).hw;

        if ossl_param_is_empty(params) {
            return 1;
        }

        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_MAC_KEY);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_102);
            }
            ((*hw).init_mac_key)(ctx.cast(), (*p).data.cast(), (*p).data_size);
        }

        let p =
            OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_MAX_SEND_FRAGMENT);
        if !p.is_null()
            && OSSL_PARAM_get_size_t(p, ptr::addr_of_mut!((*ctx).multiblock_max_send_fragment)) == 0
        {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_113);
        }

        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD);
        if !p.is_null() {
            let p1 = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE);
            let mut interleave: c_uint = 0;
            if (*p).data_type != OSSL_PARAM_OCTET_STRING
                || p1.is_null()
                || OSSL_PARAM_get_uint(p1, &mut interleave) == 0
            {
                return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_132);
            }
            let mut mb_param = EvpCtrlTls11MultiblockParam {
                out: ptr::null_mut(),
                inp: (*p).data.cast(),
                len: (*p).data_size,
                interleave,
            };
            if ((*hw).tls1_multiblock_aad)(vctx, &mut mb_param) <= 0 {
                return 0;
            }
        }

        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC);
        if !p.is_null() {
            let p1 = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE);
            let pin = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC_IN);
            let mut interleave: c_uint = 0;
            if (*p).data_type != OSSL_PARAM_OCTET_STRING
                || pin.is_null()
                || (*pin).data_type != OSSL_PARAM_OCTET_STRING
                || p1.is_null()
                || OSSL_PARAM_get_uint(p1, &mut interleave) == 0
            {
                return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_162);
            }
            let mut mb_param = EvpCtrlTls11MultiblockParam {
                out: (*p).data.cast(),
                inp: (*pin).data.cast(),
                len: (*pin).data_size,
                interleave,
            };
            if ((*hw).tls1_multiblock_encrypt)(vctx, &mut mb_param) <= 0 {
                return 0;
            }
        }

        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING || (*p).data_size > c_int::MAX as usize {
                return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_176);
            }
            if ((*hw).set_tls1_aad)(vctx, (*p).data.cast(), (*p).data_size as c_int) <= 0 {
                return 0;
            }
        }

        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() {
            let mut keylen: usize = 0;
            if OSSL_PARAM_get_size_t(p, &mut keylen) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_188);
            }
            if (*ctx).base.keylen != keylen {
                return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_192);
            }
        }

        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_VERSION);
        if !p.is_null() {
            if OSSL_PARAM_get_uint(p, ptr::addr_of_mut!((*ctx).base.tlsversion)) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_200);
            }
            if (*ctx).base.tlsversion == SSL3_VERSION || (*ctx).base.tlsversion == TLS1_VERSION {
                if (*ctx).base.removetlsfixed < AES_BLOCK_SIZE {
                    return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_206);
                }
                // No explicit IV in these versions, so nothing is removed from the buffer.
                (*ctx).base.removetlsfixed -= AES_BLOCK_SIZE;
            }
        }
        1
    }
}

/// `int aes_get_ctx_params(void *vctx, OSSL_PARAM params[])` —
/// `cipher_aes_cbc_hmac_sha.c:219-283`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_get_ctx_params(vctx: *mut c_void, params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesHmacShaCtx>();

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_MAX_BUFSIZE);
        if !p.is_null() {
            let hw = (*ctx).hw;
            let len = ((*hw).tls1_multiblock_max_bufsize)(vctx);
            if OSSL_PARAM_set_size_t(p, len as usize) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_231);
            }
        }

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_INTERLEAVE);
        if !p.is_null() && OSSL_PARAM_set_uint(p, (*ctx).multiblock_interleave) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_238);
        }

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_AAD_PACKLEN);
        if !p.is_null() && OSSL_PARAM_set_uint(p, (*ctx).multiblock_aad_packlen) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_244);
        }

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS1_MULTIBLOCK_ENC_LEN);
        if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).multiblock_encrypt_len) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_250);
        }

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD);
        if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).tls_aad_pad) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_257);
        }

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).base.keylen) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_262);
        }

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).base.ivlen) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_267);
        }

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
        if !p.is_null()
            && OSSL_PARAM_set_octet_string_or_ptr(
                p,
                (*ctx).base.oiv.as_ptr().cast(),
                (*ctx).base.ivlen,
            ) == 0
        {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_273);
        }

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UPDATED_IV);
        if !p.is_null()
            && OSSL_PARAM_set_octet_string_or_ptr(
                p,
                (*ctx).base.iv.as_ptr().cast(),
                (*ctx).base.ivlen,
            ) == 0
        {
            return fail_at(&err_sites::PROV_CIPHER_AES_CBC_HMAC_SHA_279);
        }
        1
    }
}

/// `static void base_init(...)` — `cipher_aes_cbc_hmac_sha.c:305-314`.
///
/// The two lines are the whole trick of this struct: the generic engine is handed `&meths->base`
/// (a `PROV_CIPHER_HW`), and the row then re-reads the same pointer as the *wider*
/// `PROV_CIPHER_HW_AES_HMAC_SHA`, which is why the wider type must keep `base` first.
///
/// # Safety
/// `ctx` is a freshly zeroed `PROV_AES_HMAC_SHA_CTX`; `meths` is `'static`.
unsafe fn cbchmac_base_init(
    provctx: *mut c_void,
    ctx: *mut ProvAesHmacShaCtx,
    meths: *const ProvCipherHwAesHmacSha,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
    flags: u64,
) {
    // SAFETY: the caller's contract.
    unsafe {
        ossl_cipher_generic_initkey(
            ctx.cast(),
            kbits,
            blkbits,
            ivbits,
            EVP_CIPH_CBC_MODE,
            flags,
            ptr::addr_of!((*meths).base),
            provctx,
        );
        (*ctx).hw = (*ctx).base.hw.cast();
    }
}

/// `aes_einit` — `cipher_aes_cbc_hmac_sha.c:49-56`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_einit(
    ctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if ossl_cipher_generic_einit(ctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
            return 0;
        }
        aes_set_ctx_params(ctx, params)
    }
}

/// `aes_dinit` — `cipher_aes_cbc_hmac_sha.c:58-65`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_dinit(
    ctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if ossl_cipher_generic_dinit(ctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
            return 0;
        }
        aes_set_ctx_params(ctx, params)
    }
}

/// `aes_cbc_hmac_sha1_newctx` — `cipher_aes_cbc_hmac_sha.c:316-331`.
///
/// # Safety
/// The dispatch contract.
unsafe fn aes_cbc_hmac_sha1_newctx(
    provctx: *mut c_void,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
    flags: u64,
) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `owner`
        // until it is handed to the caller below.
        let Some(owner) = OwnedCtx::<ProvAesHmacSha1Ctx>::new() else {
            return ptr::null_mut();
        };
        cbchmac_base_init(
            provctx,
            owner.as_ptr().cast::<ProvAesHmacShaCtx>(),
            ossl_prov_cipher_hw_aes_cbc_hmac_sha1(),
            kbits,
            blkbits,
            ivbits,
            flags,
        );
        owner.into_raw().cast()
    }
}

/// `aes_cbc_hmac_sha1_dupctx` — `cipher_aes_cbc_hmac_sha.c:333-344`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_cbc_hmac_sha1_dupctx(provctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 || provctx.is_null() {
            return ptr::null_mut();
        }
        CRYPTO_memdup(
            provctx,
            core::mem::size_of::<ProvAesHmacSha1Ctx>(),
            FILE_CBC_HMAC,
            LINE,
        )
    }
}

/// `aes_cbc_hmac_sha1_freectx` — `cipher_aes_cbc_hmac_sha.c:346-354`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_cbc_hmac_sha1_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAesHmacSha1Ctx>::from_raw(vctx.cast())) };
}

/// `aes_cbc_hmac_sha256_newctx` — `cipher_aes_cbc_hmac_sha.c:356-371`.
///
/// # Safety
/// The dispatch contract.
unsafe fn aes_cbc_hmac_sha256_newctx(
    provctx: *mut c_void,
    kbits: usize,
    blkbits: usize,
    ivbits: usize,
    flags: u64,
) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `owner`
        // until it is handed to the caller below.
        let Some(owner) = OwnedCtx::<ProvAesHmacSha256Ctx>::new() else {
            return ptr::null_mut();
        };
        cbchmac_base_init(
            provctx,
            owner.as_ptr().cast::<ProvAesHmacShaCtx>(),
            ossl_prov_cipher_hw_aes_cbc_hmac_sha256(),
            kbits,
            blkbits,
            ivbits,
            flags,
        );
        owner.into_raw().cast()
    }
}

/// `aes_cbc_hmac_sha256_dupctx` — `cipher_aes_cbc_hmac_sha.c:373-381`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_cbc_hmac_sha256_dupctx(provctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        CRYPTO_memdup(
            provctx,
            core::mem::size_of::<ProvAesHmacSha256Ctx>(),
            FILE_CBC_HMAC,
            LINE,
        )
    }
}

/// `aes_cbc_hmac_sha256_freectx` — `cipher_aes_cbc_hmac_sha.c:383-391`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_cbc_hmac_sha256_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAesHmacSha256Ctx>::from_raw(vctx.cast())) };
}

/// `IMPLEMENT_CIPHER` — `cipher_aes_cbc_hmac_sha.c:393-427`.
///
/// One table per row, with the fourteen entries the authority's macro writes and in its order. The
/// macro form is the authority's own: the four rows differ only in the key size and in which
/// `newctx`/`freectx`/`dupctx` trio they name, and `aes_update`/`aes_final`/`aes_cipher` are the
/// generic stream engine's.
///
/// **The table carries no `ENCRYPT_SKEY_INIT`/`DECRYPT_SKEY_INIT` arm**, unlike the generic
/// `cipher_dispatch!` above: this row is not an `IMPLEMENT_generic_cipher` row, and a walker that
/// found those ids here would be reading a table the authority does not publish.
macro_rules! cbchmac_dispatch {
    ($newctx:ident, $getparams:ident, $table:ident, $sub_newctx:path, $freectx:path, $dupctx:path,
     $kbits:literal, $blkbits:literal, $ivbits:literal) => {
        unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
            // SAFETY: the dispatch contract.
            unsafe { $sub_newctx(provctx, $kbits, $blkbits, $ivbits, AES_CBC_HMAC_SHA_FLAGS) }
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe {
                ossl_cipher_generic_get_params(
                    params,
                    EVP_CIPH_CBC_MODE,
                    AES_CBC_HMAC_SHA_FLAGS,
                    $kbits,
                    $blkbits,
                    $ivbits,
                )
            }
        }

        pub(crate) static $table: [OsslDispatch; 15] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: $freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: $dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: aes_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: aes_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: ossl_cipher_generic_stream_update as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: ossl_cipher_generic_stream_final as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
                function: ossl_cipher_generic_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: aes_get_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: aes_gettable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: aes_set_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: aes_settable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

// `ossl_aes128cbc_hmac_sha1_functions` … `ossl_aes256cbc_hmac_sha256_functions` —
// `cipher_aes_cbc_hmac_sha.c:431-438`'s four `IMPLEMENT_CIPHER` invocations.
cbchmac_dispatch!(
    aes128cbc_hmac_sha1_newctx,
    aes128cbc_hmac_sha1_get_params,
    AES128CBC_HMAC_SHA1_FUNCTIONS,
    aes_cbc_hmac_sha1_newctx,
    aes_cbc_hmac_sha1_freectx,
    aes_cbc_hmac_sha1_dupctx,
    128,
    128,
    128
);
cbchmac_dispatch!(
    aes256cbc_hmac_sha1_newctx,
    aes256cbc_hmac_sha1_get_params,
    AES256CBC_HMAC_SHA1_FUNCTIONS,
    aes_cbc_hmac_sha1_newctx,
    aes_cbc_hmac_sha1_freectx,
    aes_cbc_hmac_sha1_dupctx,
    256,
    128,
    128
);
cbchmac_dispatch!(
    aes128cbc_hmac_sha256_newctx,
    aes128cbc_hmac_sha256_get_params,
    AES128CBC_HMAC_SHA256_FUNCTIONS,
    aes_cbc_hmac_sha256_newctx,
    aes_cbc_hmac_sha256_freectx,
    aes_cbc_hmac_sha256_dupctx,
    128,
    128,
    128
);
cbchmac_dispatch!(
    aes256cbc_hmac_sha256_newctx,
    aes256cbc_hmac_sha256_get_params,
    AES256CBC_HMAC_SHA256_FUNCTIONS,
    aes_cbc_hmac_sha256_newctx,
    aes_cbc_hmac_sha256_freectx,
    aes_cbc_hmac_sha256_dupctx,
    256,
    128,
    128
);

/// The nine ETM dispatch tables, each of which the authority compiles as `{ OSSL_DISPATCH_END }` —
/// `cipher_aes_cbc_hmac_sha_etm.c:17-20` under `#ifndef AES_CBC_HMAC_SHA_ETM_CAPABLE`.
///
/// They are what `deflt_ciphers[]`'s nine `ALGC` rows point at, and they are empty because on this
/// profile the rows' predicates refuse and no walker ever reaches them. Naming them is what makes
/// the rows' presence in the census a structural fact rather than a claim, and it is why the nine
/// are `implemented` rather than `open`: the candidate's `deflt_ciphers[]` carries exactly the rows
/// the authority's does, with exactly the predicates.
///
/// The tables must be distinct `'static` items because the census joins each authority row to a
/// candidate row by alias and records the dispatch expression it found -- nine rows naming one
/// table would still join, but it would record a table the authority does not have.
macro_rules! cbchmac_etm_table {
    ($table:ident) => {
        pub(crate) static $table: [OsslDispatch; 1] = [OsslDispatch {
            function_id: OSSL_DISPATCH_END,
            function: ptr::null_mut(),
        }];
    };
}

cbchmac_etm_table!(AES128CBC_HMAC_SHA1_ETM_FUNCTIONS);
cbchmac_etm_table!(AES192CBC_HMAC_SHA1_ETM_FUNCTIONS);
cbchmac_etm_table!(AES256CBC_HMAC_SHA1_ETM_FUNCTIONS);
cbchmac_etm_table!(AES128CBC_HMAC_SHA256_ETM_FUNCTIONS);
cbchmac_etm_table!(AES192CBC_HMAC_SHA256_ETM_FUNCTIONS);
cbchmac_etm_table!(AES256CBC_HMAC_SHA256_ETM_FUNCTIONS);
cbchmac_etm_table!(AES128CBC_HMAC_SHA512_ETM_FUNCTIONS);
cbchmac_etm_table!(AES192CBC_HMAC_SHA512_ETM_FUNCTIONS);
cbchmac_etm_table!(AES256CBC_HMAC_SHA512_ETM_FUNCTIONS);

// =============================================================================================
// The `AES-*-GCM-SIV` rows — `cipher_aes_gcm_siv.c`, `cipher_aes_gcm_siv.h`,
// `cipher_aes_gcm_siv_hw.c` and `cipher_aes_gcm_siv_polyval.c` (D278)
// =============================================================================================
//
// `defltprov.c:198-200` publishes three rows inside `#ifndef OPENSSL_NO_SIV`, all of them `ALG(...)`
// rather than `ALGC(...)`, so no capability predicate is involved and they are published
// unconditionally. This section is the whole block; D277 recorded why it is landable rather than a
// Phase 9 hand-off -- there is no `RAND` call anywhere in the four units.
//
// ## The construction is driven through a fetched `AES-ECB` context, not a key schedule
//
// `aes_gcm_siv_initkey` derives the per-message authentication key and encryption key by *fetching*
// `AES-{128,192,256}-ECB` and encrypting a sequence of counter blocks with it (`EVP_CIPHER_fetch`,
// `EVP_EncryptInit_ex2`, `EVP_EncryptUpdate` -- three Phase 7 exports), then re-inits the same
// context under `msg_enc_key` for the ciphertext. So the row's dependency is on the *provider* half
// of 8.2 rather than on any internal, and the crate calls the same three exports.
//
// ## The POLYVAL multiply is GHASH's, byte-reversed, with `H` halved once
//
// RFC 8452's POLYVAL differs from GHASH's field convention by a factor of `x^-128`, which is what
// `ossl_polyval_ghash_init`'s single `mulx_ghash` expresses: it byte-reverses the authentication
// key, halves it in the field, and then hands the result to the *GHASH* table builder.
// `ossl_polyval_ghash_hash` then byte-reverses the accumulator and each input block, multiplies in
// the GHASH convention, and reverses the result. This crate's GCM model carries the field key
// rather than the authority's sixteen-entry Shoup table (`src/modes/gcm.rs` records that descent
// and why it is not transcribed), so both helpers are written against `gf_mul` and the same three
// reversals. `RT-CIPHER`'s `cbchsiv.*.tag` arm is what verifies the byte-order bridging: the tag is
// the whole observable.

use crate::crypto_abi::CRYPTO_realloc;
use crate::evp::cipher_ctx::{
    EVP_CIPHER_CTX_copy, EVP_CIPHER_CTX_free, EVP_CIPHER_CTX_new, EVP_EncryptInit_ex2,
    EVP_EncryptUpdate, EvpCipherCtx,
};
use crate::modes::gcm::gf_mul;
use crate::params::OSSL_PARAM_set_octet_string;

/// `EVP_CIPH_GCM_SIV_MODE` — `include/openssl/evp.h:322`.
const EVP_CIPH_GCM_SIV_MODE: c_uint = 0x10005;

/// `BLOCK_SIZE` — `cipher_aes_gcm_siv.h:15`.
const GCM_SIV_BLOCK_SIZE: usize = 16;
/// `NONCE_SIZE` — `cipher_aes_gcm_siv.h:16`.
const GCM_SIV_NONCE_SIZE: usize = 12;
/// `TAG_SIZE` — `cipher_aes_gcm_siv.h:17`.
const GCM_SIV_TAG_SIZE: usize = 16;
/// `AEAD_FLAGS` — `prov/ciphercommon_aead.h:16`:
/// `PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_CUSTOM_IV`. The custom-IV flag is why the IV is the
/// caller's own twelve-byte nonce rather than a block, and `get_params` publishes it.
const GCM_SIV_AEAD_FLAGS: u64 = PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_CUSTOM_IV;

/// `__FILE__` for this row's unit, as `CRYPTO_zalloc`/`CRYPTO_clear_free` report it.
const FILE_GCM_SIV: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aes_gcm_siv.c".as_ptr();

/// `UP16(x)` — `cipher_aes_gcm_siv.h:19`.
#[inline]
fn up16(x: usize) -> usize {
    (x + 15) & !0x0f
}
/// `DOWN16(x)` — `cipher_aes_gcm_siv.h:20`.
#[inline]
fn down16(x: usize) -> usize {
    x & !0x0f
}
/// `REMAINDER16(x)` — `cipher_aes_gcm_siv.h:21`.
#[inline]
fn remainder16(x: usize) -> usize {
    x & 0x0f
}
/// `IS16(x)` — `cipher_aes_gcm_siv.h:22`.
#[inline]
fn is16(x: usize) -> bool {
    x & 0x0f == 0
}

/// `GSWAP4` — `cipher_aes_gcm_siv.h:66-70`.
#[inline]
fn gswap4(n: u32) -> u32 {
    n.swap_bytes()
}

/// `GSWAP8` — `cipher_aes_gcm_siv.h:71-76`, a swap of each 32-bit half in turn; not `swap_bytes`
/// on 64-bit machines only by accident of it being the same permutation.
#[inline]
fn gswap8(n: u64) -> u64 {
    n.swap_bytes()
}

/// `mulx_ghash` — `cipher_aes_gcm_siv_polyval.c:22-44`, the little-endian arm.
///
/// `mask = -(int64_t)(t[1] & 1) & 0xe1; mask <<= 56;` is the reduction constant folded in when the
/// value's low bit is set, which is the `x^-1` step POLYVAL needs and GHASH's multiply does not.
#[inline]
fn mulx_ghash(a: &mut [u64; 2]) {
    let t0 = gswap8(a[0]);
    let t1 = gswap8(a[1]);
    let mask = if t1 & 1 == 1 { 0xe1u64 << 56 } else { 0 };
    a[1] = gswap8((t1 >> 1) ^ (t0 << 63));
    a[0] = gswap8((t0 >> 1) ^ mask);
}

/// `byte_reverse16` — `cipher_aes_gcm_siv_polyval.c:47-58`, the unaligned arm.
///
/// The authority branches on both pointers' eight-byte alignment for a two-`u64` swap; the result
/// is the same sixteen bytes either way, so the branch is not observable and the byte loop is the
/// whole function here.
#[inline]
fn byte_reverse16(out: &mut [u8; 16], in_: &[u8; 16]) {
    for i in 0..16 {
        out[i] = in_[15 - i];
    }
}

/// `void ossl_polyval_ghash_init(u128 Htable[16], const uint64_t H[2])` —
/// `cipher_aes_gcm_siv_polyval.c:61-75`.
///
/// **One entry is written, not sixteen.** The authority builds a Shoup multiplication table; this
/// crate's GCM model carries the field key instead (`src/modes/gcm.rs`'s `ossl_gcm_init_4bit`
/// records that descent), so the value `gf_mul` needs is what lands in `htable[0]`. The member's
/// *width* is contract -- see [`ProvAesGcmSivCtx::htable`] -- and its contents are read by nothing
/// outside this module.
fn polyval_ghash_init(htable: &mut [u64; 32], h: &[u8; 16]) {
    let mut rev = [0u8; 16];
    byte_reverse16(&mut rev, h);
    let mut t = [
        u64::from_ne_bytes([
            rev[0], rev[1], rev[2], rev[3], rev[4], rev[5], rev[6], rev[7],
        ]),
        u64::from_ne_bytes([
            rev[8], rev[9], rev[10], rev[11], rev[12], rev[13], rev[14], rev[15],
        ]),
    ];
    mulx_ghash(&mut t);
    // The authority's `IS_LITTLE_ENDIAN` arm -- `:68-72` -- swaps both words before handing them to
    // `ossl_gcm_init_4bit`, and the crate's model reads the pair as `H_arg[0] << 64 | H_arg[1]`.
    // **The two swaps are in the same direction and do not cancel**, which is what this line gets
    // wrong if it is reasoned rather than measured: `courts/layout/oracle-polyval.c` calls the
    // authority's own helpers out of the pinned static archive, and without the two `gswap8` calls
    // the tag is `e4361d75d58d2c8e8d707433bccbc599` where the authority's is
    // `60ae5488532667200d8e39a83e060a00`. The unit test pinning both is
    // `the_polyval_helpers_match_the_authority_oracle`.
    htable[0] = gswap8(t[0]);
    htable[1] = gswap8(t[1]);
}

/// `void ossl_polyval_ghash_hash(const u128 Htable[16], uint8_t *tag, const uint8_t *inp,
/// size_t len)` — `cipher_aes_gcm_siv_polyval.c:78-95`.
///
/// `len` is a multiple of sixteen; every caller rounds up or down first.
fn polyval_ghash_hash(htable: &[u64; 32], tag: &mut [u8; 16], inp: &[u8]) {
    let h = ((htable[0] as u128) << 64) | htable[1] as u128;
    let mut rev = [0u8; 16];
    byte_reverse16(&mut rev, tag);
    let mut out = u128::from_be_bytes(rev);
    let mut i = 0usize;
    while i + 16 <= inp.len() {
        let mut block = [0u8; 16];
        block.copy_from_slice(&inp[i..i + 16]);
        byte_reverse16(&mut rev, &block);
        out = gf_mul(out ^ u128::from_be_bytes(rev), h);
        i += 16;
    }
    let be = out.to_be_bytes();
    byte_reverse16(tag, &be);
}

/// `PROV_CIPHER_HW_AES_GCM_SIV` — `cipher_aes_gcm_siv.h:24-29`. Measured **32** bytes.
#[repr(C)]
pub(crate) struct ProvCipherHwAesGcmSiv {
    /// `int (*initkey)(void *vctx)`.
    pub initkey: unsafe extern "C" fn(*mut c_void) -> c_int,
    /// `int (*cipher)(void *vctx, unsigned char *out, const unsigned char *in, size_t len)`.
    pub cipher: unsafe extern "C" fn(*mut c_void, *mut c_uchar, *const c_uchar, usize) -> c_int,
    /// `int (*dup_ctx)(void *vdst, void *vsrc)`.
    pub dup_ctx: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    /// `void (*clean_ctx)(void *vctx)`.
    pub clean_ctx: unsafe extern "C" fn(*mut c_void),
}

/// The six one-bit fields of `PROV_AES_GCM_SIV_CTX`, which C packs into one `unsigned int`.
const GCM_SIV_F_ENC: c_uint = 1 << 0;
const GCM_SIV_F_HAVE_USER_TAG: c_uint = 1 << 1;
const GCM_SIV_F_GENERATED_TAG: c_uint = 1 << 2;
const GCM_SIV_F_USED_ENC: c_uint = 1 << 3;
const GCM_SIV_F_USED_DEC: c_uint = 1 << 4;
const GCM_SIV_F_SPEED: c_uint = 1 << 5;

/// `PROV_AES_GCM_SIV_CTX` — `cipher_aes_gcm_siv.h:32-52`.
///
/// Measured by `courts/layout/measure-gcm-siv-ctx.c`: **448** bytes, eight-aligned, with `Htable`
/// at **184**. `Htable` is the one member that cannot be written as its declared type: the
/// authority's `u128` is `unsigned __int128`, which this profile's ABI aligns to **eight** bytes,
/// while Rust's `u128` is sixteen-aligned — so `[u128; 16]` would put the table at 192 and make the
/// whole context 464. The table is therefore carried as its thirty-two `u64`s, which is the same
/// 256 bytes at the same offset. `RT-CIPHER`'s context-size assertion is what holds the total.
#[repr(C)]
pub(crate) struct ProvAesGcmSivCtx {
    /// `EVP_CIPHER_CTX *ecb_ctx`.
    pub ecb_ctx: *mut EvpCipherCtx,
    /// `const PROV_CIPHER_HW_AES_GCM_SIV *hw`.
    pub hw: *const ProvCipherHwAesGcmSiv,
    /// `uint8_t *aad` — allocated `UP16(aad_len)` bytes for `aad_len` used.
    pub aad: *mut c_uchar,
    /// `OSSL_LIB_CTX *libctx` — `PROV_LIBCTX_OF(provctx)`, the acquisition D240 identified.
    pub libctx: *mut c_void,
    /// `OSSL_PROVIDER *provctx`.
    pub provctx: *mut c_void,
    /// `size_t aad_len`.
    pub aad_len: usize,
    /// `size_t key_len`.
    pub key_len: usize,
    /// `uint8_t key_gen_key[32]`.
    pub key_gen_key: [c_uchar; 32],
    /// `uint8_t msg_enc_key[32]`.
    pub msg_enc_key: [c_uchar; 32],
    /// `uint8_t msg_auth_key[BLOCK_SIZE]`.
    pub msg_auth_key: [c_uchar; GCM_SIV_BLOCK_SIZE],
    /// `uint8_t tag[TAG_SIZE]` — the generated tag.
    pub tag: [c_uchar; GCM_SIV_TAG_SIZE],
    /// `uint8_t user_tag[TAG_SIZE]`.
    pub user_tag: [c_uchar; GCM_SIV_TAG_SIZE],
    /// `uint8_t nonce[NONCE_SIZE]`.
    pub nonce: [c_uchar; GCM_SIV_NONCE_SIZE],
    /// `u128 Htable[16]`, as its thirty-two `u64`s; see this struct's note.
    pub htable: [u64; 32],
    /// The `enc`/`have_user_tag`/`generated_tag`/`used_enc`/`used_dec`/`speed` bitfields.
    pub flags: c_uint,
}

const _: () = {
    assert!(core::mem::size_of::<ProvAesGcmSivCtx>() == 448);
    assert!(core::mem::offset_of!(ProvAesGcmSivCtx, ecb_ctx) == 0);
    assert!(core::mem::offset_of!(ProvAesGcmSivCtx, key_len) == 48);
    assert!(core::mem::offset_of!(ProvAesGcmSivCtx, msg_auth_key) == 120);
    assert!(core::mem::offset_of!(ProvAesGcmSivCtx, nonce) == 168);
    assert!(core::mem::offset_of!(ProvAesGcmSivCtx, htable) == 184);
    assert!(core::mem::offset_of!(ProvAesGcmSivCtx, flags) == 440);
    assert!(core::mem::size_of::<ProvCipherHwAesGcmSiv>() == 32);
};

/// The six bit accessors, so the bodies below read the way the authority's do.
///
/// # Safety
/// `ctx` is a live, aligned `ProvAesGcmSivCtx` that this call may read for the duration of the
/// borrow.
#[inline]
unsafe fn gsiv_flag(ctx: *const ProvAesGcmSivCtx, mask: c_uint) -> bool {
    // SAFETY: the caller's contract.
    unsafe { (*ctx).flags & mask != 0 }
}
/// Set one bitfield.
///
/// # Safety
/// `ctx` is a live, aligned `ProvAesGcmSivCtx` that this call may exclusively borrow for the
/// duration of the call.
#[inline]
unsafe fn gsiv_set(ctx: *mut ProvAesGcmSivCtx, mask: c_uint, on: bool) {
    // SAFETY: the caller's contract.
    unsafe {
        if on {
            (*ctx).flags |= mask;
        } else {
            (*ctx).flags &= !mask;
        }
    }
}

/// The authority's `err:` label in `aes_gcm_siv_initkey` — `cipher_aes_gcm_siv_hw.c:103-107`.
///
/// # Safety
/// `ctx` is a live context and `ecb` is NULL or a fetched cipher.
unsafe fn gcm_siv_initkey_err(
    ctx: *mut ProvAesGcmSivCtx,
    ecb: *mut crate::evp::cipher::EvpCipher,
) -> c_int {
    // SAFETY: the caller's contract; both frees accept NULL.
    unsafe {
        EVP_CIPHER_CTX_free((*ctx).ecb_ctx);
        EVP_CIPHER_free(ecb);
        (*ctx).ecb_ctx = ptr::null_mut();
    }
    0
}

/// `static int aes_gcm_siv_initkey(void *vctx)` — `cipher_aes_gcm_siv_hw.c:25-108`.
///
/// The two derived keys come from encrypting counter blocks `0,1` (for the authentication key) and
/// then `2..` (for the encryption key) with `AES-*-ECB` under the caller's `key_gen_key`. Every one
/// of those calls is one of the three Phase 7 exports this row depends on.
///
/// # Safety
/// The `PROV_CIPHER_HW_AES_GCM_SIV::initkey` contract.
unsafe extern "C" fn aes_gcm_siv_initkey(vctx: *mut c_void) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesGcmSivCtx>();
        let mut output = [0u8; GCM_SIV_BLOCK_SIZE];
        let mut counter: u32 = 0;
        let mut out_len: c_int;

        let ecb = match (*ctx).key_len {
            16 => EVP_CIPHER_fetch((*ctx).libctx, c"AES-128-ECB".as_ptr(), ptr::null()),
            24 => EVP_CIPHER_fetch((*ctx).libctx, c"AES-192-ECB".as_ptr(), ptr::null()),
            32 => EVP_CIPHER_fetch((*ctx).libctx, c"AES-256-ECB".as_ptr(), ptr::null()),
            // The authority's `default: goto err`.
            _ => return gcm_siv_initkey_err(ctx, ptr::null_mut()),
        };

        if (*ctx).ecb_ctx.is_null() {
            (*ctx).ecb_ctx = EVP_CIPHER_CTX_new();
            if (*ctx).ecb_ctx.is_null() {
                return gcm_siv_initkey_err(ctx, ecb);
            }
        }
        if EVP_EncryptInit_ex2(
            (*ctx).ecb_ctx,
            ecb,
            (*ctx).key_gen_key.as_ptr(),
            ptr::null(),
            ptr::null(),
        ) == 0
        {
            return gcm_siv_initkey_err(ctx, ecb);
        }

        // `union { uint32_t counter; uint8_t block[16]; }` — `data.block[4..16]` carries the nonce
        // and `data.counter` the counter for the low four bytes.
        let mut data = [0u8; GCM_SIV_BLOCK_SIZE];
        data[4..16].copy_from_slice(&(*ctx).nonce);

        gsiv_set(ctx, GCM_SIV_F_GENERATED_TAG, false);
        (*ctx).tag = [0u8; GCM_SIV_TAG_SIZE];

        // `msg_auth_key` is always sixteen bytes, whatever the AES key size.
        let mut i = 0usize;
        while i < GCM_SIV_BLOCK_SIZE {
            data[0..4].copy_from_slice(&counter.to_ne_bytes());
            out_len = GCM_SIV_BLOCK_SIZE as c_int;
            if EVP_EncryptUpdate(
                (*ctx).ecb_ctx,
                output.as_mut_ptr(),
                &mut out_len,
                data.as_ptr(),
                GCM_SIV_BLOCK_SIZE as c_int,
            ) == 0
            {
                return gcm_siv_initkey_err(ctx, ecb);
            }
            ptr::copy_nonoverlapping(
                output.as_ptr(),
                core::ptr::addr_of_mut!((*ctx).msg_auth_key)
                    .cast::<u8>()
                    .add(i),
                8,
            );
            counter = counter.wrapping_add(1);
            i += 8;
        }

        // `msg_enc_key` is tied to the key size.
        let mut i = 0usize;
        while i < (*ctx).key_len {
            data[0..4].copy_from_slice(&counter.to_ne_bytes());
            out_len = GCM_SIV_BLOCK_SIZE as c_int;
            if EVP_EncryptUpdate(
                (*ctx).ecb_ctx,
                output.as_mut_ptr(),
                &mut out_len,
                data.as_ptr(),
                GCM_SIV_BLOCK_SIZE as c_int,
            ) == 0
            {
                return gcm_siv_initkey_err(ctx, ecb);
            }
            ptr::copy_nonoverlapping(
                output.as_ptr(),
                core::ptr::addr_of_mut!((*ctx).msg_enc_key)
                    .cast::<u8>()
                    .add(i),
                8,
            );
            counter = counter.wrapping_add(1);
            i += 8;
        }

        if EVP_EncryptInit_ex2(
            (*ctx).ecb_ctx,
            ecb,
            (*ctx).msg_enc_key.as_ptr(),
            ptr::null(),
            ptr::null(),
        ) == 0
        {
            return gcm_siv_initkey_err(ctx, ecb);
        }

        // Freshen up the state.
        gsiv_set(ctx, GCM_SIV_F_USED_ENC, false);
        gsiv_set(ctx, GCM_SIV_F_USED_DEC, false);
        EVP_CIPHER_free(ecb);
        1
    }
}

/// `static int aes_gcm_siv_aad(PROV_AES_GCM_SIV_CTX *ctx, const unsigned char *aad, size_t len)` —
/// `cipher_aes_gcm_siv_hw.c:110-138`.
///
/// # Safety
/// `ctx` is a live context; `aad` is readable for `len` bytes.
unsafe fn aes_gcm_siv_aad(ctx: *mut ProvAesGcmSivCtx, aad: *const c_uchar, len: usize) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        // A length of zero resets the AAD.
        if len == 0 {
            CRYPTO_free((*ctx).aad.cast(), FILE_GCM_SIV, LINE);
            (*ctx).aad = ptr::null_mut();
            (*ctx).aad_len = 0;
            return 1;
        }
        let to_alloc = up16((*ctx).aad_len + len);
        // RFC 8452's limit on the AAD.
        if (to_alloc as u64) > (1u64 << 36) {
            return 0;
        }
        let p = CRYPTO_realloc((*ctx).aad.cast(), to_alloc, FILE_GCM_SIV, LINE).cast::<c_uchar>();
        if p.is_null() {
            return 0;
        }
        (*ctx).aad = p;
        ptr::copy_nonoverlapping(aad, p.add((*ctx).aad_len), len);
        (*ctx).aad_len += len;
        if to_alloc > (*ctx).aad_len {
            ptr::write_bytes(p.add((*ctx).aad_len), 0, to_alloc - (*ctx).aad_len);
        }
        1
    }
}

/// `static int aes_gcm_siv_encrypt(PROV_AES_GCM_SIV_CTX *ctx, const unsigned char *in,
/// unsigned char *out, size_t len)` — `cipher_aes_gcm_siv_hw.c:140-199`.
///
/// # Safety
/// `ctx` is a live context; `in` is readable for `len` bytes and `out` writable for `len`.
unsafe fn aes_gcm_siv_encrypt(
    ctx: *mut ProvAesGcmSivCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut len_blk = [0u64; 2];
        let mut counter_block = [0u8; GCM_SIV_TAG_SIZE];
        let mut out_len: c_int;
        let mut error = false;

        gsiv_set(ctx, GCM_SIV_F_GENERATED_TAG, false);
        if !gsiv_flag(ctx, GCM_SIV_F_SPEED) && gsiv_flag(ctx, GCM_SIV_F_USED_ENC) {
            return 0;
        }
        // The authority's `int64_t` test, which a length above 2^36 takes.
        if len > (1usize << 36) {
            return 0;
        }

        len_blk[0] = ((*ctx).aad_len as u64).wrapping_mul(8);
        len_blk[1] = (len as u64).wrapping_mul(8);
        let mut s_s = [0u8; GCM_SIV_TAG_SIZE];
        polyval_ghash_init(&mut (*ctx).htable, &(*ctx).msg_auth_key);

        if !(*ctx).aad.is_null() {
            // The AAD is allocated with padding, rounded up.
            let n = up16((*ctx).aad_len);
            let src = core::slice::from_raw_parts((*ctx).aad, n);
            polyval_ghash_hash(&(*ctx).htable, &mut s_s, src);
        }
        if down16(len) > 0 {
            let src = core::slice::from_raw_parts(in_, down16(len));
            polyval_ghash_hash(&(*ctx).htable, &mut s_s, src);
        }
        if !is16(len) {
            let mut padding = [0u8; GCM_SIV_BLOCK_SIZE];
            ptr::copy_nonoverlapping(in_.add(down16(len)), padding.as_mut_ptr(), remainder16(len));
            polyval_ghash_hash(&(*ctx).htable, &mut s_s, &padding);
        }
        // The two length words, whose byte order is the authority's native one.
        let mut len_bytes = [0u8; 16];
        len_bytes[0..8].copy_from_slice(&len_blk[0].to_ne_bytes());
        len_bytes[8..16].copy_from_slice(&len_blk[1].to_ne_bytes());
        polyval_ghash_hash(&(*ctx).htable, &mut s_s, &len_bytes);

        for (b, n) in s_s.iter_mut().zip((*ctx).nonce.iter()) {
            *b ^= *n;
        }
        s_s[GCM_SIV_TAG_SIZE - 1] &= 0x7f;

        out_len = GCM_SIV_TAG_SIZE as c_int;
        if EVP_EncryptUpdate(
            (*ctx).ecb_ctx,
            (*ctx).tag.as_mut_ptr(),
            &mut out_len,
            s_s.as_ptr(),
            GCM_SIV_TAG_SIZE as c_int,
        ) == 0
        {
            error = true;
        }
        counter_block.copy_from_slice(&(*ctx).tag);
        counter_block[GCM_SIV_TAG_SIZE - 1] |= 0x80;

        if aes_gcm_siv_ctr32(ctx, counter_block.as_ptr(), out, in_, len) == 0 {
            error = true;
        }

        gsiv_set(ctx, GCM_SIV_F_GENERATED_TAG, !error);
        // Regardless of error.
        gsiv_set(ctx, GCM_SIV_F_USED_ENC, true);
        if error {
            0
        } else {
            1
        }
    }
}

/// `static int aes_gcm_siv_decrypt(PROV_AES_GCM_SIV_CTX *ctx, const unsigned char *in,
/// unsigned char *out, size_t len)` — `cipher_aes_gcm_siv_hw.c:201-264`.
///
/// # Safety
/// As `aes_gcm_siv_encrypt`.
unsafe fn aes_gcm_siv_decrypt(
    ctx: *mut ProvAesGcmSivCtx,
    in_: *const c_uchar,
    out: *mut c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut counter_block = [0u8; GCM_SIV_TAG_SIZE];
        let mut len_blk = [0u64; 2];
        let mut out_len: c_int;
        let mut error = false;

        gsiv_set(ctx, GCM_SIV_F_GENERATED_TAG, false);
        if !gsiv_flag(ctx, GCM_SIV_F_SPEED) && gsiv_flag(ctx, GCM_SIV_F_USED_DEC) {
            return 0;
        }
        if len > (1usize << 36) {
            return 0;
        }

        counter_block.copy_from_slice(&(*ctx).user_tag);
        counter_block[GCM_SIV_TAG_SIZE - 1] |= 0x80;

        if aes_gcm_siv_ctr32(ctx, counter_block.as_ptr(), out, in_, len) == 0 {
            error = true;
        }

        len_blk[0] = ((*ctx).aad_len as u64).wrapping_mul(8);
        len_blk[1] = (len as u64).wrapping_mul(8);
        let mut s_s = [0u8; GCM_SIV_TAG_SIZE];
        polyval_ghash_init(&mut (*ctx).htable, &(*ctx).msg_auth_key);
        if !(*ctx).aad.is_null() {
            let n = up16((*ctx).aad_len);
            let src = core::slice::from_raw_parts((*ctx).aad, n);
            polyval_ghash_hash(&(*ctx).htable, &mut s_s, src);
        }
        if down16(len) > 0 {
            // The *decrypted* text, which is what makes this arm different from the encrypting one.
            let src = core::slice::from_raw_parts(out, down16(len));
            polyval_ghash_hash(&(*ctx).htable, &mut s_s, src);
        }
        if !is16(len) {
            let mut padding = [0u64; 2];
            ptr::copy_nonoverlapping(
                out.add(down16(len)),
                padding.as_mut_ptr().cast::<c_uchar>(),
                remainder16(len),
            );
            let mut pb = [0u8; 16];
            pb[0..8].copy_from_slice(&padding[0].to_ne_bytes());
            pb[8..16].copy_from_slice(&padding[1].to_ne_bytes());
            polyval_ghash_hash(&(*ctx).htable, &mut s_s, &pb);
        }
        let mut len_bytes = [0u8; 16];
        len_bytes[0..8].copy_from_slice(&len_blk[0].to_ne_bytes());
        len_bytes[8..16].copy_from_slice(&len_blk[1].to_ne_bytes());
        polyval_ghash_hash(&(*ctx).htable, &mut s_s, &len_bytes);

        for (b, n) in s_s.iter_mut().zip((*ctx).nonce.iter()) {
            *b ^= *n;
        }
        s_s[GCM_SIV_TAG_SIZE - 1] &= 0x7f;

        out_len = GCM_SIV_TAG_SIZE as c_int;
        if EVP_EncryptUpdate(
            (*ctx).ecb_ctx,
            (*ctx).tag.as_mut_ptr(),
            &mut out_len,
            s_s.as_ptr(),
            GCM_SIV_TAG_SIZE as c_int,
        ) == 0
        {
            error = true;
        }
        gsiv_set(ctx, GCM_SIV_F_GENERATED_TAG, !error);
        // Regardless of error.
        gsiv_set(ctx, GCM_SIV_F_USED_DEC, true);
        if error {
            0
        } else {
            1
        }
    }
}

/// `static int aes_gcm_siv_finish(PROV_AES_GCM_SIV_CTX *ctx)` —
/// `cipher_aes_gcm_siv_hw.c:266-283`.
///
/// # Safety
/// `ctx` is a live context.
unsafe fn aes_gcm_siv_finish(ctx: *mut ProvAesGcmSivCtx) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if gsiv_flag(ctx, GCM_SIV_F_ENC) {
            // Generate the tag when Final is the first, empty-message operation.
            if !gsiv_flag(ctx, GCM_SIV_F_GENERATED_TAG)
                && aes_gcm_siv_encrypt(ctx, ptr::null(), ptr::null_mut(), 0) == 0
            {
                return 0;
            }
            return gsiv_flag(ctx, GCM_SIV_F_GENERATED_TAG) as c_int;
        }
        if !gsiv_flag(ctx, GCM_SIV_F_GENERATED_TAG)
            && aes_gcm_siv_decrypt(ctx, ptr::null(), ptr::null_mut(), 0) == 0
        {
            return 0;
        }
        let same = CRYPTO_memcmp(
            (*ctx).tag.as_ptr().cast(),
            (*ctx).user_tag.as_ptr().cast(),
            GCM_SIV_TAG_SIZE,
        ) == 0;
        (same && gsiv_flag(ctx, GCM_SIV_F_HAVE_USER_TAG)) as c_int
    }
}

/// `static int aes_gcm_siv_cipher(void *vctx, unsigned char *out, const unsigned char *in,
/// size_t len)` — `cipher_aes_gcm_siv_hw.c:285-302`.
///
/// Three-way on the two pointers, which is how the row layer routes AAD, payload and final through
/// one function.
///
/// # Safety
/// As `aes_gcm_siv_encrypt`.
unsafe extern "C" fn aes_gcm_siv_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesGcmSivCtx>();
        // `EncryptFinal`/`DecryptFinal`.
        if in_.is_null() {
            return aes_gcm_siv_finish(ctx);
        }
        // The associated data.
        if out.is_null() {
            return aes_gcm_siv_aad(ctx, in_, len);
        }
        if gsiv_flag(ctx, GCM_SIV_F_ENC) {
            return aes_gcm_siv_encrypt(ctx, in_, out, len);
        }
        aes_gcm_siv_decrypt(ctx, in_, out, len)
    }
}

/// `static void aes_gcm_siv_clean_ctx(void *vctx)` — `cipher_aes_gcm_siv_hw.c:304-310`.
///
/// # Safety
/// `vctx` is a live context.
unsafe extern "C" fn aes_gcm_siv_clean_ctx(vctx: *mut c_void) {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesGcmSivCtx>();
        if !(*ctx).ecb_ctx.is_null() {
            EVP_CIPHER_CTX_free((*ctx).ecb_ctx);
            (*ctx).ecb_ctx = ptr::null_mut();
        }
    }
}

/// `static int aes_gcm_siv_dup_ctx(void *vdst, void *vsrc)` — `cipher_aes_gcm_siv_hw.c:312-330`.
///
/// # Safety
/// `vdst` and `vsrc` are live, distinct contexts.
unsafe extern "C" fn aes_gcm_siv_dup_ctx(vdst: *mut c_void, vsrc: *mut c_void) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let dst = vdst.cast::<ProvAesGcmSivCtx>();
        let src = vsrc.cast::<ProvAesGcmSivCtx>();

        (*dst).ecb_ctx = ptr::null_mut();
        if !(*src).ecb_ctx.is_null() {
            (*dst).ecb_ctx = EVP_CIPHER_CTX_new();
            if (*dst).ecb_ctx.is_null() {
                return 0;
            }
            if EVP_CIPHER_CTX_copy((*dst).ecb_ctx, (*src).ecb_ctx) == 0 {
                EVP_CIPHER_CTX_free((*dst).ecb_ctx);
                (*dst).ecb_ctx = ptr::null_mut();
                return 0;
            }
        }
        1
    }
}

/// `static const PROV_CIPHER_HW_AES_GCM_SIV aes_gcm_siv_hw` —
/// `cipher_aes_gcm_siv_hw.c:332-337`.
static AES_GCM_SIV_HW: ProvCipherHwAesGcmSiv = ProvCipherHwAesGcmSiv {
    initkey: aes_gcm_siv_initkey,
    cipher: aes_gcm_siv_cipher,
    dup_ctx: aes_gcm_siv_dup_ctx,
    clean_ctx: aes_gcm_siv_clean_ctx,
};

/// `const PROV_CIPHER_HW_AES_GCM_SIV *ossl_prov_cipher_hw_aes_gcm_siv(size_t keybits)` —
/// `cipher_aes_gcm_siv_hw.c:339-342`. The argument is ignored: one vtable serves all three rows.
///
fn ossl_prov_cipher_hw_aes_gcm_siv(_keybits: usize) -> *const ProvCipherHwAesGcmSiv {
    &AES_GCM_SIV_HW
}

#[cfg(test)]
const _: fn(usize) -> *const ProvCipherHwAesGcmSiv = ossl_prov_cipher_hw_aes_gcm_siv;

/// `static int aes_gcm_siv_ctr32(PROV_AES_GCM_SIV_CTX *ctx, const unsigned char *init_counter,
/// unsigned char *out, const unsigned char *in, size_t len)` —
/// `cipher_aes_gcm_siv_hw.c:345-383`.
///
/// AES-CTR with a *native* little-endian counter word, which is why the row says it "needs
/// AES-CTR32, which is different than the AES-CTR implementation": the increment is on
/// `block.x32[0]` in host byte order, so a big-endian machine takes the other branch.
///
/// # Safety
/// As `aes_gcm_siv_encrypt`.
unsafe fn aes_gcm_siv_ctr32(
    ctx: *mut ProvAesGcmSivCtx,
    init_counter: *const c_uchar,
    out: *mut c_uchar,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut keystream = [0u8; GCM_SIV_BLOCK_SIZE];
        let mut block = [0u8; GCM_SIV_BLOCK_SIZE];
        let mut out_len: c_int;
        let mut error = false;
        let mut counter: u32 = 0;

        ptr::copy_nonoverlapping(init_counter, block.as_mut_ptr(), GCM_SIV_BLOCK_SIZE);
        if cfg!(target_endian = "big") {
            counter = gswap4(u32::from_ne_bytes([block[0], block[1], block[2], block[3]]));
        }

        let mut i = 0usize;
        while i < len {
            out_len = GCM_SIV_BLOCK_SIZE as c_int;
            if EVP_EncryptUpdate(
                (*ctx).ecb_ctx,
                keystream.as_mut_ptr(),
                &mut out_len,
                block.as_ptr(),
                GCM_SIV_BLOCK_SIZE as c_int,
            ) == 0
            {
                error = true;
            }
            if cfg!(target_endian = "little") {
                let w = u32::from_ne_bytes([block[0], block[1], block[2], block[3]]);
                block[0..4].copy_from_slice(&w.wrapping_add(1).to_ne_bytes());
            } else {
                counter = counter.wrapping_add(1);
                block[0..4].copy_from_slice(&gswap4(counter).to_ne_bytes());
            }
            let mut todo = len - i;
            if todo > keystream.len() {
                todo = keystream.len();
            }
            for (j, k) in keystream.iter().enumerate().take(todo) {
                *out.add(i + j) = *in_.add(i + j) ^ *k;
            }
            i += GCM_SIV_BLOCK_SIZE;
        }
        if error {
            0
        } else {
            1
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The `AES-*-GCM-SIV` row layer — `cipher_aes_gcm_siv.c`
// ---------------------------------------------------------------------------------------------

/// `static void *ossl_aes_gcm_siv_newctx(void *provctx, size_t keybits)` —
/// `cipher_aes_gcm_siv.c:27-42`.
///
/// **The `PROV_LIBCTX_OF(provctx)` line is the one D240 identified.** `aes_gcm_siv_initkey` fetches
/// `AES-*-ECB` through `ctx->libctx`, so this row's sub-fetches resolve in the library context of
/// the provider that created it. `src/provider/ctx.rs`'s `prov_libctx_of` is the crate's own
/// transcription of that macro, and it answers NULL for the NULL `provctx` this crate's
/// `ossl_default_provider_init` still publishes -- the D117 residual D240 records, whose observable
/// difference is a private-`OSSL_LIB_CTX` fetch and which `RT-CIPHER`'s private-context arm is what
/// measures.
///
/// # Safety
/// The dispatch contract.
unsafe fn ossl_aes_gcm_siv_newctx(provctx: *mut c_void, keybits: usize) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `owner`
        // until it is handed to the caller below.
        let Some(owner) = OwnedCtx::<ProvAesGcmSivCtx>::new() else {
            return ptr::null_mut();
        };
        let ctx = owner.as_ptr();
        (*ctx).key_len = keybits / 8;
        (*ctx).hw = ossl_prov_cipher_hw_aes_gcm_siv(keybits);
        (*ctx).libctx = crate::provider::ctx::prov_libctx_of(provctx);
        (*ctx).provctx = provctx;
        owner.into_raw().cast()
    }
}

/// `static void ossl_aes_gcm_siv_freectx(void *vctx)` — `cipher_aes_gcm_siv.c:44-54`.
///
/// The `aad` free passes **`aad_len`**, the used length, not the `UP16(...)` the allocation
/// rounded up to -- the authority's own line, and the number reaches a caller's allocator through
/// `CRYPTO_set_mem_functions`, so it is transcribed rather than tidied.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_aes_gcm_siv_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release
    // (the AAD member release and the hardware `clean_ctx` included).
    unsafe { drop(OwnedCtx::<ProvAesGcmSivCtx>::from_raw(vctx.cast())) };
}

/// `static void *ossl_aes_gcm_siv_dupctx(void *vctx)` — `cipher_aes_gcm_siv.c:56-89`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_aes_gcm_siv_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        let in_ = vctx.cast::<ProvAesGcmSivCtx>();
        if (*in_).hw.is_null() {
            return ptr::null_mut();
        }
        let ret = CRYPTO_memdup(
            vctx,
            core::mem::size_of::<ProvAesGcmSivCtx>(),
            FILE_GCM_SIV,
            LINE,
        )
        .cast::<ProvAesGcmSivCtx>();
        if ret.is_null() {
            return ptr::null_mut();
        }
        // NULL-out the things created later.
        (*ret).aad = ptr::null_mut();
        (*ret).ecb_ctx = ptr::null_mut();

        if !(*in_).aad.is_null() {
            (*ret).aad = CRYPTO_memdup((*in_).aad.cast(), up16((*ret).aad_len), FILE_GCM_SIV, LINE)
                .cast::<c_uchar>();
            if (*ret).aad.is_null() {
                return gcm_siv_dupctx_err(ret);
            }
        }
        if ((*(*in_).hw).dup_ctx)(ret.cast(), in_.cast()) == 0 {
            return gcm_siv_dupctx_err(ret);
        }
        ret.cast()
    }
}

/// The authority's `err:` label in `ossl_aes_gcm_siv_dupctx` — `cipher_aes_gcm_siv.c:83-88`.
///
/// # Safety
/// `ret` is a context this module allocated.
unsafe fn gcm_siv_dupctx_err(ret: *mut ProvAesGcmSivCtx) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        CRYPTO_clear_free((*ret).aad.cast(), (*ret).aad_len, FILE_GCM_SIV, LINE);
        CRYPTO_free(ret.cast(), FILE_GCM_SIV, LINE);
    }
    ptr::null_mut()
}

/// `static int ossl_aes_gcm_siv_init(void *vctx, const unsigned char *key, size_t keylen,
/// const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[], int enc)` —
/// `cipher_aes_gcm_siv.c:91-121`.
///
/// # Safety
/// The dispatch contract.
unsafe fn ossl_aes_gcm_siv_init(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
    enc: c_int,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return 0;
        }
        let ctx = vctx.cast::<ProvAesGcmSivCtx>();

        gsiv_set(ctx, GCM_SIV_F_ENC, enc != 0);

        if !key.is_null() {
            if keylen != (*ctx).key_len {
                return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_104);
            }
            ptr::copy_nonoverlapping(key, (*ctx).key_gen_key.as_mut_ptr(), (*ctx).key_len);
        }
        if !iv.is_null() {
            if ivlen != GCM_SIV_NONCE_SIZE {
                return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_111);
            }
            ptr::copy_nonoverlapping(iv, (*ctx).nonce.as_mut_ptr(), GCM_SIV_NONCE_SIZE);
        }

        if ((*(*ctx).hw).initkey)(vctx) == 0 {
            return 0;
        }

        aes_gcm_siv_set_ctx_params(vctx, params)
    }
}

/// `static int ossl_aes_gcm_siv_einit(...)` — `cipher_aes_gcm_siv.c:123-128`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_aes_gcm_siv_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { ossl_aes_gcm_siv_init(vctx, key, keylen, iv, ivlen, params, 1) }
}

/// `static int ossl_aes_gcm_siv_dinit(...)` — `cipher_aes_gcm_siv.c:130-135`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_aes_gcm_siv_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe { ossl_aes_gcm_siv_init(vctx, key, keylen, iv, ivlen, params, 0) }
}

/// `ossl_aes_gcm_siv_stream_update`, which `cipher_aes_gcm_siv.c:137` defines as
/// `ossl_aes_gcm_siv_cipher`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_aes_gcm_siv_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesGcmSivCtx>();

        if is_running() == 0 {
            return 0;
        }
        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_148);
        }

        let error = ((*(*ctx).hw).cipher)(vctx, out, in_, inl) == 0;

        if !outl.is_null() && !error {
            *outl = inl;
        }
        if error {
            0
        } else {
            1
        }
    }
}

/// `static int ossl_aes_gcm_siv_stream_final(void *vctx, unsigned char *out, size_t *outl,
/// size_t outsize)` — `cipher_aes_gcm_siv.c:159-173`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_aes_gcm_siv_stream_final(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesGcmSivCtx>();

        if is_running() == 0 {
            return 0;
        }

        let error = ((*(*ctx).hw).cipher)(vctx, out, ptr::null(), 0) == 0;

        if !outl.is_null() && !error {
            *outl = 0;
        }
        if error {
            0
        } else {
            1
        }
    }
}

/// `static int ossl_aes_gcm_siv_get_ctx_params(void *vctx, OSSL_PARAM params[])` —
/// `cipher_aes_gcm_siv.c:175-200`.
///
/// The `tag` arm's guard is the row's own: the tag is only readable when the context is
/// **encrypting** and a tag has actually been produced, and the caller's buffer must be exactly
/// sixteen bytes. A decrypting context answering its `get_params` with a tag is a refusal, not an
/// empty string.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn ossl_aes_gcm_siv_get_ctx_params(
    vctx: *mut c_void,
    params: *mut OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesGcmSivCtx>();

        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null()
            && (*p).data_type == OSSL_PARAM_OCTET_STRING
            && (!gsiv_flag(ctx, GCM_SIV_F_ENC)
                || !gsiv_flag(ctx, GCM_SIV_F_GENERATED_TAG)
                || (*p).data_size != GCM_SIV_TAG_SIZE
                || OSSL_PARAM_set_octet_string(p, (*ctx).tag.as_ptr().cast(), GCM_SIV_TAG_SIZE)
                    == 0)
        {
            return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_185);
        }
        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
        if !p.is_null() && OSSL_PARAM_set_size_t(p, GCM_SIV_TAG_SIZE) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_191);
        }
        let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).key_len) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_196);
        }
        1
    }
}

/// `aes_gcm_siv_known_gettable_ctx_params` — `cipher_aes_gcm_siv.c:202-207`.
static GCM_SIV_GETTABLE_CTX_PARAMS: [OsslParam; 4] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    END,
];

/// `ossl_aes_gcm_siv_gettable_ctx_params` — `cipher_aes_gcm_siv.c:209-213`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn ossl_aes_gcm_siv_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    GCM_SIV_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `static int ossl_aes_gcm_siv_set_ctx_params(void *vctx, const OSSL_PARAM params[])` —
/// `cipher_aes_gcm_siv.c:215-259`.
///
/// Three arms, and the tag one is asymmetric on purpose: it is **only** consumed while decrypting,
/// because an encrypting context's tag is produced rather than supplied.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aes_gcm_siv_set_ctx_params(
    vctx: *mut c_void,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvAesGcmSivCtx>();
        let mut speed: c_uint = 0;

        if ossl_param_is_empty(params) {
            return 1;
        }

        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING || (*p).data_size != GCM_SIV_TAG_SIZE {
                return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_228);
            }
            if !gsiv_flag(ctx, GCM_SIV_F_ENC) {
                ptr::copy_nonoverlapping(
                    (*p).data.cast::<c_uchar>(),
                    (*ctx).user_tag.as_mut_ptr(),
                    GCM_SIV_TAG_SIZE,
                );
                gsiv_set(ctx, GCM_SIV_F_HAVE_USER_TAG, true);
            }
        }
        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_SPEED);
        if !p.is_null() {
            if OSSL_PARAM_get_uint(p, &mut speed) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_239);
            }
            gsiv_set(ctx, GCM_SIV_F_SPEED, speed != 0);
        }
        let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() {
            let mut key_len: usize = 0;
            if OSSL_PARAM_get_size_t(p, &mut key_len) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_249);
            }
            // The key length cannot be modified.
            if key_len != (*ctx).key_len {
                return fail_at(&err_sites::PROV_CIPHER_AES_GCM_SIV_254);
            }
        }
        1
    }
}

/// `aes_gcm_siv_known_settable_ctx_params` — `cipher_aes_gcm_siv.c:261-266`.
static GCM_SIV_SETTABLE_CTX_PARAMS: [OsslParam; 4] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_uint(OSSL_CIPHER_PARAM_SPEED),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    END,
];

/// `ossl_aes_gcm_siv_settable_ctx_params` — `cipher_aes_gcm_siv.c:267-271`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn ossl_aes_gcm_siv_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    GCM_SIV_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `#define IMPLEMENT_cipher(alg, lc, UCMODE, flags, kbits, blkbits, ivbits)` —
/// `cipher_aes_gcm_siv.c:273-312`.
///
/// One table per key size, with the fourteen entries the authority's macro writes and in its order.
/// The three rows differ only in `kbits`: their `newctx` wrappers pass it to the shared
/// `ossl_aes_gcm_siv_newctx`, and `get_params` publishes it along with `ivbits` = 96, which is why
/// the IV is a twelve-byte nonce.
macro_rules! gcm_siv_dispatch {
    ($opc_newctx:ident, $getparams:ident, $table:ident, $kbits:literal) => {
        unsafe extern "C" fn $opc_newctx(provctx: *mut c_void) -> *mut c_void {
            // SAFETY: the dispatch contract.
            unsafe { ossl_aes_gcm_siv_newctx(provctx, $kbits) }
        }

        unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
            // SAFETY: the dispatch contract.
            unsafe {
                ossl_cipher_generic_get_params(
                    params,
                    EVP_CIPH_GCM_SIV_MODE,
                    GCM_SIV_AEAD_FLAGS,
                    $kbits,
                    8,
                    96,
                )
            }
        }

        pub(crate) static $table: [OsslDispatch; 15] = [
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_NEWCTX,
                function: $opc_newctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FREECTX,
                function: ossl_aes_gcm_siv_freectx as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_DUPCTX,
                function: ossl_aes_gcm_siv_dupctx as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                function: ossl_aes_gcm_siv_einit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                function: ossl_aes_gcm_siv_dinit as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_UPDATE,
                function: ossl_aes_gcm_siv_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_FINAL,
                function: ossl_aes_gcm_siv_stream_final as *mut c_void,
            },
            OsslDispatch {
                function_id: crate::evp::cipher::OSSL_FUNC_CIPHER_CIPHER,
                function: ossl_aes_gcm_siv_cipher as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                function: $getparams as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                function: ossl_cipher_generic_gettable_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                function: ossl_aes_gcm_siv_get_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                function: ossl_aes_gcm_siv_gettable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                function: aes_gcm_siv_set_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                function: ossl_aes_gcm_siv_settable_ctx_params as *mut c_void,
            },
            OsslDispatch {
                function_id: OSSL_DISPATCH_END,
                function: ptr::null_mut(),
            },
        ];
    };
}

// `ossl_aes128gcm_siv_functions` … `ossl_aes256gcm_siv_functions` —
// `cipher_aes_gcm_siv.c:314-316`'s three `IMPLEMENT_cipher` invocations.
gcm_siv_dispatch!(
    aes128gcm_siv_newctx,
    aes128gcm_siv_get_params,
    AES128GCM_SIV_FUNCTIONS,
    128
);
gcm_siv_dispatch!(
    aes192gcm_siv_newctx,
    aes192gcm_siv_get_params,
    AES192GCM_SIV_FUNCTIONS,
    192
);
gcm_siv_dispatch!(
    aes256gcm_siv_newctx,
    aes256gcm_siv_get_params,
    AES256GCM_SIV_FUNCTIONS,
    256
);

// ---------------------------------------------------------------------------------------------
// `deflt_ciphers[]` — the rows, in `defltprov.c`'s order
// ---------------------------------------------------------------------------------------------

/// A row's alias string, verbatim from `providers/implementations/include/prov/names.h`.
macro_rules! alias {
    ($name:ident, $value:literal) => {
        const $name: *const c_char = concat!($value, "\0").as_ptr().cast();
    };
}
alias!(N_NULL, "NULL");
alias!(N_CHACHA20, "ChaCha20");
// `defltprov.c:327`, the last cipher row in the authority's table and this crate's. **Mixed
// case**, like `ChaCha20` above it and unlike every other alias in this list -- which is why the
// name is copied rather than case-folded.
alias!(N_CHACHA20_POLY1305, "ChaCha20-Poly1305");
// The **whole** alias sequence, OIDs included -- `prov/names.h:168-172`. The first version of this
// block used the primary names alone, which is the short-alias defect D244 exists for.
alias!(N_SM4_ECB, "SM4-ECB:1.2.156.10197.1.104.1");
alias!(N_SM4_CBC, "SM4-CBC:SM4:1.2.156.10197.1.104.2");
alias!(N_SM4_CTR, "SM4-CTR:1.2.156.10197.1.104.7");
alias!(N_SM4_OFB, "SM4-OFB:SM4-OFB128:1.2.156.10197.1.104.3");
alias!(N_SM4_CFB, "SM4-CFB:SM4-CFB128:1.2.156.10197.1.104.4");
// The **whole** alias sequence, OIDs included -- `prov/names.h:114-134`. ARIA's mode names carry
// their own OIDs under `1.2.410.200046.1.1.*`, and only the CBC rows carry a short alias
// (`ARIA128`/`ARIA192`/`ARIA256`), exactly as SM4's CBC carries `SM4`.
alias!(N_ARIA_256_ECB, "ARIA-256-ECB:1.2.410.200046.1.1.11");
alias!(N_ARIA_192_ECB, "ARIA-192-ECB:1.2.410.200046.1.1.6");
alias!(N_ARIA_128_ECB, "ARIA-128-ECB:1.2.410.200046.1.1.1");
alias!(N_ARIA_256_CBC, "ARIA-256-CBC:ARIA256:1.2.410.200046.1.1.12");
alias!(N_ARIA_192_CBC, "ARIA-192-CBC:ARIA192:1.2.410.200046.1.1.7");
alias!(N_ARIA_128_CBC, "ARIA-128-CBC:ARIA128:1.2.410.200046.1.1.2");
alias!(N_ARIA_256_OFB, "ARIA-256-OFB:1.2.410.200046.1.1.14");
alias!(N_ARIA_192_OFB, "ARIA-192-OFB:1.2.410.200046.1.1.9");
alias!(N_ARIA_128_OFB, "ARIA-128-OFB:1.2.410.200046.1.1.4");
alias!(N_ARIA_256_CFB, "ARIA-256-CFB:1.2.410.200046.1.1.13");
alias!(N_ARIA_192_CFB, "ARIA-192-CFB:1.2.410.200046.1.1.8");
alias!(N_ARIA_128_CFB, "ARIA-128-CFB:1.2.410.200046.1.1.3");
alias!(N_ARIA_256_CFB1, "ARIA-256-CFB1");
alias!(N_ARIA_192_CFB1, "ARIA-192-CFB1");
alias!(N_ARIA_128_CFB1, "ARIA-128-CFB1");
alias!(N_ARIA_256_CFB8, "ARIA-256-CFB8");
alias!(N_ARIA_192_CFB8, "ARIA-192-CFB8");
alias!(N_ARIA_128_CFB8, "ARIA-128-CFB8");
alias!(N_ARIA_256_CTR, "ARIA-256-CTR:1.2.410.200046.1.1.15");
alias!(N_ARIA_192_CTR, "ARIA-192-CTR:1.2.410.200046.1.1.10");
alias!(N_ARIA_128_CTR, "ARIA-128-CTR:1.2.410.200046.1.1.5");
// The ARIA and SM4 GCM rows' sequences -- `prov/names.h:108-110` and `:173`. All three carry an OID
// and no short alias, unlike their CBC rows, and all four sit immediately before the CCM rows in
// `names.h` exactly as they do in `defltprov.c`.
alias!(N_ARIA_256_GCM, "ARIA-256-GCM:1.2.410.200046.1.1.36");
alias!(N_ARIA_192_GCM, "ARIA-192-GCM:1.2.410.200046.1.1.35");
alias!(N_ARIA_128_GCM, "ARIA-128-GCM:1.2.410.200046.1.1.34");
alias!(N_SM4_GCM, "SM4-GCM:1.2.156.10197.1.104.8");

// The ARIA and SM4 CCM rows' sequences -- `prov/names.h:111-113` and `:174`. Neither carries a
// short alias, unlike their CBC rows.
alias!(N_ARIA_256_CCM, "ARIA-256-CCM:1.2.410.200046.1.1.39");
alias!(N_ARIA_192_CCM, "ARIA-192-CCM:1.2.410.200046.1.1.38");
alias!(N_ARIA_128_CCM, "ARIA-128-CCM:1.2.410.200046.1.1.37");
alias!(N_SM4_CCM, "SM4-CCM:1.2.156.10197.1.104.9");
alias!(N_SM4_XTS, "SM4-XTS:1.2.156.10197.1.104.10");
alias!(N_AES_256_ECB, "AES-256-ECB:2.16.840.1.101.3.4.1.41");
alias!(N_AES_192_ECB, "AES-192-ECB:2.16.840.1.101.3.4.1.21");
alias!(N_AES_128_ECB, "AES-128-ECB:2.16.840.1.101.3.4.1.1");
alias!(N_AES_256_CBC, "AES-256-CBC:AES256:2.16.840.1.101.3.4.1.42");
alias!(N_AES_192_CBC, "AES-192-CBC:AES192:2.16.840.1.101.3.4.1.22");
alias!(N_AES_128_CBC, "AES-128-CBC:AES128:2.16.840.1.101.3.4.1.2");
alias!(N_AES_128_CBC_CTS, "AES-128-CBC-CTS");
alias!(N_AES_192_CBC_CTS, "AES-192-CBC-CTS");
alias!(N_AES_256_CBC_CTS, "AES-256-CBC-CTS");
alias!(N_AES_256_OFB, "AES-256-OFB:2.16.840.1.101.3.4.1.43");
alias!(N_AES_192_OFB, "AES-192-OFB:2.16.840.1.101.3.4.1.23");
alias!(N_AES_128_OFB, "AES-128-OFB:2.16.840.1.101.3.4.1.3");
alias!(N_AES_256_CFB, "AES-256-CFB:2.16.840.1.101.3.4.1.44");
alias!(N_AES_192_CFB, "AES-192-CFB:2.16.840.1.101.3.4.1.24");
alias!(N_AES_128_CFB, "AES-128-CFB:2.16.840.1.101.3.4.1.4");
alias!(N_AES_256_CFB1, "AES-256-CFB1");
alias!(N_AES_192_CFB1, "AES-192-CFB1");
alias!(N_AES_128_CFB1, "AES-128-CFB1");
alias!(N_AES_256_CFB8, "AES-256-CFB8");
alias!(N_AES_192_CFB8, "AES-192-CFB8");
alias!(N_AES_128_CFB8, "AES-128-CFB8");
alias!(N_AES_256_CTR, "AES-256-CTR");
alias!(N_AES_192_CTR, "AES-192-CTR");
alias!(N_AES_128_CTR, "AES-128-CTR");
alias!(N_AES_256_XTS, "AES-256-XTS:1.3.111.2.1619.0.1.2");
alias!(N_AES_128_XTS, "AES-128-XTS:1.3.111.2.1619.0.1.1");
alias!(N_AES_256_OCB, "AES-256-OCB");
alias!(N_AES_192_OCB, "AES-192-OCB");
alias!(N_AES_128_OCB, "AES-128-OCB");
alias!(N_CAMELLIA_256_ECB, "CAMELLIA-256-ECB:0.3.4401.5.3.1.9.41");
alias!(N_CAMELLIA_192_ECB, "CAMELLIA-192-ECB:0.3.4401.5.3.1.9.21");
alias!(N_CAMELLIA_128_ECB, "CAMELLIA-128-ECB:0.3.4401.5.3.1.9.1");
alias!(
    N_CAMELLIA_256_CBC,
    "CAMELLIA-256-CBC:CAMELLIA256:1.2.392.200011.61.1.1.1.4"
);
alias!(
    N_CAMELLIA_192_CBC,
    "CAMELLIA-192-CBC:CAMELLIA192:1.2.392.200011.61.1.1.1.3"
);
alias!(
    N_CAMELLIA_128_CBC,
    "CAMELLIA-128-CBC:CAMELLIA128:1.2.392.200011.61.1.1.1.2"
);
alias!(N_CAMELLIA_128_CBC_CTS, "CAMELLIA-128-CBC-CTS");
alias!(N_CAMELLIA_192_CBC_CTS, "CAMELLIA-192-CBC-CTS");
alias!(N_CAMELLIA_256_CBC_CTS, "CAMELLIA-256-CBC-CTS");
alias!(N_CAMELLIA_256_OFB, "CAMELLIA-256-OFB:0.3.4401.5.3.1.9.43");
alias!(N_CAMELLIA_192_OFB, "CAMELLIA-192-OFB:0.3.4401.5.3.1.9.23");
alias!(N_CAMELLIA_128_OFB, "CAMELLIA-128-OFB:0.3.4401.5.3.1.9.3");
alias!(N_CAMELLIA_256_CFB, "CAMELLIA-256-CFB:0.3.4401.5.3.1.9.44");
alias!(N_CAMELLIA_192_CFB, "CAMELLIA-192-CFB:0.3.4401.5.3.1.9.24");
alias!(N_CAMELLIA_128_CFB, "CAMELLIA-128-CFB:0.3.4401.5.3.1.9.4");
alias!(N_CAMELLIA_256_CFB1, "CAMELLIA-256-CFB1");
alias!(N_CAMELLIA_192_CFB1, "CAMELLIA-192-CFB1");
alias!(N_CAMELLIA_128_CFB1, "CAMELLIA-128-CFB1");
alias!(N_CAMELLIA_256_CFB8, "CAMELLIA-256-CFB8");
alias!(N_CAMELLIA_192_CFB8, "CAMELLIA-192-CFB8");
alias!(N_CAMELLIA_128_CFB8, "CAMELLIA-128-CFB8");
alias!(N_CAMELLIA_256_CTR, "CAMELLIA-256-CTR:0.3.4401.5.3.1.9.49");
alias!(N_CAMELLIA_192_CTR, "CAMELLIA-192-CTR:0.3.4401.5.3.1.9.29");
alias!(N_CAMELLIA_128_CTR, "CAMELLIA-128-CTR:0.3.4401.5.3.1.9.9");
alias!(N_DES_EDE3_ECB, "DES-EDE3-ECB:DES-EDE3");
alias!(N_DES_EDE3_CBC, "DES-EDE3-CBC:DES3:1.2.840.113549.3.7");
alias!(N_DES_EDE3_OFB, "DES-EDE3-OFB");
alias!(N_DES_EDE3_CFB, "DES-EDE3-CFB");
alias!(N_DES_EDE3_CFB8, "DES-EDE3-CFB8");
alias!(N_DES_EDE3_CFB1, "DES-EDE3-CFB1");
// `PROV_NAMES_DES3_WRAP` — `prov/names.h:163`. It carries the S/MIME CMS 3DES wrap OID and no
// short `id-` spelling, and it sits between `DES-EDE3-CFB1` and `DES-EDE-ECB` in both `names.h`
// and `defltprov.c:308`.
alias!(
    N_DES3_WRAP,
    "DES3-WRAP:id-smime-alg-CMS3DESwrap:1.2.840.113549.1.9.16.3.6"
);
alias!(N_DES_EDE_ECB, "DES-EDE-ECB:DES-EDE:1.3.14.3.2.17");
alias!(N_DES_EDE_CBC, "DES-EDE-CBC");
alias!(N_DES_EDE_OFB, "DES-EDE-OFB");
alias!(N_DES_EDE_CFB, "DES-EDE-CFB");
alias!(N_AES_128_SIV, "AES-128-SIV");
alias!(N_AES_192_SIV, "AES-192-SIV");
alias!(N_AES_256_SIV, "AES-256-SIV");
// The AES GCM rows' sequences -- `prov/names.h:74-76`, which sit immediately before the CCM three
// exactly as they do in `defltprov.c`. Each carries both a short OID alias and the long `id-`
// spelling, unlike the CCM three below.
alias!(
    N_AES_256_GCM,
    "AES-256-GCM:id-aes256-GCM:2.16.840.1.101.3.4.1.46"
);
alias!(
    N_AES_192_GCM,
    "AES-192-GCM:id-aes192-GCM:2.16.840.1.101.3.4.1.26"
);
alias!(
    N_AES_128_GCM,
    "AES-128-GCM:id-aes128-GCM:2.16.840.1.101.3.4.1.6"
);
alias!(
    N_AES_256_CCM,
    "AES-256-CCM:id-aes256-CCM:2.16.840.1.101.3.4.1.47"
);
alias!(
    N_AES_192_CCM,
    "AES-192-CCM:id-aes192-CCM:2.16.840.1.101.3.4.1.27"
);
alias!(
    N_AES_128_CCM,
    "AES-128-CCM:id-aes128-CCM:2.16.840.1.101.3.4.1.7"
);
alias!(
    N_AES_256_WRAP,
    "AES-256-WRAP:id-aes256-wrap:AES256-WRAP:2.16.840.1.101.3.4.1.45"
);
alias!(
    N_AES_192_WRAP,
    "AES-192-WRAP:id-aes192-wrap:AES192-WRAP:2.16.840.1.101.3.4.1.25"
);
alias!(
    N_AES_128_WRAP,
    "AES-128-WRAP:id-aes128-wrap:AES128-WRAP:2.16.840.1.101.3.4.1.5"
);
alias!(
    N_AES_256_WRAP_PAD,
    "AES-256-WRAP-PAD:id-aes256-wrap-pad:AES256-WRAP-PAD:2.16.840.1.101.3.4.1.48"
);
alias!(
    N_AES_192_WRAP_PAD,
    "AES-192-WRAP-PAD:id-aes192-wrap-pad:AES192-WRAP-PAD:2.16.840.1.101.3.4.1.28"
);
alias!(
    N_AES_128_WRAP_PAD,
    "AES-128-WRAP-PAD:id-aes128-wrap-pad:AES128-WRAP-PAD:2.16.840.1.101.3.4.1.8"
);
alias!(N_AES_256_WRAP_INV, "AES-256-WRAP-INV:AES256-WRAP-INV");
// The thirteen `AES-*-CBC-HMAC-*` rows, `defltprov.c:220-245`. Each name is a single alias with no
// OID, per `prov/names.h:92-95` and `:214-222`.
alias!(N_AES_128_CBC_HMAC_SHA1, "AES-128-CBC-HMAC-SHA1");
alias!(N_AES_256_CBC_HMAC_SHA1, "AES-256-CBC-HMAC-SHA1");
alias!(N_AES_128_CBC_HMAC_SHA256, "AES-128-CBC-HMAC-SHA256");
alias!(N_AES_256_CBC_HMAC_SHA256, "AES-256-CBC-HMAC-SHA256");
alias!(N_AES_128_CBC_HMAC_SHA1_ETM, "AES-128-CBC-HMAC-SHA1-ETM");
alias!(N_AES_192_CBC_HMAC_SHA1_ETM, "AES-192-CBC-HMAC-SHA1-ETM");
alias!(N_AES_256_CBC_HMAC_SHA1_ETM, "AES-256-CBC-HMAC-SHA1-ETM");
alias!(N_AES_128_CBC_HMAC_SHA256_ETM, "AES-128-CBC-HMAC-SHA256-ETM");
alias!(N_AES_192_CBC_HMAC_SHA256_ETM, "AES-192-CBC-HMAC-SHA256-ETM");
alias!(N_AES_256_CBC_HMAC_SHA256_ETM, "AES-256-CBC-HMAC-SHA256-ETM");
alias!(N_AES_128_CBC_HMAC_SHA512_ETM, "AES-128-CBC-HMAC-SHA512-ETM");
alias!(N_AES_192_CBC_HMAC_SHA512_ETM, "AES-192-CBC-HMAC-SHA512-ETM");
alias!(N_AES_256_CBC_HMAC_SHA512_ETM, "AES-256-CBC-HMAC-SHA512-ETM");
// The three `AES-*-GCM-SIV` rows, `defltprov.c:198-200`, inside `#ifndef OPENSSL_NO_SIV`. Single
// aliases with no OID, per `prov/names.h:105-107`.
alias!(N_AES_128_GCM_SIV, "AES-128-GCM-SIV");
alias!(N_AES_192_GCM_SIV, "AES-192-GCM-SIV");
alias!(N_AES_256_GCM_SIV, "AES-256-GCM-SIV");
alias!(N_AES_192_WRAP_INV, "AES-192-WRAP-INV:AES192-WRAP-INV");
alias!(N_AES_128_WRAP_INV, "AES-128-WRAP-INV:AES128-WRAP-INV");
alias!(
    N_AES_256_WRAP_PAD_INV,
    "AES-256-WRAP-PAD-INV:AES256-WRAP-PAD-INV"
);
alias!(
    N_AES_192_WRAP_PAD_INV,
    "AES-192-WRAP-PAD-INV:AES192-WRAP-PAD-INV"
);
alias!(
    N_AES_128_WRAP_PAD_INV,
    "AES-128-WRAP-PAD-INV:AES128-WRAP-PAD-INV"
);

/// A `deflt_ciphers[]` row.
/// `ALG(NAMES, FUNC)` over `ALGC(NAMES, FUNC, NULL)` — `providers/defltprov.c:34-35`.
///
/// **The table is `OSSL_ALGORITHM_CAPABLE[]`, not `OSSL_ALGORITHM[]`.** The authority's
/// `deflt_ciphers` is the former; `deflt_query` answers the latter, filled by
/// `ossl_prov_cache_exported_algorithms` at provider init. Every `ALG` row here is an `ALGC` row
/// whose `capable` is `NULL`, which is why `row` below and a future `capable_row` differ in one
/// field.
///
/// **The property definition is `"provider=default"`, not NULL, and that is observable.** The
/// authority's two macros are
///
/// ```c
/// #define ALGC(NAMES, FUNC, CHECK) { { NAMES, "provider=default", FUNC }, CHECK }
/// #define ALG(NAMES, FUNC) ALGC(NAMES, FUNC, NULL)
/// ```
///
/// so every `deflt_ciphers[]` row carries the default provider's own property, and a fetch whose
/// property query is `provider=default` resolves through it. A NULL here is not the same thing:
/// measured, `EVP_CIPHER_fetch(NULL, "AES-128-CBC", "provider=default")` answers 1 on the authority
/// and answered **0** with NULL, and `"provider!=default"` answered **1** where the authority
/// answers 0 -- the predicate inverted rather than merely absent. The digest and MAC tables already
/// carried it (`DEFLT_DIGESTS` uses `DEFAULT_PROPERTIES`), which is what made this one row
/// constructor the whole of the divergence (D247).
const fn row(names: *const c_char, implementation: *const c_void) -> OsslAlgorithmCapable {
    capable_row(names, implementation, None)
}

/// An `ALGC(NAMES, FUNC, CHECK)` row — the same constructor with a capability predicate.
const fn capable_row(
    names: *const c_char,
    implementation: *const c_void,
    capable: Option<AlgorithmCapability>,
) -> OsslAlgorithmCapable {
    OsslAlgorithmCapable {
        alg: OsslAlgorithm {
            algorithm_names: names,
            property_definition: c"provider=default".as_ptr(),
            implementation,
            algorithm_description: ptr::null(),
        },
        capable,
    }
}

/// `static const OSSL_ALGORITHM_CAPABLE deflt_ciphers[]` — `providers/defltprov.c:161-330`,
/// restricted to the rows this half implements, in the authority's order.
pub(crate) static DEFLT_CIPHERS: [OsslAlgorithmCapable; 140] = [
    row(N_NULL, NULL_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_ECB, AES256ECB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_ECB, AES192ECB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_ECB, AES128ECB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_CBC, AES256CBC_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_CBC, AES192CBC_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_CBC, AES128CBC_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_CBC_CTS, AES128CBCCTS_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_CBC_CTS, AES192CBCCTS_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_CBC_CTS, AES256CBCCTS_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_OFB, AES256OFB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_OFB, AES192OFB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_OFB, AES128OFB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_CFB, AES256CFB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_CFB, AES192CFB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_CFB, AES128CFB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_CFB1, AES256CFB1_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_CFB1, AES192CFB1_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_CFB1, AES128CFB1_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_CFB8, AES256CFB8_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_CFB8, AES192CFB8_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_CFB8, AES128CFB8_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_CTR, AES256CTR_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_CTR, AES192CTR_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_CTR, AES128CTR_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_XTS, AES256XTS_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_XTS, AES128XTS_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_OCB, AES256OCB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_OCB, AES192OCB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_OCB, AES128OCB_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_SIV, AES128SIV_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_SIV, AES192SIV_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_SIV, AES256SIV_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_GCM_SIV, AES128GCM_SIV_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_GCM_SIV, AES192GCM_SIV_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_GCM_SIV, AES256GCM_SIV_FUNCTIONS.as_ptr().cast()),
    row(
        N_AES_256_GCM,
        cipher_gcm::AES256GCM_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_AES_192_GCM,
        cipher_gcm::AES192GCM_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_AES_128_GCM,
        cipher_gcm::AES128GCM_FUNCTIONS.as_ptr().cast(),
    ),
    row(N_AES_256_CCM, AES256CCM_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_CCM, AES192CCM_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_CCM, AES128CCM_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_WRAP, AES256WRAP_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_WRAP, AES192WRAP_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_WRAP, AES128WRAP_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_WRAP_PAD, AES256WRAPPAD_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_WRAP_PAD, AES192WRAPPAD_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_WRAP_PAD, AES128WRAPPAD_FUNCTIONS.as_ptr().cast()),
    row(N_AES_256_WRAP_INV, AES256WRAPINV_FUNCTIONS.as_ptr().cast()),
    row(N_AES_192_WRAP_INV, AES192WRAPINV_FUNCTIONS.as_ptr().cast()),
    row(N_AES_128_WRAP_INV, AES128WRAPINV_FUNCTIONS.as_ptr().cast()),
    row(
        N_AES_256_WRAP_PAD_INV,
        AES256WRAPPADINV_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_AES_192_WRAP_PAD_INV,
        AES192WRAPPADINV_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_AES_128_WRAP_PAD_INV,
        AES128WRAPPADINV_FUNCTIONS.as_ptr().cast(),
    ),
    // The thirteen `ALGC(...)` `AES-*-CBC-HMAC-*` rows, `defltprov.c:220-245`.
    //
    // **Four are published on this host and nine are not, and both facts are reproduced here
    // rather than assumed.** The four non-ETM rows carry `ossl_cipher_capable_aes_cbc_hmac_sha1` /
    // `_sha256`, which are `OPENSSL_ia32cap_P[1] & (1 << 25)`; the nine ETM rows carry
    // `ossl_cipher_capable_aes_cbc_hmac_sha{1,256,512}_etm`, which this profile compiles as the
    // `AES_CBC_HMAC_SHA_ETM_CAPABLE`-absent stub returning 0, so
    // `ossl_prov_cache_exported_algorithms` drops them and `EVP_CIPHER_fetch` answers NULL for all
    // nine. They are listed -- with empty dispatch tables, as the authority's are -- because the
    // authority's `deflt_ciphers[]` carries them, so the census reads them as the rows they are
    // instead of as nine omissions. Their ETM predicates are what makes the drop a measurement
    // rather than a comment.
    capable_row(
        N_AES_128_CBC_HMAC_SHA1,
        AES128CBC_HMAC_SHA1_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha1),
    ),
    capable_row(
        N_AES_256_CBC_HMAC_SHA1,
        AES256CBC_HMAC_SHA1_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha1),
    ),
    capable_row(
        N_AES_128_CBC_HMAC_SHA256,
        AES128CBC_HMAC_SHA256_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha256),
    ),
    capable_row(
        N_AES_256_CBC_HMAC_SHA256,
        AES256CBC_HMAC_SHA256_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha256),
    ),
    capable_row(
        N_AES_128_CBC_HMAC_SHA1_ETM,
        AES128CBC_HMAC_SHA1_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha1_etm),
    ),
    capable_row(
        N_AES_192_CBC_HMAC_SHA1_ETM,
        AES192CBC_HMAC_SHA1_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha1_etm),
    ),
    capable_row(
        N_AES_256_CBC_HMAC_SHA1_ETM,
        AES256CBC_HMAC_SHA1_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha1_etm),
    ),
    capable_row(
        N_AES_128_CBC_HMAC_SHA256_ETM,
        AES128CBC_HMAC_SHA256_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha256_etm),
    ),
    capable_row(
        N_AES_192_CBC_HMAC_SHA256_ETM,
        AES192CBC_HMAC_SHA256_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha256_etm),
    ),
    capable_row(
        N_AES_256_CBC_HMAC_SHA256_ETM,
        AES256CBC_HMAC_SHA256_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha256_etm),
    ),
    capable_row(
        N_AES_128_CBC_HMAC_SHA512_ETM,
        AES128CBC_HMAC_SHA512_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha512_etm),
    ),
    capable_row(
        N_AES_192_CBC_HMAC_SHA512_ETM,
        AES192CBC_HMAC_SHA512_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha512_etm),
    ),
    capable_row(
        N_AES_256_CBC_HMAC_SHA512_ETM,
        AES256CBC_HMAC_SHA512_ETM_FUNCTIONS.as_ptr().cast(),
        Some(ossl_cipher_capable_aes_cbc_hmac_sha512_etm),
    ),
    // The `AES-*-GCM-SIV` trio, `defltprov.c:198-200`, immediately before the `AES-*-GCM` three and
    // inside the same block. All three are `ALG(...)` rows with no capability predicate, and
    // `cipher_aes_gcm_siv.c:314-316` differs only in `keybits`.
    // The `ARIA` family, `defltprov.c:246-274`, after the AES-CBC-HMAC `ALGC` rows and before
    // `CAMELLIA`. The six GCM and CCM rows precede these in the authority; the GCM three are
    // Phase 9's on `RAND_bytes_ex` and the CCM three are landed below, ahead of the mode rows
    // because that is where the authority puts them.
    row(
        N_ARIA_256_GCM,
        cipher_gcm::ARIA256GCM_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_ARIA_192_GCM,
        cipher_gcm::ARIA192GCM_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_ARIA_128_GCM,
        cipher_gcm::ARIA128GCM_FUNCTIONS.as_ptr().cast(),
    ),
    row(N_ARIA_256_CCM, ARIA256CCM_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_192_CCM, ARIA192CCM_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_128_CCM, ARIA128CCM_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_256_ECB, ARIA256ECB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_192_ECB, ARIA192ECB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_128_ECB, ARIA128ECB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_256_CBC, ARIA256CBC_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_192_CBC, ARIA192CBC_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_128_CBC, ARIA128CBC_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_256_OFB, ARIA256OFB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_192_OFB, ARIA192OFB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_128_OFB, ARIA128OFB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_256_CFB, ARIA256CFB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_192_CFB, ARIA192CFB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_128_CFB, ARIA128CFB_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_256_CFB1, ARIA256CFB1_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_192_CFB1, ARIA192CFB1_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_128_CFB1, ARIA128CFB1_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_256_CFB8, ARIA256CFB8_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_192_CFB8, ARIA192CFB8_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_128_CFB8, ARIA128CFB8_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_256_CTR, ARIA256CTR_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_192_CTR, ARIA192CTR_FUNCTIONS.as_ptr().cast()),
    row(N_ARIA_128_CTR, ARIA128CTR_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_256_ECB, CAMELLIA256ECB_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_192_ECB, CAMELLIA192ECB_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_128_ECB, CAMELLIA128ECB_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_256_CBC, CAMELLIA256CBC_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_192_CBC, CAMELLIA192CBC_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_128_CBC, CAMELLIA128CBC_FUNCTIONS.as_ptr().cast()),
    row(
        N_CAMELLIA_128_CBC_CTS,
        CAMELLIA128CBCCTS_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_CAMELLIA_192_CBC_CTS,
        CAMELLIA192CBCCTS_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_CAMELLIA_256_CBC_CTS,
        CAMELLIA256CBCCTS_FUNCTIONS.as_ptr().cast(),
    ),
    row(N_CAMELLIA_256_OFB, CAMELLIA256OFB_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_192_OFB, CAMELLIA192OFB_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_128_OFB, CAMELLIA128OFB_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_256_CFB, CAMELLIA256CFB_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_192_CFB, CAMELLIA192CFB_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_128_CFB, CAMELLIA128CFB_FUNCTIONS.as_ptr().cast()),
    row(
        N_CAMELLIA_256_CFB1,
        CAMELLIA256CFB1_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_CAMELLIA_192_CFB1,
        CAMELLIA192CFB1_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_CAMELLIA_128_CFB1,
        CAMELLIA128CFB1_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_CAMELLIA_256_CFB8,
        CAMELLIA256CFB8_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_CAMELLIA_192_CFB8,
        CAMELLIA192CFB8_FUNCTIONS.as_ptr().cast(),
    ),
    row(
        N_CAMELLIA_128_CFB8,
        CAMELLIA128CFB8_FUNCTIONS.as_ptr().cast(),
    ),
    row(N_CAMELLIA_256_CTR, CAMELLIA256CTR_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_192_CTR, CAMELLIA192CTR_FUNCTIONS.as_ptr().cast()),
    row(N_CAMELLIA_128_CTR, CAMELLIA128CTR_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE3_ECB, TDES_EDE3_ECB_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE3_CBC, TDES_EDE3_CBC_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE3_OFB, TDES_EDE3_OFB_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE3_CFB, TDES_EDE3_CFB_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE3_CFB8, TDES_EDE3_CFB8_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE3_CFB1, TDES_EDE3_CFB1_FUNCTIONS.as_ptr().cast()),
    row(
        N_DES3_WRAP,
        cipher_tdes_wrap::TDES_WRAP_CBC_FUNCTIONS.as_ptr().cast(),
    ),
    row(N_DES_EDE_ECB, TDES_EDE2_ECB_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE_CBC, TDES_EDE2_CBC_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE_OFB, TDES_EDE2_OFB_FUNCTIONS.as_ptr().cast()),
    row(N_DES_EDE_CFB, TDES_EDE2_CFB_FUNCTIONS.as_ptr().cast()),
    row(N_SM4_GCM, cipher_gcm::SM4128GCM_FUNCTIONS.as_ptr().cast()),
    row(N_SM4_CCM, SM4128CCM_FUNCTIONS.as_ptr().cast()),
    row(N_SM4_ECB, SM4128ECB_FUNCTIONS.as_ptr().cast()),
    row(N_SM4_CBC, SM4128CBC_FUNCTIONS.as_ptr().cast()),
    row(N_SM4_CTR, SM4128CTR_FUNCTIONS.as_ptr().cast()),
    row(N_SM4_OFB, SM4128OFB128_FUNCTIONS.as_ptr().cast()),
    row(N_SM4_CFB, SM4128CFB128_FUNCTIONS.as_ptr().cast()),
    row(N_SM4_XTS, SM4128XTS_FUNCTIONS.as_ptr().cast()),
    row(N_CHACHA20, CHACHA20_FUNCTIONS.as_ptr().cast()),
    row(
        N_CHACHA20_POLY1305,
        ossl_chacha20_ossl_poly1305_functions.as_ptr().cast(),
    ),
    OsslAlgorithmCapable {
        alg: OsslAlgorithm {
            algorithm_names: ptr::null(),
            property_definition: ptr::null(),
            implementation: ptr::null(),
            algorithm_description: ptr::null(),
        },
        capable: None,
    },
];

/// `static OSSL_ALGORITHM exported_ciphers[OSSL_NELEM(deflt_ciphers)]` — `providers/defltprov.c:332`,
/// the destination `ossl_prov_cache_exported_algorithms` fills and the `OSSL_OP_CIPHER` arm of
/// `deflt_query` answers.
///
/// The authority declares it a plain `static` and fills it in `ossl_default_provider_init`
/// (`defltprov.c:804`) before the provider is published, so every later read is single-threaded
/// against the write. This crate keeps the same discipline: the only writer is
/// `crate::provider::cipher::cache_exported_ciphers`, called from provider init, and every reader
/// goes through [`exported_ciphers`].
static EXPORTED_CIPHERS: SyncCell<[OsslAlgorithm; 140]> = SyncCell(UnsafeCell::new(
    [OsslAlgorithm {
        algorithm_names: ptr::null(),
        property_definition: ptr::null(),
        implementation: ptr::null(),
        algorithm_description: ptr::null(),
    }; 140],
));

/// A `static` the crate mutates once at provider init and shares afterwards, exactly as the
/// authority does with `exported_ciphers`.
///
/// **Invariant witness.** Stored: the fixed `[OsslAlgorithm; 140]` table whose pointers name
/// `'static` literals and `'static` dispatch tables. Writer: [`fill_exported_ciphers`], reached
/// only through [`EXPORTED_CIPHERS_INIT`]'s `Once`, so there is exactly one write and it is
/// serialised against every other caller. Readers: [`exported_ciphers`] also enters the same
/// `Once`; `Once::call_once` publishes with release semantics and every returning caller has the
/// acquire edge, after which the cell is never mutated. `Sync` is therefore sound for this
/// concrete array: shared access is either the serialised initialisation or the immutable
/// post-initialisation read, never a concurrent write/read pair. The impl is deliberately not
/// generic over `T`, because that would claim the discipline for types whose access patterns the
/// module cannot see.
struct SyncCell<T>(UnsafeCell<T>);
// SAFETY: the field is written only inside `EXPORTED_CIPHERS_INIT`'s `Once` initialiser and is
// read-only afterwards; see the invariant witness above.
unsafe impl Sync for SyncCell<[OsslAlgorithm; 140]> {}

/// Serialises the single fill of [`EXPORTED_CIPHERS`]. The authority has no lock here and relies
/// on `ossl_default_provider_init` running before publication; this crate keeps that ordering but
/// makes it a property of the cell rather than a caller comment, because two concurrent
/// `OSSL_PROVIDER` constructions can each call the init function before either is inserted into
/// the provider store.
static EXPORTED_CIPHERS_INIT: std::sync::Once = std::sync::Once::new();

/// The one write of [`EXPORTED_CIPHERS`]; `Once` guarantees it runs once and never concurrently
/// with a reader.
fn fill_exported_ciphers() {
    // SAFETY: `DEFLT_CIPHERS` is the module's own NULL-named terminated table and the destination
    // is the module's own array of the same length; `Once` makes this the sole writer.
    unsafe {
        ossl_prov_cache_exported_algorithms(
            DEFLT_CIPHERS.as_ptr(),
            EXPORTED_CIPHERS.0.get().cast(),
        );
    }
}

/// `void ossl_prov_cache_exported_algorithms(deflt_ciphers, exported_ciphers)` — `defltprov.c:804`,
/// called from `ossl_default_provider_init`.
///
/// The authority's caller obligation (fill once, before publication) is enforced here by
/// [`EXPORTED_CIPHERS_INIT`], so this is a safe function.
pub(crate) fn cache_exported_ciphers() {
    EXPORTED_CIPHERS_INIT.call_once(fill_exported_ciphers);
}

/// The `OSSL_OP_CIPHER` arm's table: the capability-filtered copy, once
/// [`cache_exported_ciphers`] has run.
///
/// Before that call its first row is `NULL`-named, which is the authority's own state and the
/// reason `ossl_prov_cache_exported_algorithms`'s guard is the test it is. Entering the same
/// `Once` here gives the reader the acquire edge from the writer (and lets a reader that races
/// ahead of provider publication perform the idempotent fill itself).
pub(crate) fn exported_ciphers() -> *const OsslAlgorithm {
    EXPORTED_CIPHERS_INIT.call_once(fill_exported_ciphers);
    EXPORTED_CIPHERS.0.get().cast()
}

// ---------------------------------------------------------------------------------------------
// `cipher_chacha20.c` and `cipher_chacha20_hw.c` — the `ChaCha20` stream cipher row
// ---------------------------------------------------------------------------------------------
//
// The one row in this half whose **primitive is not a `ciphercommon` mode**. ChaCha20 is a stream
// cipher with a *counter block* rather than an IV, so the row declares a **one-byte block size**
// (`CHACHA20_BLKLEN`), takes a sixteen-byte counter block as its IV, and owns the whole of its own
// `cipher` — the generic CBC/CTR/ECB/CFB/OFB paths never see it. That is what `PROV_CIPHER_FLAG_CUSTOM_IV`
// is for, and it is also why the row publishes a `get_ctx_params`/`settable_ctx_params` pair of its
// own: the generic list has nothing useful to say about a counter block.
//
// Four things about it are unlike the rows already transcribed.
//
// **The primitive is perlasm-only in this profile, and `crypto/chacha/chacha_enc.c` is not compiled
// at all.** See `src/chacha.rs` for the full record; the consequence here is that `ChaCha20_ctr32`
// is called as `include/crypto/chacha.h` declares it, with the key and counter as **collected
// thirty-two-bit words in host order** rather than as byte vectors. `chacha20_initkey` and
// `chacha20_initiv` are the two places those words are collected, and `CHACHA_U8TOU32`'s shifts are
// little-endian in the header's own text.
//
// **The hw struct is extended, and its `base.copyctx` is NULL.** `PROV_CIPHER_HW_CHACHA20` is
// `PROV_CIPHER_HW base` plus `int (*initiv)(PROV_CIPHER_CTX *)`, and `chacha20_hw` initialises only
// `{ { chacha20_initkey, chacha20_cipher }, chacha20_initiv }` — so `copyctx` is a null pointer.
// `chacha20_dupctx` does not consult it (it is `OPENSSL_memdup` of the whole context), which is why
// this is the row that discovered `ProvCipherHw::copyctx` had to be `Option`.
//
// **`initiv` is called by the row's own `einit`/`dinit`, not by `ossl_cipher_generic_initkey`.** The
// generic init stores the IV in `oiv` and marks `iv_set`; the counter block is then collected
// **only when an IV was actually supplied**, which is what makes a second init without an IV resume
// the counter rather than reset it. That conditional is the row's most easily-lost behaviour.
//
// **`chacha20_cipher` carries the counter itself.** `ChaCha20_ctr32` advances only the first counter
// word and its own comment says a wider counter is the caller's job, so the hw limits each call to
// the exact 32-bit overflow point, carries into `counter[1]`, and keeps the partial block in
// `ctx->buf` with `partial_len` for the next call. A transcription that fed a whole buffer in one
// call would produce the right bytes for every input shorter than 256 GiB and the wrong ones after.

/// `CHACHA20_KEYLEN` — `cipher_chacha20.c:20` (`CHACHA_KEY_SIZE`).
const CHACHA20_KEYLEN: usize = crate::chacha::CHACHA_KEY_SIZE;
/// `CHACHA20_BLKLEN` — `cipher_chacha20.c:21`. **One byte**: the row is a stream cipher and every
/// `ciphercommon` path that reasons about block alignment must see a unit of one.
const CHACHA20_BLKLEN: usize = 1;
/// `CHACHA20_IVLEN` — `cipher_chacha20.c:22` (`CHACHA_CTR_SIZE`).
const CHACHA20_IVLEN: usize = crate::chacha::CHACHA_CTR_SIZE;
/// `CHACHA20_FLAGS` — `cipher_chacha20.c:23`.
const CHACHA20_FLAGS: u64 = PROV_CIPHER_FLAG_CUSTOM_IV;

/// The allocation-tracking `file` argument for this row's allocations. `cipher_chacha20.c` is a
/// **source-tree** file rather than a `.c.in` template, so its `__FILE__` carries the
/// `../../src/openssl-3.6.4/` prefix — the opposite of every generated provider unit, and the same
/// distinction `ciphercommon_block.c` records.
const FILE_CHACHA20: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_chacha20.c".as_ptr();

/// `struct prov_chacha20_ctx_st` — `cipher_chacha20.h:17-25`.
///
/// `base` must be first: `chacha20_cipher` and `chacha20_initiv` cast the `PROV_CIPHER_CTX *` they
/// are handed back to this type, and `ossl_cipher_generic_initkey` writes only the base's fields.
///
/// The authority's `key` is a union with `OSSL_UNION_ALIGN` whose live member is `unsigned int d[8]`;
/// the union's alignment is that of the widest scalar, and the unit test below binds the resulting
/// size rather than assuming it.
#[repr(C)]
pub(crate) struct ProvChacha20Ctx {
    /// `PROV_CIPHER_CTX base; /* must be first */`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; unsigned int d[CHACHA_KEY_SIZE / 4]; } key`.
    pub key: [c_uint; CHACHA20_KEYLEN / 4],
    /// `unsigned int counter[CHACHA_CTR_SIZE / 4]`.
    pub counter: [c_uint; CHACHA20_IVLEN / 4],
    /// `unsigned char buf[CHACHA_BLK_SIZE]` — the partial block held between updates.
    pub buf: [c_uchar; crate::chacha::CHACHA_BLK_SIZE],
    /// `unsigned int partial_len` — how much of `buf` has been consumed.
    pub partial_len: c_uint,
}

/// `PROV_CIPHER_HW_CHACHA20` — `cipher_chacha20.h:27-31`: the generic three fields plus `initiv`.
#[repr(C)]
struct ProvCipherHwChacha20 {
    /// `PROV_CIPHER_HW base; /* must be first */`.
    base: ProvCipherHw,
    /// `int (*initiv)(PROV_CIPHER_CTX *ctx)`.
    initiv: unsafe extern "C" fn(*mut ProvCipherCtx) -> c_int,
}

/// `static int chacha20_initkey(PROV_CIPHER_CTX *bctx, const uint8_t *key, size_t keylen)` —
/// `cipher_chacha20_hw.c:19-33`.
///
/// **A NULL key is accepted and only resets `partial_len`.** The condition is `key != NULL`, not a
/// failure, which is what lets a second init without a key resume the stream — the same shape as
/// `chacha20_initiv`'s `iv_set` test.
///
/// # Safety
/// The hw contract; `bctx` is a live `ProvChacha20Ctx`; `key` is NULL or readable for thirty-two
/// bytes.
unsafe extern "C" fn chacha20_initkey(
    bctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    _keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Ctx>();
        if !key.is_null() {
            let mut i = 0;
            while i < CHACHA20_KEYLEN {
                (*ctx).key[i / 4] =
                    crate::chacha::u8tou32(core::slice::from_raw_parts(key.add(i), 4));
                i += 4;
            }
        }
        (*ctx).partial_len = 0;
        1
    }
}

/// `static int chacha20_initiv(PROV_CIPHER_CTX *bctx)` — `cipher_chacha20_hw.c:35-48`.
///
/// **The counter block is collected only when the base has an IV set.** `bctx->iv_set` is the
/// generic init's record that an IV was supplied on *this* or an earlier init, so the row's
/// `einit`/`dinit` can call this unconditionally and a stream that was never re-IV'd keeps counting
/// where it left off. The `partial_len = 0` is outside the conditional, so an init always discards a
/// partial block.
///
/// # Safety
/// The hw contract; `bctx` is a live `ProvChacha20Ctx`.
unsafe extern "C" fn chacha20_initiv(bctx: *mut ProvCipherCtx) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Ctx>();
        if bits(bctx) & CTX_IV_SET != 0 {
            let mut i = 0;
            while i < CHACHA20_IVLEN {
                (*ctx).counter[i / 4] = crate::chacha::u8tou32(core::slice::from_raw_parts(
                    (*bctx).oiv.as_ptr().add(i),
                    4,
                ));
                i += 4;
            }
        }
        (*ctx).partial_len = 0;
        1
    }
}

/// `static int chacha20_cipher(PROV_CIPHER_CTX *bctx, unsigned char *out,
/// const unsigned char *in, size_t inl)` — `cipher_chacha20_hw.c:50-113`.
///
/// Three phases, and each exists for a reason that a single `ChaCha20_ctr32` call cannot supply.
///
///   * **The held partial block is finished first**, byte at a time out of `ctx->buf`. If the caller
///     supplies fewer bytes than remain, `partial_len` is left advanced and the call returns 1 with
///     nothing else done — a successful short update.
///   * **Whole blocks go in one call each, but only up to the 32-bit counter's overflow point.**
///     `ChaCha20_ctr32` advances `counter[0]` and nothing else, so this function adds the block count
///     to `counter[0]` *first* and, when that wraps, trims `blocks` back to the exact distance to the
///     wrap before calling. The `1 << 28` clamp above it is the authority's own belt-and-braces: it
///     is "practically never met" and is kept because `blocks` is a `size_t` and the cast to
///     `unsigned int` would otherwise be the only bound.
///   * **The trailing partial block is generated into `ctx->buf` and XORed from there**, so the next
///     call can finish it. The zero fill before the keystream call is what makes `ChaCha20_ctr32`'s
///     output *be* the keystream rather than keystream XOR garbage — the trick is that `inp == out`
///     and the buffer is zeroed first.
///
/// # Safety
/// The hw contract; `out` is writable for `inl` bytes; `in` is readable for `inl` bytes.
unsafe extern "C" fn chacha20_cipher(
    bctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Ctx>();
        let mut inl = inl;
        let mut out = out;
        let mut in_ = in_;
        let mut n = (*ctx).partial_len;

        if n > 0 {
            while inl > 0 && n < crate::chacha::CHACHA_BLK_SIZE as c_uint {
                *out = *in_ ^ (*ctx).buf[n as usize];
                out = out.add(1);
                in_ = in_.add(1);
                n += 1;
                inl -= 1;
            }
            (*ctx).partial_len = n;

            if inl == 0 {
                return 1;
            }
            if n == crate::chacha::CHACHA_BLK_SIZE as c_uint {
                (*ctx).partial_len = 0;
            }
        }

        let rem = (inl % crate::chacha::CHACHA_BLK_SIZE) as c_uint;
        inl -= rem as usize;
        let mut ctr32 = (*ctx).counter[0];
        while inl >= crate::chacha::CHACHA_BLK_SIZE {
            let mut blocks: usize = inl / crate::chacha::CHACHA_BLK_SIZE;

            /*
             * 1<<28 is just a not-so-small yet not-so-large number...
             * Below condition is practically never met, but it has to
             * be checked for code correctness.
             */
            if core::mem::size_of::<usize>() > core::mem::size_of::<c_uint>()
                && blocks > (1usize << 28)
            {
                blocks = 1usize << 28;
            }

            /*
             * As ChaCha20_ctr32 operates on 32-bit counter, caller
             * has to handle overflow. 'if' below detects the
             * overflow, which is then handled by limiting the
             * amount of blocks to the exact overflow point...
             */
            ctr32 = ctr32.wrapping_add(blocks as c_uint);
            if (ctr32 as usize) < blocks {
                blocks -= ctr32 as usize;
                ctr32 = 0;
            }
            blocks *= crate::chacha::CHACHA_BLK_SIZE;
            crate::chacha::ChaCha20_ctr32(
                out,
                in_,
                blocks,
                (*ctx).key.as_ptr(),
                (*ctx).counter.as_ptr(),
            );
            inl -= blocks;
            in_ = in_.add(blocks);
            out = out.add(blocks);

            (*ctx).counter[0] = ctr32;
            if ctr32 == 0 {
                (*ctx).counter[1] = (*ctx).counter[1].wrapping_add(1);
            }
        }

        if rem > 0 {
            (*ctx).buf = [0; crate::chacha::CHACHA_BLK_SIZE];
            crate::chacha::ChaCha20_ctr32(
                (*ctx).buf.as_mut_ptr(),
                (*ctx).buf.as_ptr(),
                crate::chacha::CHACHA_BLK_SIZE,
                (*ctx).key.as_ptr(),
                (*ctx).counter.as_ptr(),
            );

            /* propagate counter overflow */
            (*ctx).counter[0] = (*ctx).counter[0].wrapping_add(1);
            if (*ctx).counter[0] == 0 {
                (*ctx).counter[1] = (*ctx).counter[1].wrapping_add(1);
            }

            for i in 0..rem as usize {
                out.add(i).write(*in_.add(i) ^ (*ctx).buf[i]);
            }
            (*ctx).partial_len = rem;
        }

        1
    }
}

/// `static const PROV_CIPHER_HW_CHACHA20 chacha20_hw` — `cipher_chacha20_hw.c:115-118`.
///
/// **`base.copyctx` is left out of the initialiser and is therefore NULL**, which is why
/// `ProvCipherHw::copyctx` is an `Option`. Nothing calls it for this row: `chacha20_dupctx` is a
/// `memdup`.
static CHACHA20_HW: ProvCipherHwChacha20 = ProvCipherHwChacha20 {
    base: ProvCipherHw {
        init: chacha20_initkey,
        cipher: chacha20_cipher,
        copyctx: None,
    },
    initiv: chacha20_initiv,
};

/// `const PROV_CIPHER_HW *ossl_prov_cipher_hw_chacha20(size_t keybits)` —
/// `cipher_chacha20_hw.c:120-123`. `keybits` is ignored: there is one ChaCha20 and its key is
/// thirty-two bytes.
fn ossl_prov_cipher_hw_chacha20(_keybits: usize) -> *const ProvCipherHw {
    // `ProvCipherHwChacha20` is `#[repr(C)]` with `base` first, so the two pointers are the same
    // address and the cast is the one the authority's typedef performs. No `unsafe` is needed: the
    // cast and `addr_of!` are both safe, which is itself the statement that this is a layout
    // equivalence rather than a dereference.
    core::ptr::addr_of!(CHACHA20_HW).cast::<ProvCipherHw>()
}

/// `void ossl_chacha20_initctx(PROV_CHACHA20_CTX *ctx)` — `cipher_chacha20.c:44-51`.
///
/// The `0` mode is the authority's: ChaCha20 is not one of `evp.h`'s cipher modes.
///
/// # Safety
/// `ctx` is a live, writable `ProvChacha20Ctx`.
unsafe fn ossl_chacha20_initctx(ctx: *mut ProvChacha20Ctx) {
    // SAFETY: the caller's contract.
    unsafe {
        ossl_cipher_generic_initkey(
            ctx.cast(),
            CHACHA20_KEYLEN * 8,
            CHACHA20_BLKLEN * 8,
            CHACHA20_IVLEN * 8,
            0,
            CHACHA20_FLAGS,
            ossl_prov_cipher_hw_chacha20(CHACHA20_KEYLEN * 8),
            ptr::null_mut(),
        );
    }
}

/// `static void *chacha20_newctx(void *provctx)` — `cipher_chacha20.c:53-64`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_newctx(provctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `ctx`
        // until it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvChacha20Ctx>::new() else {
            return ptr::null_mut();
        };
        ossl_chacha20_initctx(ctx.as_ptr());
        let _ = provctx;
        ctx.into_raw().cast()
    }
}

/// `static void chacha20_freectx(void *vctx)` — `cipher_chacha20.c:66-74`. The whole context is
/// cleared before release, not merely freed, because it holds key material.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvChacha20Ctx>::from_raw(vctx.cast())) };
}

/// `static void *chacha20_dupctx(void *vctx)` — `cipher_chacha20.c:76-95`.
///
/// **The whole context is copied, `hw` included, and the TLS MAC is the one field that needs its own
/// allocation.** Because the copy carries `hw`, the duplicate's `einit` calls the same
/// `chacha20_initiv` the original's does — which is what makes a duplicated context resumable
/// mid-partial-block. The `alloced` guard is what says the MAC buffer belongs to this context rather
/// than to a caller's, so only then is it reallocated; if that allocation fails the whole duplicate
/// is released and NULL returned.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvChacha20Ctx>();
        if ctx.is_null() {
            return ptr::null_mut();
        }
        // The copy, allocated through the crate's allocator seam; the MAC buffer is the one field
        // that needs its own allocation, and its failure releases the whole copy through the
        // owner's `Drop` (the authority's plain `CRYPTO_free`).
        let Some(dupctx) = OwnedRaw::<ProvChacha20Ctx>::adopt(
            CRYPTO_memdup(
                ctx.cast(),
                core::mem::size_of::<ProvChacha20Ctx>(),
                FILE_CHACHA20,
                LINE,
            )
            .cast(),
        ) else {
            return ptr::null_mut();
        };
        let d = dupctx.as_ptr();
        if !(*d).base.tlsmac.is_null() && (*d).base.alloced != 0 {
            (*d).base.tlsmac = CRYPTO_memdup(
                (*d).base.tlsmac.cast(),
                (*d).base.tlsmacsize,
                FILE_CHACHA20,
                LINE,
            )
            .cast::<c_uchar>();
            if (*d).base.tlsmac.is_null() {
                return ptr::null_mut();
            }
        }
        dupctx.into_raw().cast()
    }
}

/// `static int chacha20_get_params(OSSL_PARAM params[])` — `cipher_chacha20.c:97-103`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_get_params(params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        ossl_cipher_generic_get_params(
            params,
            0,
            CHACHA20_FLAGS,
            CHACHA20_KEYLEN * 8,
            CHACHA20_BLKLEN * 8,
            CHACHA20_IVLEN * 8,
        )
    }
}

/// `static int chacha20_get_ctx_params(void *vctx, OSSL_PARAM params[])` —
/// `cipher_chacha20.c:105-132`.
///
/// **`updated-iv` is the row's own key and it is generated, not stored.** The counter block is four
/// little-endian words, so it is written out with `CHACHA_U32TOU8` — the same little-endian
/// spelling `CHACHA_U8TOU32` reads back, and the pair is what makes a caller able to save and
/// restore a stream position. `keylen` and `ivlen` are the two constants rather than the context's
/// fields, so a row whose lengths could not be set still reports them.
///
/// Each of the three arms raises `PROV_R_FAILED_TO_SET_PARAMETER` on a failed write, which is a
/// *provider* error and not the params layer's.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_get_ctx_params(vctx: *mut c_void, params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvChacha20Ctx>();

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, CHACHA20_IVLEN) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_CHACHA20_111);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, CHACHA20_KEYLEN) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_CHACHA20_116);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UPDATED_IV);
        if !p.is_null() {
            let mut ivbuf = [0 as c_uchar; CHACHA20_IVLEN];
            for i in 0..4 {
                ivbuf[4 * i..4 * i + 4].copy_from_slice(&(*ctx).counter[i].to_le_bytes());
            }
            if crate::params::OSSL_PARAM_set_octet_string(p, ivbuf.as_ptr().cast(), CHACHA20_IVLEN)
                == 0
            {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_126);
            }
        }
        1
    }
}

/// `chacha20_known_gettable_ctx_params` — `cipher_chacha20.c:134-139`. Three keys, and `updated-iv`
/// is `octet_string` rather than the `size_t` the other two are.
static CHACHA20_GETTABLE_CTX_PARAMS: [OsslParam; 4] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV),
    END,
];

/// `const OSSL_PARAM *chacha20_gettable_ctx_params(void *cctx, void *provctx)` —
/// `cipher_chacha20.c:140-144`. Hand-written rather than the generic list, which is the row's shape.
///
/// # Notes
/// The dispatch contract.
extern "C" fn chacha20_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CHACHA20_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `static int chacha20_set_ctx_params(void *vctx, const OSSL_PARAM params[])` —
/// `cipher_chacha20.c:146-176`.
///
/// **Both keys are length *checks*, not settings.** `keylen` and `ivlen` are fixed by the row, so a
/// descriptor naming a different value is refused with `PROV_R_INVALID_KEY_LENGTH` or
/// `PROV_R_INVALID_IV_LENGTH` and a descriptor of the wrong *type* is refused by the params layer
/// with `PROV_R_FAILED_TO_GET_PARAMETER`. That is why this row's `settable_ctx_params` publishes two
/// keys that cannot change anything: they exist to be *rejected*, which a caller that hands a generic
/// parameter block through `EVP_EncryptInit_ex` depends on.
///
/// `ossl_param_is_empty` short-circuits both arms, so a NULL or immediately-terminated array answers
/// 1 without locating anything.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let _ = vctx.cast::<ProvChacha20Ctx>();
        if ossl_param_is_empty(params) {
            return 1;
        }

        let mut len: usize = 0;
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() {
            if crate::params::OSSL_PARAM_get_size_t(p, &mut len) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_156);
            }
            if len != CHACHA20_KEYLEN {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_160);
            }
        }
        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() {
            if crate::params::OSSL_PARAM_get_size_t(p, &mut len) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_167);
            }
            if len != CHACHA20_IVLEN {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_171);
            }
        }
        1
    }
}

/// `chacha20_known_settable_ctx_params` — `cipher_chacha20.c:178-182`.
static CHACHA20_SETTABLE_CTX_PARAMS: [OsslParam; 3] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    END,
];

/// `const OSSL_PARAM *chacha20_settable_ctx_params(void *cctx, void *provctx)` —
/// `cipher_chacha20.c:183-187`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn chacha20_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CHACHA20_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `int ossl_chacha20_einit(void *vctx, const unsigned char *key, size_t keylen,
/// const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[])` —
/// `cipher_chacha20.c:189-204`.
///
/// **Three steps, and the middle one is the row's whole reason for existing.** The generic init runs
/// with a NULL params array, then — **only if an IV was supplied** — `hw->initiv` collects the
/// counter block, then the row's own `set_ctx_params` runs. The authority's comment on the first line
/// is the contract for the running check: "The generic function checks for `ossl_prov_is_running()`",
/// so this wrapper does not.
///
/// `hw` is read out of the context rather than named, so the extended struct's `initiv` is reached
/// through the same pointer the base was installed with.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_chacha20_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut ret = ossl_cipher_generic_einit(vctx, key, keylen, iv, ivlen, ptr::null());
        if ret != 0 && !iv.is_null() {
            let ctx = vctx.cast::<ProvCipherCtx>();
            let hw = (*ctx).hw.cast::<ProvCipherHwChacha20>();
            ((*hw).initiv)(ctx);
        }
        if ret != 0 && chacha20_set_ctx_params(vctx, params) == 0 {
            ret = 0;
        }
        ret
    }
}

/// `int ossl_chacha20_dinit(void *vctx, const unsigned char *key, size_t keylen,
/// const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[])` —
/// `cipher_chacha20.c:206-221`. The decrypt twin, identical but for the generic call it makes.
///
/// # Safety
/// The dispatch contract.
pub(crate) unsafe extern "C" fn ossl_chacha20_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut ret = ossl_cipher_generic_dinit(vctx, key, keylen, iv, ivlen, ptr::null());
        if ret != 0 && !iv.is_null() {
            let ctx = vctx.cast::<ProvCipherCtx>();
            let hw = (*ctx).hw.cast::<ProvCipherHwChacha20>();
            ((*hw).initiv)(ctx);
        }
        if ret != 0 && chacha20_set_ctx_params(vctx, params) == 0 {
            ret = 0;
        }
        ret
    }
}

/// `const OSSL_DISPATCH ossl_chacha20_functions[]` — `cipher_chacha20.c:223-245`: fourteen entries
/// and the terminator.
///
/// The row's own `ENCRYPT_INIT`/`DECRYPT_INIT` and its own ctx-params quartet; the update, final and
/// one-shot `cipher` are the **stream** generic ones, because the block size is one byte and there is
/// no padding to add or strip.
pub(crate) static CHACHA20_FUNCTIONS: [OsslDispatch; 15] = [
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_NEWCTX,
        function: chacha20_newctx as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_FREECTX,
        function: chacha20_freectx as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_DUPCTX,
        function: chacha20_dupctx as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
        function: ossl_chacha20_einit as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
        function: ossl_chacha20_dinit as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_UPDATE,
        function: ossl_cipher_generic_stream_update as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_FINAL,
        function: ossl_cipher_generic_stream_final as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_CIPHER,
        function: ossl_cipher_generic_cipher as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
        function: chacha20_get_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
        function: ossl_cipher_generic_gettable_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
        function: chacha20_get_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
        function: chacha20_gettable_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
        function: chacha20_set_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
        function: chacha20_settable_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_DISPATCH_END,
        function: ptr::null_mut(),
    },
];
// ---------------------------------------------------------------------------------------------
// `cipher_chacha20_poly1305.c` and `cipher_chacha20_poly1305_hw.c` — the `ChaCha20-Poly1305` row
// ---------------------------------------------------------------------------------------------
//
// The last row of 8.3, and the one that is a **stitching of three already-landed constructions**
// rather than a fourth primitive: `src/chacha.rs`'s counter block, `src/mac/poly1305.rs`'s one-time
// authenticator, and the `ChaCha20` row's own hw. What is new is the *record shape*.
//
// `PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_CUSTOM_IV` is the whole of the row's outward difference
// from `ChaCha20`, and it has three consequences a transcription has to keep: `ivlen` is twelve
// rather than sixteen, so the IV is the caller's nonce and not a block-mode IV; the EVP layer treats
// the row as an AEAD, so `EVP_Cipher` is the call that can carry a whole record; and the row
// publishes a `get_ctx_params`/`settable_ctx_params` pair of its own, because the generic list has
// nothing to say about a tag or about a TLS record.
//
// **Two distinct enciphering paths, and only one of them is the plain AEAD one.** Once
// `set_ctx_params` has seen a `tlsaad` the context holds a *TLS 1.3 record*, and
// `chacha20_poly1305_aead_cipher` hands the whole record to `chacha20_poly1305_tls_cipher` -- a
// single-shot construction over `aad || ciphertext || pad || lengths` with the record sequence
// number merged into the ChaCha20 counter per RFC 7905. Everywhere else the row is the ordinary
// incremental AEAD: AAD arrives as `in != NULL && out == NULL`, text as `in != NULL && out != NULL`,
// and the tag is produced on an encrypting `in == NULL` call or checked on a decrypting one.
//
// **The TLS path has two compiled arms, and they have to agree byte for byte.**
// `cipher_chacha20_poly1305_hw.c:107` guards `xor128_encrypt_n_pad`/`xor128_decrypt_n_pad` behind
// `POLY1305_ASM` on x86-64, which this profile defines, so the arm that is *compiled* is the one
// with `zero[4 * CHACHA_BLK_SIZE]` and a `plen <= 3 * CHACHA_BLK_SIZE` (192) threshold; the `#else`
// arm's own threshold is `plen <= CHACHA_BLK_SIZE` and its `zero` is two blocks. The two helpers are
// perlasm (D263's decline), so this transcription writes their portable equivalent -- `ctr[i] ^= in[i]`
// with the ciphertext left in `ctr`, then a zero pad to a sixteen-byte boundary and an advanced
// pointer -- which is exactly what the `#else` arm spells out at `:169-188`. The arms differ in
// *which* keystream bytes they generate and in the buffer they generate them into, and in nothing
// else: both hash `aad16 || ciphertext || zero-pad-to-16 || lengths16`. The compiled arm's `zero` is
// kept at four blocks because its `buf_len` reaches `128 + roundup(192, 64)` = 256, where the
// `#else` arm's is fixed at 128.
//
// **The sixteen-byte AAD the TLS path hashes includes three bytes the AAD does not have.**
// `EVP_AEAD_TLS1_AAD_LEN` is **13** (`include/openssl/evp.h:461`); `tls_init` copies thirteen bytes
// into a sixteen-byte `tls_aad`; and the TLS path hashes `POLY1305_BLOCK_SIZE` bytes of it, so
// thirteen real bytes and three that are zero only because `newctx` zero-allocated them and nothing
// ever writes them. The *length block* still says thirteen (`ctx->len.aad = EVP_AEAD_TLS1_AAD_LEN`).
// That asymmetry is the authority's, identically in both arms, and is transcribed rather than
// tidied.
//
// **The hw vtable's `base.cipher` is NULL.** Measured by
// `courts/layout/oracle-chacha20-poly1305-hw.c`: `init` is `chacha20_poly1305_initkey`, `cipher` and
// `copyctx` are both null, and the four extended members are four distinct non-null pointers at
// offsets 24, 32, 40 and 48 of a 56-byte struct. The row's `aead_cipher` reaches ChaCha20 through
// `ctx->chacha.base.hw->cipher`, which `ossl_chacha20_initctx` installs, so nothing ever calls the
// null; the type that carries it is declared below, with the reason a `ProvCipherHw` would have been
// a fabrication.

/// `CHACHA20_POLY1305_KEYLEN` — `cipher_chacha20_poly1305.c:20` (`CHACHA_KEY_SIZE`).
const CHACHA20_POLY1305_KEYLEN: usize = crate::chacha::CHACHA_KEY_SIZE;
/// `CHACHA20_POLY1305_BLKLEN` — `cipher_chacha20_poly1305.c:21`. **One byte**, the stream-cipher
/// shape the `ChaCha20` row also has and the reason the EVP layer treats this row as a stream.
const CHACHA20_POLY1305_BLKLEN: usize = 1;
/// `CHACHA20_POLY1305_IVLEN` — `cipher_chacha20_poly1305.h:15`.
const CHACHA20_POLY1305_IVLEN: usize = 12;
/// `CHACHA20_POLY1305_MAX_IVLEN` — `cipher_chacha20_poly1305.c:22`. The same twelve, named twice
/// because the header publishes the first and the row checks against the second.
const CHACHA20_POLY1305_MAX_IVLEN: usize = 12;
/// `CHACHA20_POLY1305_MODE` — `cipher_chacha20_poly1305.c:23`. Zero: not an `evp.h` cipher mode.
const CHACHA20_POLY1305_MODE: c_uint = 0;
/// `CHACHA20_POLY1305_FLAGS` — `cipher_chacha20_poly1305.c:24-25`.
const CHACHA20_POLY1305_FLAGS: u64 = PROV_CIPHER_FLAG_AEAD | PROV_CIPHER_FLAG_CUSTOM_IV;
/// `NO_TLS_PAYLOAD_LENGTH` — `cipher_chacha20_poly1305.h:14`, `(size_t)-1`. The sentinel that
/// separates the plain AEAD path from the TLS record path, held in the context's
/// `tls_payload_length`.
const NO_TLS_PAYLOAD_LENGTH: usize = usize::MAX;

/// The allocation-tracking `file` argument for this row's allocations.
///
/// **Measured rather than patterned**: `courts/layout/oracle-mem-file.c` installs
/// `CRYPTO_set_mem_functions` and reports every distinct `file` the authority passes, and this unit
/// appears as `providers/implementations/ciphers/cipher_chacha20_poly1305.c` -- **without** the
/// `../../src/openssl-3.6.4/` prefix, because it is a `.c.in` template the build generates into the
/// build tree. Its sibling `cipher_chacha20.c` appears with the prefix, and the same program is what
/// shows that.
const FILE_CHACHA20_POLY1305: *const c_char =
    c"providers/implementations/ciphers/cipher_chacha20_poly1305.c".as_ptr();

/// `static const unsigned char zero[4 * CHACHA_BLK_SIZE]` — `cipher_chacha20_poly1305_hw.c:111`.
/// Four blocks because the compiled arm's `buf_len` reaches 256; see the unit's own note.
static CHACHA20_POLY1305_ZERO: [c_uchar; 4 * crate::chacha::CHACHA_BLK_SIZE] =
    [0; 4 * crate::chacha::CHACHA_BLK_SIZE];

/// `POLY1305_BLOCK_SIZE` — `include/crypto/poly1305.h:17`, through the primitive module that
/// defines it. Kept under the authority's own name because this row uses it for four different
/// quantities -- the tag length, the poly1305 block size, the AAD pad and the buffer's alignment
/// mask -- and a renamed alias would hide that they are one constant.
const POLY1305_BLOCK_SIZE: usize = crate::mac::poly1305::POLY1305_BLOCK_SIZE;

/// The two one-bit members of `PROV_CHACHA20_POLY1305_CTX`, which C packs into one `unsigned int`.
///
/// `aad : 1` records that associated data has been fed and still needs its zero pad before the text;
/// `mac_inited : 1` records that `Poly1305_Init` has run for the current message.
const CHACHA20_POLY1305_F_AAD: c_uint = 1 << 0;
const CHACHA20_POLY1305_F_MAC_INITED: c_uint = 1 << 1;

/// `struct { uint64_t aad, text; } len` — `cipher_chacha20_poly1305.h:26-28`.
///
/// Both fields are little-endian *on the wire* even on a big-endian host: the authority's
/// little-endian arms are a `memcpy` of this struct while its big-endian arms write the same
/// sixteen bytes a byte at a time. Both spellings are transcribed rather than normalised, because
/// the byte order is what the tag commits to.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct ChaCha20Poly1305Len {
    /// `uint64_t aad` — the associated-data length. The TLS arm sets this to
    /// `EVP_AEAD_TLS1_AAD_LEN` (13) even though it hashes sixteen bytes of `tls_aad`.
    pub aad: u64,
    /// `uint64_t text` — the plaintext-or-ciphertext length.
    pub text: u64,
}

/// `PROV_CHACHA20_POLY1305_CTX` — `cipher_chacha20_poly1305.h:17-34`.
///
/// Measured **848** bytes, with `poly1305` at 504, `nonce` at 752, `tag` at 764, `tls_aad` at 780,
/// `len` at 800, the bitfield lane at **816**, `tag_len` at 824, `tls_payload_length` at 832 and
/// `tls_aad_pad_sz` at 840, by `courts/layout/measure-chacha20-poly1305-ctx.c`. The whole struct is
/// eight-aligned because `POLY1305`'s `double opaque[24]` is, and the four bytes at 820..824 are the
/// padding that falls out of `usize`'s alignment after a four-byte bitfield lane -- which is why
/// `len` and the lane are written in that order rather than as one packed word.
#[repr(C)]
pub(crate) struct ProvChacha20Poly1305Ctx {
    /// `PROV_CIPHER_CTX base; /* must be first */`.
    pub base: ProvCipherCtx,
    /// `PROV_CHACHA20_CTX chacha` — the row's own ChaCha20, initialised by
    /// `ossl_chacha20_initctx`, whose hw `cipher` is what enciphers the payload.
    pub chacha: ProvChacha20Ctx,
    /// `POLY1305 poly1305` — `crypto/poly1305.h:29-40`'s `struct poly1305_context`.
    pub poly1305: crate::mac::poly1305::Poly1305,
    /// `unsigned int nonce[12 / 4]` — the three nonce words `tls_iv_set_fixed` writes and
    /// `tls_init` merges the sequence number into.
    pub nonce: [c_uint; CHACHA20_POLY1305_IVLEN / 4],
    /// `unsigned char tag[POLY1305_BLOCK_SIZE]` — the generated tag.
    pub tag: [c_uchar; POLY1305_BLOCK_SIZE],
    /// `unsigned char tls_aad[POLY1305_BLOCK_SIZE]` — sixteen bytes, of which `tls_init` writes
    /// thirteen and the TLS path hashes all sixteen.
    pub tls_aad: [c_uchar; POLY1305_BLOCK_SIZE],
    /// `struct { uint64_t aad, text; } len`.
    pub len: ChaCha20Poly1305Len,
    /// `unsigned int aad : 1; unsigned int mac_inited : 1;` — one lane, two bits.
    pub flags: c_uint,
    /// `size_t tag_len` — how many bytes of the caller's tag to compare on decrypt. Set by
    /// `set_ctx_params`' `tag` arm, and read by `get_ctx_params`' `taglen` arm.
    pub tag_len: usize,
    /// `size_t tls_payload_length` — the record's payload length, or [`NO_TLS_PAYLOAD_LENGTH`].
    pub tls_payload_length: usize,
    /// `size_t tls_aad_pad_sz` — what `tls_init` answered, published as `tlsaadpad`.
    pub tls_aad_pad_sz: usize,
}

/// The two-bit lane, read.
///
/// # Safety
/// `ctx` is a live, aligned `ProvChacha20Poly1305Ctx` that this call may read for the duration of
/// the borrow.
#[inline]
unsafe fn cpp_flag(ctx: *const ProvChacha20Poly1305Ctx, mask: c_uint) -> bool {
    // SAFETY: the caller's contract.
    unsafe { (*ctx).flags & mask != 0 }
}

/// The two-bit lane, written — **one bit at a time**, because the authority's `ctx->aad = 0` assigns
/// the `aad` bitfield and leaves `mac_inited` alone. Clearing the whole lane would be a different
/// program.
///
/// # Safety
/// `ctx` is a live, aligned `ProvChacha20Poly1305Ctx` that this call may exclusively borrow for
/// the duration of the call.
#[inline]
unsafe fn cpp_set(ctx: *mut ProvChacha20Poly1305Ctx, mask: c_uint, on: bool) {
    // SAFETY: the caller's contract.
    unsafe {
        if on {
            (*ctx).flags |= mask;
        } else {
            (*ctx).flags &= !mask;
        }
    }
}

/// `PROV_CIPHER_HW` as *this row's* initialiser leaves it: `init` set, `cipher` **and** `copyctx`
/// **NULL**.
///
/// The authority writes
///
/// ```c
/// static const PROV_CIPHER_HW_CHACHA20_POLY1305 chacha20poly1305_hw = {
///     { chacha20_poly1305_initkey, NULL },
///     chacha20_poly1305_aead_cipher,
///     chacha20_poly1305_initiv,
///     chacha_poly1305_tls_init,
///     chacha_poly1305_tls_iv_set_fixed
/// };
/// ```
///
/// and the inner brace supplies `PROV_CIPHER_HW`'s first two members, so the third is elided to
/// zero. `courts/layout/oracle-chacha20-poly1305-hw.c` prints all three.
///
/// **Why a separate type rather than a `ProvCipherHw`.** `ProvCipherHw::cipher` is a non-nullable
/// function pointer because every other row in this half has one, and eleven call sites dereference
/// it; making it an `Option` would force each of those to invent an answer for a null it can never
/// see. This row's `base.cipher` is genuinely never called, so the null is recorded where it
/// belongs -- at the row that has it -- and the offsets are held by the size test below.
#[repr(C)]
struct Chacha20Poly1305HwBase {
    /// `int (*init)(PROV_CIPHER_CTX *, const unsigned char *, size_t)` —
    /// `chacha20_poly1305_initkey`.
    init: unsafe extern "C" fn(*mut ProvCipherCtx, *const c_uchar, usize) -> c_int,
    /// `int (*cipher)(PROV_CIPHER_CTX *, unsigned char *, const unsigned char *, size_t)` —
    /// **NULL**, measured. `None` rather than a raw pointer because a `static` holding this vtable
    /// has to be `Sync`, and `Option<fn>` is both eight bytes and `Sync` where `*const c_void` is
    /// not; it is the same device `ProvCipherHw::copyctx` already uses.
    cipher: Option<
        unsafe extern "C" fn(*mut ProvCipherCtx, *mut c_uchar, *const c_uchar, usize) -> c_int,
    >,
    /// `void (*copyctx)(PROV_CIPHER_CTX *, const PROV_CIPHER_CTX *)` — **NULL**, measured.
    copyctx: Option<unsafe extern "C" fn(*mut ProvCipherCtx, *const ProvCipherCtx)>,
}

/// `PROV_CIPHER_HW_CHACHA20_POLY1305` — `cipher_chacha20_poly1305.h:37-44`.
///
/// Measured **56** bytes, with the base at 0 and the four function pointers at 24, 32, 40 and 48,
/// by `courts/layout/oracle-chacha20-poly1305-hw.c` -- which also checks the four are distinct,
/// so a transcription that shared one initialiser between two members could not pass.
#[repr(C)]
struct ProvCipherHwChacha20Poly1305 {
    /// `PROV_CIPHER_HW base; /* must be first */`.
    base: Chacha20Poly1305HwBase,
    /// `int (*aead_cipher)(PROV_CIPHER_CTX *, unsigned char *, size_t *,
    /// const unsigned char *, size_t)`.
    aead_cipher: unsafe extern "C" fn(
        *mut ProvCipherCtx,
        *mut c_uchar,
        *mut usize,
        *const c_uchar,
        usize,
    ) -> c_int,
    /// `int (*initiv)(PROV_CIPHER_CTX *)`.
    initiv: unsafe extern "C" fn(*mut ProvCipherCtx) -> c_int,
    /// `int (*tls_init)(PROV_CIPHER_CTX *, unsigned char *, size_t)`.
    tls_init: unsafe extern "C" fn(*mut ProvCipherCtx, *mut c_uchar, usize) -> c_int,
    /// `int (*tls_iv_set_fixed)(PROV_CIPHER_CTX *, unsigned char *, size_t)`.
    tls_iv_set_fixed: unsafe extern "C" fn(*mut ProvCipherCtx, *mut c_uchar, usize) -> c_int,
}

/// The big-endian spelling of the sixteen-byte length block, `cipher_chacha20_poly1305_hw.c:219-237`
/// and `:355-373`.
///
/// The authority writes these sixteen stores twice, once into the TLS path's `ctr` and once into the
/// incremental path's `temp`, with identical text. They are factored here rather than duplicated
/// because a duplicated sixteen-line byte-store sequence is exactly where a transcription typo would
/// hide, and because the two call sites must produce the same bytes for the two paths of one row to
/// agree. The little-endian arms are *not* factored: they are a `memcpy` of [`ChaCha20Poly1305Len`]
/// and have no text to get wrong.
///
fn chacha20_poly1305_len_be(l: &ChaCha20Poly1305Len, out: &mut [c_uchar; POLY1305_BLOCK_SIZE]) {
    let mut i = 0;
    while i < 8 {
        out[i] = (l.aad >> (8 * i)) as c_uchar;
        out[8 + i] = (l.text >> (8 * i)) as c_uchar;
        i += 1;
    }
}

/// `static int chacha20_poly1305_initkey(PROV_CIPHER_CTX *bctx, const unsigned char *key,
/// size_t keylen)` — `cipher_chacha20_poly1305_hw.c:58-73`.
///
/// The five resets are **not** a blanket clear. `ctx->aad = 0` assigns the one-bit `aad` lane and
/// leaves `mac_inited` where it was; the *next* line clears `mac_inited`. `tls_payload_length` goes
/// back to the sentinel, so a context that had been carrying a TLS record stops doing so.
///
/// The key itself is handed to the embedded ChaCha20 through the row's own `einit`/`dinit`, with a
/// NULL IV and no params, so the recorded direction is `bctx->enc`'s.
///
/// # Safety
/// The hw contract; `bctx` is a live `ProvChacha20Poly1305Ctx`; `key` is readable for `keylen`
/// bytes.
unsafe extern "C" fn chacha20_poly1305_initkey(
    bctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Poly1305Ctx>();

        (*ctx).len.aad = 0;
        (*ctx).len.text = 0;
        cpp_set(ctx, CHACHA20_POLY1305_F_AAD, false);
        cpp_set(ctx, CHACHA20_POLY1305_F_MAC_INITED, false);
        (*ctx).tls_payload_length = NO_TLS_PAYLOAD_LENGTH;

        if bits(bctx) & CTX_ENC != 0 {
            ossl_chacha20_einit(
                core::ptr::addr_of_mut!((*ctx).chacha).cast(),
                key,
                keylen,
                ptr::null(),
                0,
                ptr::null(),
            )
        } else {
            ossl_chacha20_dinit(
                core::ptr::addr_of_mut!((*ctx).chacha).cast(),
                key,
                keylen,
                ptr::null(),
                0,
                ptr::null(),
            )
        }
    }
}

/// `static int chacha20_poly1305_initiv(PROV_CIPHER_CTX *bctx)` —
/// `cipher_chacha20_poly1305_hw.c:75-103`.
///
/// **The twelve-byte nonce is left-aligned in a sixteen-byte counter block, not right-aligned.** The
/// `tempiv` array is zeroed and then `memcpy(tempiv + 16 - 12, bctx->oiv, 12)` puts the nonce at
/// offset four, which is what makes the block's first word the zero counter and its three remaining
/// words the nonce -- the shape `ChaCha20_ctr32`'s four-word counter expects. The three nonce words
/// are then read back *out* of the counter so `tls_init` can merge a sequence number into them.
///
/// `bctx->iv_set = 1` is the row's own record that an IV arrived, and it is set
/// **unconditionally**, even when the embedded init failed -- the authority's order.
///
/// # Safety
/// The hw contract; `bctx` is a live `ProvChacha20Poly1305Ctx`.
unsafe extern "C" fn chacha20_poly1305_initiv(bctx: *mut ProvCipherCtx) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Poly1305Ctx>();
        let mut tempiv = [0 as c_uchar; crate::chacha::CHACHA_CTR_SIZE];

        (*ctx).len.aad = 0;
        (*ctx).len.text = 0;
        cpp_set(ctx, CHACHA20_POLY1305_F_AAD, false);
        cpp_set(ctx, CHACHA20_POLY1305_F_MAC_INITED, false);
        (*ctx).tls_payload_length = NO_TLS_PAYLOAD_LENGTH;

        let Some(iv_dst) =
            tempiv.get_mut(crate::chacha::CHACHA_CTR_SIZE - CHACHA20_POLY1305_IVLEN..)
        else {
            return 0;
        };
        let Some(iv_src) = (*ctx).base.oiv.get(..CHACHA20_POLY1305_IVLEN) else {
            return 0;
        };
        iv_dst.copy_from_slice(iv_src);

        let ret = if bits(bctx) & CTX_ENC != 0 {
            ossl_chacha20_einit(
                core::ptr::addr_of_mut!((*ctx).chacha).cast(),
                ptr::null(),
                0,
                tempiv.as_ptr(),
                tempiv.len(),
                ptr::null(),
            )
        } else {
            ossl_chacha20_dinit(
                core::ptr::addr_of_mut!((*ctx).chacha).cast(),
                ptr::null(),
                0,
                tempiv.as_ptr(),
                tempiv.len(),
                ptr::null(),
            )
        };
        (*ctx).nonce[0] = (*ctx).chacha.counter[1];
        (*ctx).nonce[1] = (*ctx).chacha.counter[2];
        (*ctx).nonce[2] = (*ctx).chacha.counter[3];
        bits_set(bctx, CTX_IV_SET, true);
        ret
    }
}

/// `static int chacha_poly1305_tls_init(PROV_CIPHER_CTX *bctx, unsigned char *aad, size_t alen)` —
/// `cipher_chacha20_poly1305_hw.c:15-43`.
///
/// **Thirteen bytes in, thirteen bytes copied, and the last two of them are rewritten on decrypt.**
/// The record's own length lives in the AAD's last two bytes (big-endian); the decrypting arm
/// refuses anything shorter than a tag and then discounts the tag, so the AAD the tag commits to
/// carries the *plaintext* length. The rewritten bytes go into `ctx->tls_aad`, not into the
/// caller's buffer -- `aad` is rebound to `ctx->tls_aad` before either store.
///
/// The counter merge is RFC 7905's: the record sequence number is the AAD's first eight bytes and is
/// XORed into the nonce's last two words, leaving `counter[1]` (the block counter's overflow word)
/// equal to `nonce[0]`.
///
/// # Safety
/// The hw contract; `bctx` is a live `ProvChacha20Poly1305Ctx`; `aad` is readable for `alen` bytes,
/// or NULL when `alen` is not thirteen.
unsafe extern "C" fn chacha_poly1305_tls_init(
    bctx: *mut ProvCipherCtx,
    aad: *mut c_uchar,
    alen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Poly1305Ctx>();

        if alen != EVP_AEAD_TLS1_AAD_LEN {
            return 0;
        }

        // `alen` is exactly the thirteen-byte TLS AAD and `tls_aad` is sixteen bytes, so these
        // prefixes are always in range; the fallible forms state that rather than assume it.
        let src = core::slice::from_raw_parts(aad, alen);
        let Some(dst) = (*ctx).tls_aad.get_mut(..alen) else {
            return 0;
        };
        dst.copy_from_slice(src);
        let Some(len_bytes) = dst.get(alen - 2..alen) else {
            return 0;
        };
        let mut len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as c_uint;
        if bits(bctx) & CTX_ENC == 0 {
            if len < POLY1305_BLOCK_SIZE as c_uint {
                return 0;
            }
            len -= POLY1305_BLOCK_SIZE as c_uint;
            let Some(slot) = dst.get_mut(alen - 2..alen) else {
                return 0;
            };
            slot.copy_from_slice(&(len as u16).to_be_bytes());
        }
        (*ctx).tls_payload_length = len as usize;

        // RFC 7905's merge: the AAD's first eight bytes are the record sequence number, XORed
        // into the nonce's last two words. The AAD view is `tls_aad`, which is what the tag
        // commits to -- including the length rewrite above and the three padding bytes.
        let Some(seq_lo) = dst.get(0..4) else {
            return 0;
        };
        let Some(seq_hi) = dst.get(4..8) else {
            return 0;
        };
        (*ctx).chacha.counter[1] = (*ctx).nonce[0];
        (*ctx).chacha.counter[2] = (*ctx).nonce[1] ^ crate::chacha::u8tou32(seq_lo);
        (*ctx).chacha.counter[3] = (*ctx).nonce[2] ^ crate::chacha::u8tou32(seq_hi);
        cpp_set(ctx, CHACHA20_POLY1305_F_MAC_INITED, false);

        POLY1305_BLOCK_SIZE as c_int
    }
}

/// `static int chacha_poly1305_tls_iv_set_fixed(PROV_CIPHER_CTX *bctx, unsigned char *fixed,
/// size_t flen)` — `cipher_chacha20_poly1305_hw.c:45-56`.
///
/// **Writes six words from three**: each nonce word is stored into both `nonce[i]` and
/// `chacha.counter[i + 1]`, so the fixed IV is live in the counter block *immediately* rather than
/// waiting for `tls_init` to merge a sequence number into it. `tls_init` then XORs on top.
///
/// # Safety
/// The hw contract; `bctx` is a live `ProvChacha20Poly1305Ctx`; `fixed` is readable for `flen`
/// bytes, or NULL when `flen` is not twelve.
unsafe extern "C" fn chacha_poly1305_tls_iv_set_fixed(
    bctx: *mut ProvCipherCtx,
    fixed: *mut c_uchar,
    flen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Poly1305Ctx>();

        if flen != CHACHA20_POLY1305_IVLEN {
            return 0;
        }
        let src = core::slice::from_raw_parts(fixed, flen);
        let Some(w0) = src.get(0..4) else {
            return 0;
        };
        let Some(w1) = src.get(4..8) else {
            return 0;
        };
        let Some(w2) = src.get(8..12) else {
            return 0;
        };
        (*ctx).nonce[0] = crate::chacha::u8tou32(w0);
        (*ctx).chacha.counter[1] = (*ctx).nonce[0];
        (*ctx).nonce[1] = crate::chacha::u8tou32(w1);
        (*ctx).chacha.counter[2] = (*ctx).nonce[1];
        (*ctx).nonce[2] = crate::chacha::u8tou32(w2);
        (*ctx).chacha.counter[3] = (*ctx).nonce[2];
        1
    }
}

/// `static int chacha20_poly1305_tls_cipher(PROV_CIPHER_CTX *bctx, unsigned char *out,
/// size_t *out_padlen, const unsigned char *in, size_t len)` —
/// `cipher_chacha20_poly1305_hw.c:116-261`, the `XOR128_HELPERS` arm with the two perlasm helpers
/// replaced by their portable equivalent.
///
/// **`buf`, `ctr` and `tohash` deliberately overlap.** `tohash` is `buf + 48`, `ctr` is `buf + 64`,
/// and the AAD is copied into `tohash` before the keystream that would have occupied those sixteen
/// bytes has been used -- which it never is, because enciphering starts at `ctr`. The ciphertext is
/// written back into `ctr` as it is produced, so the region `[tohash, ctr + padded_plen)` is exactly
/// the `aad16 || ciphertext || zero-pad` that Poly1305 hashes, and the length block is written at
/// the advanced `ctr`. The `plen == 0` case leaves `ctr` at `buf + 64`, which is why the length
/// block lands right after the AAD instead of after a ciphertext that does not exist.
///
/// Two arms, chosen by `plen <= 3 * CHACHA_BLK_SIZE`: the fast one generates
/// `128 + roundup(plen, 64)` bytes of keystream in one call and enciphers from block *one* of it,
/// while the slow one generates a single block for the Poly1305 key and then hands the whole
/// payload to `ChaCha20_ctr32` with the block counter at one. They agree byte for byte; see the
/// unit's own note.
///
/// # Safety
/// The hw contract: `bctx` is a live `ProvChacha20Poly1305Ctx`; `in` is readable for `len` bytes;
/// `out` is writable for at least `len` bytes; `out_padlen` is writable. `len` must be the record's
/// payload length plus sixteen, which `aead_cipher` has already checked.
unsafe fn chacha20_poly1305_tls_cipher(
    bctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    out_padlen: *mut usize,
    in_: *const c_uchar,
    len: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Poly1305Ctx>();
        let poly = core::ptr::addr_of_mut!((*ctx).poly1305);
        let enc = bits(bctx) & CTX_ENC != 0;
        let plen = (*ctx).tls_payload_length;
        // The record's first byte, kept so the failure path can wipe exactly the staged plaintext
        // without an offset subtraction on a raw pointer.
        let out_base = out;
        let mut in_ = in_;
        let mut out = out;
        let mut len = len;

        // `storage[sizeof(zero) + 32]`, aligned as the authority aligns it. The alignment is kept
        // even though this crate's `ChaCha20_ctr32` is the C reference (D263) and does not need it:
        // it is part of how the authority's buffer is laid out, and the `+ 32` slack is what the
        // alignment consumes.
        let mut storage = [0 as c_uchar; 4 * crate::chacha::CHACHA_BLK_SIZE + 32];
        let base = storage.as_ptr() as usize;
        let buf = storage
            .as_mut_ptr()
            .add((0usize.wrapping_sub(base)) & (POLY1305_BLOCK_SIZE - 1));
        let mut ctr = buf.add(crate::chacha::CHACHA_BLK_SIZE);
        // **`tohash` is rebound, not merely re-length'd, in the slow arm below.** The authority
        // writes `tohash = ctr` there, so the length block is hashed from wherever `ctr` currently
        // is -- `buf + 64` in the slow arm, and the advanced end of the padded ciphertext in the
        // fast one. Leaving it at `buf + 48` and only zeroing `tohash_len` hashes sixteen bytes of
        // untouched buffer instead of the length block: the ciphertext is unaffected and the tag is
        // wrong, which is what the differential court caught.
        let mut tohash = buf.add(crate::chacha::CHACHA_BLK_SIZE - POLY1305_BLOCK_SIZE);

        let buf_len: usize;
        let mut tohash_len: usize;

        if plen <= 3 * crate::chacha::CHACHA_BLK_SIZE {
            (*ctx).chacha.counter[0] = 0;
            buf_len = (plen + 2 * crate::chacha::CHACHA_BLK_SIZE - 1)
                & (0usize.wrapping_sub(crate::chacha::CHACHA_BLK_SIZE));
            crate::chacha::ChaCha20_ctr32(
                buf,
                CHACHA20_POLY1305_ZERO.as_ptr(),
                buf_len,
                (*ctx).chacha.key.as_ptr(),
                (*ctx).chacha.counter.as_ptr(),
            );
            crate::mac::poly1305::Poly1305_Init(poly, buf);
            (*ctx).chacha.partial_len = 0;
            ptr::copy_nonoverlapping((*ctx).tls_aad.as_ptr(), tohash, POLY1305_BLOCK_SIZE);
            tohash_len = POLY1305_BLOCK_SIZE;
            (*ctx).len.aad = EVP_AEAD_TLS1_AAD_LEN as u64;
            (*ctx).len.text = plen as u64;

            if plen != 0 {
                // The portable equivalent of `xor128_{encrypt,decrypt}_n_pad`: XOR the payload with
                // the keystream from block one, leave the *ciphertext* in `ctr`, then zero-pad and
                // hand back the advanced pointer.
                let mut i = 0;
                if enc {
                    while i < plen {
                        let v = *ctr.add(i) ^ *in_.add(i);
                        *ctr.add(i) = v;
                        *out.add(i) = v;
                        i += 1;
                    }
                } else {
                    while i < plen {
                        let c = *in_.add(i);
                        *out.add(i) = *ctr.add(i) ^ c;
                        *ctr.add(i) = c;
                        i += 1;
                    }
                }
                let tail = (0usize.wrapping_sub(plen)) & (POLY1305_BLOCK_SIZE - 1);
                ptr::write_bytes(ctr.add(plen), 0, tail);
                ctr = ctr.add(plen + tail);

                in_ = in_.add(plen);
                out = out.add(plen);
                tohash_len = ctr.offset_from(tohash) as usize;
            }
        } else {
            buf_len = crate::chacha::CHACHA_BLK_SIZE;
            (*ctx).chacha.counter[0] = 0;
            crate::chacha::ChaCha20_ctr32(
                buf,
                CHACHA20_POLY1305_ZERO.as_ptr(),
                buf_len,
                (*ctx).chacha.key.as_ptr(),
                (*ctx).chacha.counter.as_ptr(),
            );
            crate::mac::poly1305::Poly1305_Init(poly, buf);
            (*ctx).chacha.counter[0] = 1;
            (*ctx).chacha.partial_len = 0;
            crate::mac::poly1305::Poly1305_Update(
                poly,
                (*ctx).tls_aad.as_ptr(),
                POLY1305_BLOCK_SIZE,
            );
            // `tohash = ctr`: the length block goes straight after the single keystream block.
            tohash = ctr;
            tohash_len = 0;
            (*ctx).len.aad = EVP_AEAD_TLS1_AAD_LEN as u64;
            (*ctx).len.text = plen as u64;

            if enc {
                crate::chacha::ChaCha20_ctr32(
                    out,
                    in_,
                    plen,
                    (*ctx).chacha.key.as_ptr(),
                    (*ctx).chacha.counter.as_ptr(),
                );
                crate::mac::poly1305::Poly1305_Update(poly, out, plen);
            } else {
                crate::mac::poly1305::Poly1305_Update(poly, in_, plen);
                crate::chacha::ChaCha20_ctr32(
                    out,
                    in_,
                    plen,
                    (*ctx).chacha.key.as_ptr(),
                    (*ctx).chacha.counter.as_ptr(),
                );
            }

            in_ = in_.add(plen);
            out = out.add(plen);
            let tail = (0usize.wrapping_sub(plen)) & (POLY1305_BLOCK_SIZE - 1);
            crate::mac::poly1305::Poly1305_Update(poly, CHACHA20_POLY1305_ZERO.as_ptr(), tail);
        }

        // The length block, at the advanced `ctr` in the fast arm and at `tohash` in the slow one --
        // which is the same address there. The bytes are built in a checked array and copied once.
        let mut len_block = [0 as c_uchar; POLY1305_BLOCK_SIZE];
        if cfg!(target_endian = "little") {
            len_block[..8].copy_from_slice(&(*ctx).len.aad.to_le_bytes());
            len_block[8..].copy_from_slice(&(*ctx).len.text.to_le_bytes());
        } else {
            chacha20_poly1305_len_be(&(*ctx).len, &mut len_block);
        }
        ptr::copy_nonoverlapping(len_block.as_ptr(), ctr, POLY1305_BLOCK_SIZE);
        tohash_len += POLY1305_BLOCK_SIZE;

        crate::mac::poly1305::Poly1305_Update(poly, tohash, tohash_len);
        OPENSSL_cleanse(buf.cast(), buf_len);
        crate::mac::poly1305::Poly1305_Final(
            poly,
            if enc { (*ctx).tag.as_mut_ptr() } else { tohash },
        );

        (*ctx).tls_payload_length = NO_TLS_PAYLOAD_LENGTH;

        if enc {
            let tag_dst = core::slice::from_raw_parts_mut(out, POLY1305_BLOCK_SIZE);
            tag_dst.copy_from_slice(&(*ctx).tag);
        } else {
            let computed = core::slice::from_raw_parts(tohash, POLY1305_BLOCK_SIZE);
            let received = core::slice::from_raw_parts(in_, POLY1305_BLOCK_SIZE);
            if CRYPTO_memcmp(
                computed.as_ptr().cast(),
                received.as_ptr().cast(),
                POLY1305_BLOCK_SIZE,
            ) != 0
            {
                // `len` is the payload plus the tag, so the staged plaintext starts at
                // `out_base` and is exactly `len - POLY1305_BLOCK_SIZE` bytes.
                let staged = core::slice::from_raw_parts_mut(out_base, len - POLY1305_BLOCK_SIZE);
                staged.fill(0);
                // Deliberate safety improvement over the authority: the computed tag is
                // secret-dependent and would otherwise be left in the scratch buffer.
                OPENSSL_cleanse(tohash.cast(), POLY1305_BLOCK_SIZE);
                return 0;
            }
            // Strip the tag.
            len -= POLY1305_BLOCK_SIZE;
        }

        *out_padlen = len;
        1
    }
}

/// `static int chacha20_poly1305_aead_cipher(PROV_CIPHER_CTX *bctx, unsigned char *out,
/// size_t *outl, const unsigned char *in, size_t inl)` —
/// `cipher_chacha20_poly1305_hw.c:266-399`.
///
/// **The row's three calls are three shapes of one function.** The `in == NULL` call is the finish;
/// `in != NULL && out == NULL` is associated data; `in != NULL && out != NULL` is text. The `goto`s
/// in the authority are kept as a labelled block so that a failure leaves `*outl` at zero rather
/// than at the running length, which is what the two labels do.
///
/// **`mac_inited` is cleared by the finish and not by the init**, so a context can carry a tag
/// across a finish and a subsequent `Poly1305_Init`. The `len` block is the little-endian `memcpy`
/// of the struct on this profile.
///
/// # Safety
/// The hw contract: `bctx` is a live `ProvChacha20Poly1305Ctx`; `outl` is writable; `in` is
/// readable for `inl` bytes or NULL; `out` is writable for `inl` bytes or NULL.
unsafe extern "C" fn chacha20_poly1305_aead_cipher(
    bctx: *mut ProvCipherCtx,
    out: *mut c_uchar,
    outl: *mut usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = bctx.cast::<ProvChacha20Poly1305Ctx>();
        let poly = core::ptr::addr_of_mut!((*ctx).poly1305);
        let enc = bits(bctx) & CTX_ENC != 0;
        let mut plen = (*ctx).tls_payload_length;
        let mut inl = inl;
        let mut in_ = in_;
        let mut out = out;
        // The text's first byte, so the failure path can wipe exactly the staged plaintext.
        let out_base = out;
        let mut olen: usize = 0;
        let mut rv: c_int = 0;

        'arm: {
            if !cpp_flag(ctx, CHACHA20_POLY1305_F_MAC_INITED) {
                if plen != NO_TLS_PAYLOAD_LENGTH && !out.is_null() {
                    if inl != plen + POLY1305_BLOCK_SIZE {
                        break 'arm;
                    }
                    return chacha20_poly1305_tls_cipher(bctx, out, outl, in_, inl);
                }

                (*ctx).chacha.counter[0] = 0;
                crate::chacha::ChaCha20_ctr32(
                    (*ctx).chacha.buf.as_mut_ptr(),
                    CHACHA20_POLY1305_ZERO.as_ptr(),
                    crate::chacha::CHACHA_BLK_SIZE,
                    (*ctx).chacha.key.as_ptr(),
                    (*ctx).chacha.counter.as_ptr(),
                );
                crate::mac::poly1305::Poly1305_Init(poly, (*ctx).chacha.buf.as_ptr());
                (*ctx).chacha.counter[0] = 1;
                (*ctx).chacha.partial_len = 0;
                (*ctx).len.aad = 0;
                (*ctx).len.text = 0;
                cpp_set(ctx, CHACHA20_POLY1305_F_MAC_INITED, true);
                if plen != NO_TLS_PAYLOAD_LENGTH {
                    crate::mac::poly1305::Poly1305_Update(
                        poly,
                        (*ctx).tls_aad.as_ptr(),
                        EVP_AEAD_TLS1_AAD_LEN,
                    );
                    (*ctx).len.aad = EVP_AEAD_TLS1_AAD_LEN as u64;
                    cpp_set(ctx, CHACHA20_POLY1305_F_AAD, true);
                }
            }

            if !in_.is_null() {
                if out.is_null() {
                    // Associated data. Refused once any text has been seen, because Poly1305 is a
                    // one-pass hash and the pad between the two halves would already have been fixed.
                    if (*ctx).len.text != 0 {
                        break 'arm;
                    }
                    crate::mac::poly1305::Poly1305_Update(poly, in_, inl);
                    (*ctx).len.aad = (*ctx).len.aad.wrapping_add(inl as u64);
                    cpp_set(ctx, CHACHA20_POLY1305_F_AAD, true);
                    olen = inl;
                    rv = 1;
                    break 'arm;
                } else {
                    if cpp_flag(ctx, CHACHA20_POLY1305_F_AAD) {
                        let rem = ((*ctx).len.aad % POLY1305_BLOCK_SIZE as u64) as usize;
                        if rem != 0 {
                            crate::mac::poly1305::Poly1305_Update(
                                poly,
                                CHACHA20_POLY1305_ZERO.as_ptr(),
                                POLY1305_BLOCK_SIZE - rem,
                            );
                        }
                        cpp_set(ctx, CHACHA20_POLY1305_F_AAD, false);
                    }

                    (*ctx).tls_payload_length = NO_TLS_PAYLOAD_LENGTH;
                    if plen == NO_TLS_PAYLOAD_LENGTH {
                        plen = inl;
                    } else if inl != plen + POLY1305_BLOCK_SIZE {
                        break 'arm;
                    }

                    let chacha_hw = (*ctx).chacha.base.hw;
                    if enc {
                        ((*chacha_hw).cipher)(
                            core::ptr::addr_of_mut!((*ctx).chacha.base),
                            out,
                            in_,
                            plen,
                        );
                        crate::mac::poly1305::Poly1305_Update(poly, out, plen);
                        in_ = in_.add(plen);
                        out = out.add(plen);
                        (*ctx).len.text = (*ctx).len.text.wrapping_add(plen as u64);
                    } else {
                        crate::mac::poly1305::Poly1305_Update(poly, in_, plen);
                        ((*chacha_hw).cipher)(
                            core::ptr::addr_of_mut!((*ctx).chacha.base),
                            out,
                            in_,
                            plen,
                        );
                        in_ = in_.add(plen);
                        out = out.add(plen);
                        (*ctx).len.text = (*ctx).len.text.wrapping_add(plen as u64);
                    }
                }
            }

            // The explicit finish, or the TLS mode's implicit one.
            if in_.is_null() || inl != plen {
                let mut temp = [0 as c_uchar; POLY1305_BLOCK_SIZE];

                if cpp_flag(ctx, CHACHA20_POLY1305_F_AAD) {
                    let rem = ((*ctx).len.aad % POLY1305_BLOCK_SIZE as u64) as usize;
                    if rem != 0 {
                        crate::mac::poly1305::Poly1305_Update(
                            poly,
                            CHACHA20_POLY1305_ZERO.as_ptr(),
                            POLY1305_BLOCK_SIZE - rem,
                        );
                    }
                    cpp_set(ctx, CHACHA20_POLY1305_F_AAD, false);
                }
                let rem = ((*ctx).len.text % POLY1305_BLOCK_SIZE as u64) as usize;
                if rem != 0 {
                    crate::mac::poly1305::Poly1305_Update(
                        poly,
                        CHACHA20_POLY1305_ZERO.as_ptr(),
                        POLY1305_BLOCK_SIZE - rem,
                    );
                }

                if cfg!(target_endian = "little") {
                    crate::mac::poly1305::Poly1305_Update(
                        poly,
                        core::ptr::addr_of!((*ctx).len).cast::<c_uchar>(),
                        POLY1305_BLOCK_SIZE,
                    );
                } else {
                    chacha20_poly1305_len_be(&(*ctx).len, &mut temp);
                    crate::mac::poly1305::Poly1305_Update(poly, temp.as_ptr(), POLY1305_BLOCK_SIZE);
                }
                crate::mac::poly1305::Poly1305_Final(
                    poly,
                    if enc {
                        (*ctx).tag.as_mut_ptr()
                    } else {
                        temp.as_mut_ptr()
                    },
                );
                cpp_set(ctx, CHACHA20_POLY1305_F_MAC_INITED, false);

                if !in_.is_null() && inl != plen {
                    if enc {
                        let tag_dst = core::slice::from_raw_parts_mut(out, POLY1305_BLOCK_SIZE);
                        tag_dst.copy_from_slice(&(*ctx).tag);
                    } else {
                        if CRYPTO_memcmp(temp.as_ptr().cast(), in_.cast(), POLY1305_BLOCK_SIZE) != 0
                        {
                            // Wipe the plaintext staged at the text's start, exactly `plen`
                            // bytes, rather than subtracting an offset from a raw pointer.
                            let staged = core::slice::from_raw_parts_mut(out_base, plen);
                            staged.fill(0);
                            // Deliberate safety improvement: cleanse the computed tag.
                            OPENSSL_cleanse(temp.as_mut_ptr().cast(), temp.len());
                            break 'arm;
                        }
                        // Strip the tag.
                        inl -= POLY1305_BLOCK_SIZE;
                    }
                // The authority spells this as `else if (!bctx->enc) { if (CRYPTO_memcmp(...)) goto
                // err; }`; the two conditions are one, because a comparison has no side effect.
                } else if !enc
                    && CRYPTO_memcmp(
                        temp.as_ptr().cast(),
                        (*ctx).tag.as_ptr().cast(),
                        (*ctx).tag_len,
                    ) != 0
                {
                    break 'arm;
                }
            }

            olen = inl;
            rv = 1;
        }

        *outl = olen;
        rv
    }
}

/// `static const PROV_CIPHER_HW_CHACHA20_POLY1305 chacha20poly1305_hw` —
/// `cipher_chacha20_poly1305_hw.c:402-409`, with its measured null `cipher`.
static CHACHA20_POLY1305_HW: ProvCipherHwChacha20Poly1305 = ProvCipherHwChacha20Poly1305 {
    base: Chacha20Poly1305HwBase {
        init: chacha20_poly1305_initkey,
        cipher: None,
        copyctx: None,
    },
    aead_cipher: chacha20_poly1305_aead_cipher,
    initiv: chacha20_poly1305_initiv,
    tls_init: chacha_poly1305_tls_init,
    tls_iv_set_fixed: chacha_poly1305_tls_iv_set_fixed,
};

/// `const PROV_CIPHER_HW *ossl_prov_cipher_hw_chacha20_poly1305(size_t keybits)` —
/// `cipher_chacha20_poly1305_hw.c:411-414`. `keybits` is ignored: one ChaCha20 and one poly1305,
/// and `courts/layout/oracle-chacha20-poly1305-hw.c` checks that the selector answers the same
/// pointer for 0 and 256.
///
/// The cast is the authority's own `(PROV_CIPHER_HW *)` -- this row does not *have* a
/// `PROV_CIPHER_HW` to point at, which is the whole reason [`Chacha20Poly1305HwBase`] exists.
fn ossl_prov_cipher_hw_chacha20_poly1305(_keybits: usize) -> *const ProvCipherHw {
    core::ptr::addr_of!(CHACHA20_POLY1305_HW.base).cast::<ProvCipherHw>()
}

/// `static void *chacha20_poly1305_newctx(void *provctx)` —
/// `cipher_chacha20_poly1305.c:43-60`.
///
/// **Three steps and a NULL `provctx`.** `ossl_cipher_generic_initkey` is handed the hw selector's
/// answer and a **NULL** provider context -- not `provctx` -- so the row's `ctx->base.libctx` is
/// left NULL exactly as the authority leaves it, and D117's residual applies here as it does to
/// every other cipher row. `tls_payload_length` is set to the sentinel *after* the generic init,
/// which does not touch it; and `ossl_chacha20_initctx` initialises the embedded ChaCha20 with the
/// **`ChaCha20` row's** flags and no provider context of its own.
///
/// # Safety
/// The dispatch contract.
unsafe fn chacha20_poly1305_newctx(provctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `owner`
        // until it is handed to the caller below.
        let Some(owner) = OwnedCtx::<ProvChacha20Poly1305Ctx>::new() else {
            return ptr::null_mut();
        };
        let ctx = owner.as_ptr();
        ossl_cipher_generic_initkey(
            ctx.cast(),
            CHACHA20_POLY1305_KEYLEN * 8,
            CHACHA20_POLY1305_BLKLEN * 8,
            CHACHA20_POLY1305_IVLEN * 8,
            CHACHA20_POLY1305_MODE,
            CHACHA20_POLY1305_FLAGS,
            ossl_prov_cipher_hw_chacha20_poly1305(CHACHA20_POLY1305_KEYLEN * 8),
            ptr::null_mut(),
        );
        (*ctx).tls_payload_length = NO_TLS_PAYLOAD_LENGTH;
        ossl_chacha20_initctx(core::ptr::addr_of_mut!((*ctx).chacha));
        let _ = provctx;
        owner.into_raw().cast()
    }
}

/// `static void *chacha20_poly1305_dupctx(void *provctx)` —
/// `cipher_chacha20_poly1305.c:62-76`.
///
/// A whole-context `OPENSSL_memdup`, with the one field that is a separate allocation re-duplicated
/// when `alloced` says it belongs to this context. The duplicate carries the embedded ChaCha20 *and*
/// its `hw` pointer, so a duplicated context resumes the same stream.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvChacha20Poly1305Ctx>();
        if ctx.is_null() {
            return ptr::null_mut();
        }
        // The copy, allocated through the crate's allocator seam; the MAC buffer is the one field
        // that needs its own allocation, and its failure releases the whole copy through the
        // owner's `Drop` (the authority's plain `CRYPTO_free`).
        let Some(dctx) = OwnedRaw::<ProvChacha20Poly1305Ctx>::adopt(
            CRYPTO_memdup(
                ctx.cast(),
                core::mem::size_of::<ProvChacha20Poly1305Ctx>(),
                FILE_CHACHA20_POLY1305,
                LINE,
            )
            .cast(),
        ) else {
            return ptr::null_mut();
        };
        let d = dctx.as_ptr();
        if !(*d).base.tlsmac.is_null() && (*d).base.alloced != 0 {
            (*d).base.tlsmac = CRYPTO_memdup(
                (*d).base.tlsmac.cast(),
                (*d).base.tlsmacsize,
                FILE_CHACHA20_POLY1305,
                LINE,
            )
            .cast::<c_uchar>();
            if (*d).base.tlsmac.is_null() {
                return ptr::null_mut();
            }
        }
        dctx.into_raw().cast()
    }
}

/// `static void chacha20_poly1305_freectx(void *vctx)` —
/// `cipher_chacha20_poly1305.c:78-86`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvChacha20Poly1305Ctx>::from_raw(vctx.cast())) };
}

/// `static int chacha20_poly1305_get_params(OSSL_PARAM params[])` —
/// `cipher_chacha20_poly1305.c:88-94`. `ivbits` is 96, which is the twelve-byte nonce.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_get_params(params: *mut OsslParam) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        ossl_cipher_generic_get_params(
            params,
            CHACHA20_POLY1305_MODE,
            CHACHA20_POLY1305_FLAGS,
            CHACHA20_POLY1305_KEYLEN * 8,
            CHACHA20_POLY1305_BLKLEN * 8,
            CHACHA20_POLY1305_IVLEN * 8,
        )
    }
}

/// The five keys the generated `get_ctx_params` decoder locates, each with the raise site of its own
/// repeated-parameter refusal (`cipher_chacha20_poly1305.c:142`, `:153`, `:176`, `:185`, `:197`).
const CHACHA20_POLY1305_GET_CTX_PARAMS_DECODER_KEYS: [(&err_sites::ErrSite, *const c_char); 5] = [
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_142,
        OSSL_CIPHER_PARAM_IVLEN,
    ),
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_153,
        OSSL_CIPHER_PARAM_KEYLEN,
    ),
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_176,
        OSSL_CIPHER_PARAM_AEAD_TAGLEN,
    ),
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_185,
        OSSL_CIPHER_PARAM_AEAD_TAG,
    ),
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_197,
        OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD,
    ),
];

/// `chacha20_poly1305_known_gettable_ctx_params` —
/// `cipher_chacha20_poly1305.c`'s generated list, in its own order: `keylen`, `ivlen`, `taglen`,
/// `tag`, `tlsaadpad`.
static CHACHA20_POLY1305_GETTABLE_CTX_PARAMS: [OsslParam; 6] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    param_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD),
    END,
];

/// `static const OSSL_PARAM *chacha20_poly1305_gettable_ctx_params(void *cctx, void *provctx)` —
/// `cipher_chacha20_poly1305.c:261-265`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn chacha20_poly1305_gettable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CHACHA20_POLY1305_GETTABLE_CTX_PARAMS.as_ptr()
}

/// `static int chacha20_poly1305_get_ctx_params(void *vctx, OSSL_PARAM params[])` —
/// `cipher_chacha20_poly1305.c:204-259`.
///
/// **The `tag` arm refuses on three separate grounds and one of them is direction.** A caller
/// reading the tag from a *decrypting* context gets `PROV_R_TAG_NOT_SET` rather than the tag it
/// supplied, and one reading it with a buffer outside `1..=16` gets
/// `PROV_R_INVALID_TAG_LENGTH` -- so `EVP_CTRL_AEAD_GET_TAG` on the wrong side of an operation is a
/// refusal and not an empty string.
///
/// `keylen` and `ivlen` answer the *constants*, not the context's fields, so a context whose
/// lengths could not be changed still reports them.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_get_ctx_params(
    vctx: *mut c_void,
    params: *mut OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvChacha20Poly1305Ctx>();

        if let Some(site) = repeated_param_site(
            params.cast_const(),
            &CHACHA20_POLY1305_GET_CTX_PARAMS_DECODER_KEYS,
        ) {
            return fail_at(site);
        }

        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, CHACHA20_POLY1305_IVLEN) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_221);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, CHACHA20_POLY1305_KEYLEN) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_227);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).tag_len) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_233);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD);
        if !p.is_null() && crate::params::OSSL_PARAM_set_size_t(p, (*ctx).tls_aad_pad_sz) == 0 {
            return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_239);
        }
        let p = crate::params::OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_245);
            }
            if bits(core::ptr::addr_of!((*ctx).base)) & CTX_ENC == 0 {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_249);
            }
            if (*p).data_size == 0 || (*p).data_size > POLY1305_BLOCK_SIZE {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_253);
            }
            ptr::copy_nonoverlapping(
                (*ctx).tag.as_ptr(),
                (*p).data.cast::<c_uchar>(),
                (*p).data_size,
            );
        }
        1
    }
}

/// `const OSSL_PARAM *chacha20_poly1305_settable_ctx_params(void *cctx, void *provctx)` —
/// `cipher_chacha20_poly1305.c:379-383`.
///
/// # Notes
/// The dispatch contract.
extern "C" fn chacha20_poly1305_settable_ctx_params(
    _cctx: *mut c_void,
    _provctx: *mut c_void,
) -> *const OsslParam {
    CHACHA20_POLY1305_SETTABLE_CTX_PARAMS.as_ptr()
}

/// `chacha20_poly1305_known_settable_ctx_params` —
/// `cipher_chacha20_poly1305.c`'s generated list: `keylen`, `ivlen`, `tag`, `tlsaad`, `tlsivfixed`.
static CHACHA20_POLY1305_SETTABLE_CTX_PARAMS: [OsslParam; 6] = [
    param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
    param_size_t(OSSL_CIPHER_PARAM_IVLEN),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD),
    param_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED),
    END,
];

/// The five keys the generated `set_ctx_params` decoder locates, with the raise sites of their
/// repeated-parameter refusals (`cipher_chacha20_poly1305.c:305`, `:316`, `:331`, `:350`, `:361`).
const CHACHA20_POLY1305_SET_CTX_PARAMS_DECODER_KEYS: [(&err_sites::ErrSite, *const c_char); 5] = [
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_305,
        OSSL_CIPHER_PARAM_IVLEN,
    ),
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_316,
        OSSL_CIPHER_PARAM_KEYLEN,
    ),
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_331,
        OSSL_CIPHER_PARAM_AEAD_TAG,
    ),
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_350,
        OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
    ),
    (
        &err_sites::PROV_CIPHER_CHACHA20_POLY1305_361,
        OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED,
    ),
];

/// `static int chacha20_poly1305_set_ctx_params(void *vctx, const OSSL_PARAM params[])` —
/// `cipher_chacha20_poly1305.c:383-461`.
///
/// Five arms, and **no `ossl_param_is_empty` short-circuit** -- unlike the `ChaCha20` row's setter,
/// which has one. That is not a difference in what a NULL array does (the generated decoder's own
/// `if (p != NULL)` guard leaves every field unset, and every `locate` then answers NULL, so the
/// function returns 1 either way); it is a difference in *text*, kept because a reader comparing the
/// two rows should see the authority's shape.
///
/// **`tag` is length-checked before it is direction-checked, and the direction check only fires when
/// the caller supplied a pointer.** A decrypting context with a NULL `tag->data` therefore sets
/// `tag_len` without copying anything -- the idiom `EVP_CTRL_AEAD_SET_TAG` uses with a NULL pointer
/// in some callers -- while an encrypting one with a non-NULL pointer is refused with
/// `PROV_R_TAG_NOT_NEEDED`.
///
/// **`tlsaad` and `tlsivfixed` go through the hw vtable**, so the AAD arm is where the record
/// sequence number reaches the counter and where `tls_payload_length` stops being the sentinel --
/// which is what makes the next `update` a TLS record.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_set_ctx_params(
    vctx: *mut c_void,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvChacha20Poly1305Ctx>();
        let hw = (*ctx).base.hw.cast::<ProvCipherHwChacha20Poly1305>();
        let mut len: usize = 0;

        if let Some(site) =
            repeated_param_site(params, &CHACHA20_POLY1305_SET_CTX_PARAMS_DECODER_KEYS)
        {
            return fail_at(site);
        }

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
        if !p.is_null() {
            if crate::params::OSSL_PARAM_get_size_t(p, &mut len) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_396);
            }
            if len != CHACHA20_POLY1305_KEYLEN {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_400);
            }
        }

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IVLEN);
        if !p.is_null() {
            if crate::params::OSSL_PARAM_get_size_t(p, &mut len) == 0 {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_407);
            }
            if len != CHACHA20_POLY1305_MAX_IVLEN {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_411);
            }
        }

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_418);
            }
            if (*p).data_size == 0 || (*p).data_size > POLY1305_BLOCK_SIZE {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_422);
            }
            if !(*p).data.is_null() {
                if bits(core::ptr::addr_of!((*ctx).base)) & CTX_ENC != 0 {
                    return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_427);
                }
                ptr::copy_nonoverlapping(
                    (*p).data.cast::<c_uchar>(),
                    (*ctx).tag.as_mut_ptr(),
                    (*p).data_size,
                );
            }
            (*ctx).tag_len = (*p).data_size;
        }

        let p = crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_437);
            }
            len = ((*hw).tls_init)(
                core::ptr::addr_of_mut!((*ctx).base),
                (*p).data.cast::<c_uchar>(),
                (*p).data_size,
            ) as usize;
            if len == 0 {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_442);
            }
            (*ctx).tls_aad_pad_sz = len;
        }

        let p =
            crate::params::OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED);
        if !p.is_null() {
            if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_450);
            }
            if ((*hw).tls_iv_set_fixed)(
                core::ptr::addr_of_mut!((*ctx).base),
                (*p).data.cast::<c_uchar>(),
                (*p).data_size,
            ) == 0
            {
                return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_456);
            }
        }
        1
    }
}

/// `static int chacha20_poly1305_einit(void *vctx, const unsigned char *key, size_t keylen,
/// const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[])` —
/// `cipher_chacha20_poly1305.c:463-481`.
///
/// **Three steps but only two guard conditions.** The generic init runs with a NULL params array and
/// checks `ossl_prov_is_running()` itself; `hw->initiv` then runs **only when an IV was actually
/// supplied**, which is what lets a second init without an IV keep the nonce `tls_iv_set_fixed`
/// installed; and the row's own `set_ctx_params` runs last, so a `tlsivfixed` in the caller's array
/// is applied *after* `initiv` has collected the counter from `oiv` and therefore wins.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_einit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut ret = ossl_cipher_generic_einit(vctx, key, keylen, iv, ivlen, ptr::null());
        if ret != 0 && !iv.is_null() {
            let ctx = vctx.cast::<ProvCipherCtx>();
            let hw = (*ctx).hw.cast::<ProvCipherHwChacha20Poly1305>();
            ((*hw).initiv)(ctx);
        }
        if ret != 0 && chacha20_poly1305_set_ctx_params(vctx, params) == 0 {
            ret = 0;
        }
        ret
    }
}

/// `static int chacha20_poly1305_dinit(...)` — `cipher_chacha20_poly1305.c:483-501`. The decrypt
/// twin, identical but for the generic call it makes.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_dinit(
    vctx: *mut c_void,
    key: *const c_uchar,
    keylen: usize,
    iv: *const c_uchar,
    ivlen: usize,
    params: *const OsslParam,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let mut ret = ossl_cipher_generic_dinit(vctx, key, keylen, iv, ivlen, ptr::null());
        if ret != 0 && !iv.is_null() {
            let ctx = vctx.cast::<ProvCipherCtx>();
            let hw = (*ctx).hw.cast::<ProvCipherHwChacha20Poly1305>();
            ((*hw).initiv)(ctx);
        }
        if ret != 0 && chacha20_poly1305_set_ctx_params(vctx, params) == 0 {
            ret = 0;
        }
        ret
    }
}

/// `static int chacha20_poly1305_cipher(void *vctx, unsigned char *out, size_t *outl,
/// size_t outsize, const unsigned char *in, size_t inl)` — `cipher_chacha20_poly1305.c:503-520`.
///
/// The one-shot entry point, and the row's only `PROV_R_OUTPUT_BUFFER_TOO_SMALL`. `outl` is written
/// by `aead_cipher` only on the way out -- a refusal leaves it as the caller left it, which is why
/// there is no `*outl = 0` here.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_cipher(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        let hw = (*ctx).hw.cast::<ProvCipherHwChacha20Poly1305>();

        if is_running() == 0 {
            return 0;
        }
        if outsize < inl {
            return fail_at(&err_sites::PROV_CIPHER_CHACHA20_POLY1305_512);
        }
        if ((*hw).aead_cipher)(ctx, out, outl, in_, inl) == 0 {
            return 0;
        }
        1
    }
}

/// `static int chacha20_poly1305_update(void *vctx, unsigned char *out, size_t *outl,
/// size_t outsize, const unsigned char *in, size_t inl)` — `cipher_chacha20_poly1305.c:522-538`.
///
/// **A zero-length update is a no-op that answers `*outl = 0`**, and it is a separate entry point
/// from `chacha20_poly1305_cipher` only so that this case does not run the running check twice.
/// `EVP_EncryptUpdate(ctx, out, &outl, in, 0)` therefore succeeds without touching the poly1305
/// state, which is what lets a caller feed an empty fragment.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_update(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
    in_: *const c_uchar,
    inl: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        if inl == 0 {
            if is_running() == 0 {
                return 0;
            }
            *outl = 0;
            return 1;
        }
        chacha20_poly1305_cipher(vctx, out, outl, outsize, in_, inl)
    }
}

/// `static int chacha20_poly1305_final(void *vctx, unsigned char *out, size_t *outl,
/// size_t outsize)` — `cipher_chacha20_poly1305.c:540-554`.
///
/// **The tag comes from `aead_cipher` with a NULL input, and `*outl` is forced to zero afterwards.**
/// Unlike `AES-*-GCM-SIV`, whose finish is a separate hw function, this row's finish *is* the
/// `in == NULL` shape of the same `aead_cipher` -- so the tag is produced by the very call that also
/// decides whether a supplied tag matched. `<= 0` rather than `== 0` because the authority writes
/// `if (... <= 0) return 0;`.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn chacha20_poly1305_final(
    vctx: *mut c_void,
    out: *mut c_uchar,
    outl: *mut usize,
    _outsize: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let ctx = vctx.cast::<ProvCipherCtx>();
        let hw = (*ctx).hw.cast::<ProvCipherHwChacha20Poly1305>();

        if is_running() == 0 {
            return 0;
        }
        if ((*hw).aead_cipher)(ctx, out, outl, ptr::null(), 0) <= 0 {
            return 0;
        }
        *outl = 0;
        1
    }
}

/// `const OSSL_DISPATCH ossl_chacha20_ossl_poly1305_functions[]` —
/// `cipher_chacha20_poly1305.c:556-579`: fourteen function entries and the terminator.
///
/// **`update` and `cipher` are different functions here**, where every block-mode row shares one
/// generic pair. The order is the authority's, and `GETTABLE_PARAMS` is
/// `ossl_cipher_generic_gettable_params` directly because the row does not override it.
///
/// The table keeps the authority's own name because the authority defines it non-`static` and
/// declares it in the uninstalled `prov/implementations.h:250`, so the plan can promise it and
/// `plan_reconciliation.py` has to be able to see it built (D420). The doubled `ossl` is the
/// authority's, not a transcription slip.
#[allow(non_upper_case_globals)]
pub(crate) static ossl_chacha20_ossl_poly1305_functions: [OsslDispatch; 15] = [
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_NEWCTX,
        function: chacha20_poly1305_newctx as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_FREECTX,
        function: chacha20_poly1305_freectx as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_DUPCTX,
        function: chacha20_poly1305_dupctx as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
        function: chacha20_poly1305_einit as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
        function: chacha20_poly1305_dinit as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_UPDATE,
        function: chacha20_poly1305_update as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_FINAL,
        function: chacha20_poly1305_final as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_CIPHER,
        function: chacha20_poly1305_cipher as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
        function: chacha20_poly1305_get_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
        function: ossl_cipher_generic_gettable_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
        function: chacha20_poly1305_get_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
        function: chacha20_poly1305_gettable_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
        function: chacha20_poly1305_set_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
        function: chacha20_poly1305_settable_ctx_params as *mut c_void,
    },
    OsslDispatch {
        function_id: OSSL_DISPATCH_END,
        function: ptr::null_mut(),
    },
];

// ---------------------------------------------------------------------------------------------
// `cipher_sm4.c` and `cipher_sm4_hw.c` — the `SM4-*` rows
// ---------------------------------------------------------------------------------------------
//
// **SM4 has no low-level public API in this authority.** `nm -D libcrypto.so.3` lists no `SM4_*`
// symbol, `include/crypto/sm4.h` is internal, and its three names — `ossl_sm4_set_key`,
// `ossl_sm4_encrypt`, `ossl_sm4_decrypt` — are internal functions. So unlike AES and Camellia there
// is no `EVP_sm4 *`-style surface to keep and this unit exists entirely for the default provider's
// eight rows; the primitive is `src/sm4.rs`'s (D266).
//
// **The C path is what is transcribed and the x86-64 hardware path is declined.** `sm4.c` *is*
// compiled in this profile (`libcrypto-lib-sm4.o` exists beside `libcrypto-lib-sm4-x86_64.o`), and
// `cipher_sm4_hw.c`'s `HWSM4_CAPABLE` plus `cipher_sm4_hw_x86_64.inc`'s `HWSM4_CAPABLE_X86_64`
// choose between the two **at runtime**, with the x86-64 table installed when the CPU reports the
// extension. SM4 is a pure function of key and block, so the bytes are identical either way — the
// same decline D209 records for AES and D222 for Camellia's key table.
//
// **The consequence is that each row installs the C `PROV_CIPHER_HW` directly, and the five
// `ossl_prov_cipher_hw_sm4_*` selectors have no caller here.** The authority's
// `IMPLEMENT_generic_cipher` reaches its hw through `ossl_prov_cipher_hw_<alg>_<mode>(kbits)`, and on
// the x86-64 path that function returns `hw_x86_64_sm4_<mode>` — a table whose only difference is
// which pointer `initkey` stores in `ctx->block`. Since the assembly is declined, the C table *is*
// this transcription's answer, so the selectors are transcribed for their own sake and marked as
// uncalled rather than left out: a reader of `cipher_sm4.h` should find every name it declares.
//
// One thing about the row's *behaviour* is worth stating where it can be seen. `IMPLEMENT_generic_cipher`
// passes `blkbits` independently of `kbits`, and `cipher_sm4.c` gives SM4-CTR/OFB/CFB a **block size
// of one byte** (`128, 8, 128`) while ECB and CBC keep 128. That is what tells every
// alignment-reasoning caller that the three stream modes are streams, and it is the `blkbits`
// argument below.

/// `SM4_BLOCK_SIZE * 8` — the two block modes' `blkbits`, expressed through the primitive's own
/// constant rather than as the literal `128` the authority's macro invocation writes. The five
/// stream modes pass `8` instead, which is `cipher_sm4.c:48-52`'s one-byte block size.
const SM4_BLK_BITS: usize = crate::sm4::SM4_BLOCK_SIZE * 8;

/// The allocation-tracking `file` argument for this row's allocations. `cipher_sm4.c` is a
/// source-tree file rather than a `.c.in` template, so its `__FILE__` carries the
/// `../../src/openssl-3.6.4/` prefix.
const FILE_SM4: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_sm4.c".as_ptr();

/// `ossl_sm4_encrypt` as the generic engine's `block128_f` — `cipher_sm4_hw.c:116`'s cast.
///
/// The cast is a transcription, not a convenience: the authority stores
/// `(block128_f)ossl_sm4_encrypt`, and `block128_f` takes the schedule as a `const void *` while the
/// function itself takes `const SM4_KEY *`. Same address, different type, so the trampoline is what
/// the cast is in C.
///
/// # Safety
/// As [`crate::sm4::ossl_sm4_encrypt`]; `key` is a `SM4_KEY *`.
unsafe extern "C" fn sm4_block_encrypt(in_: *const c_uchar, out: *mut c_uchar, key: *const c_void) {
    // SAFETY: the caller's contract.
    unsafe { crate::sm4::ossl_sm4_encrypt(in_, out, key.cast()) }
}

/// `ossl_sm4_decrypt` as the generic engine's `block128_f`. See [`sm4_block_encrypt`].
///
/// # Safety
/// As [`crate::sm4::ossl_sm4_decrypt`]; `key` is a `SM4_KEY *`.
unsafe extern "C" fn sm4_block_decrypt(in_: *const c_uchar, out: *mut c_uchar, key: *const c_void) {
    // SAFETY: the caller's contract.
    unsafe { crate::sm4::ossl_sm4_decrypt(in_, out, key.cast()) }
}

/// `struct prov_sm4_ctx_st` — `cipher_sm4.h:17-24`. The authority's `ks` is a union whose live
/// member is `SM4_KEY`; there is no other member, so it is a plain field whose alignment is the
/// union's, and the unit test binds the resulting size.
#[repr(C)]
pub(crate) struct ProvSm4Ctx {
    /// `PROV_CIPHER_CTX base; /* Must be first */`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; SM4_KEY ks; } ks`.
    pub ks: crate::sm4::Sm4Key,
}

/// `static int cipher_hw_sm4_initkey(PROV_CIPHER_CTX *ctx, const unsigned char *key,
/// size_t keylen)` — `cipher_sm4_hw.c:13-121`, the `#else`-side C body.
///
/// **The encrypt schedule serves both directions, and which block function is stored depends on the
/// mode as well as the direction.** The condition is
/// `ctx->enc || (ctx->mode != ECB && ctx->mode != CBC)`: an *encrypting* context always gets
/// `ossl_sm4_encrypt`, and a **decrypting** one gets `ossl_sm4_decrypt` only for ECB and CBC —
/// because those are the two modes that call the block function directly on the way in. A
/// decrypting CTR/OFB/CFB context gets the *encrypt* function, because those modes only ever encrypt
/// the counter or the feedback register.
///
/// `ctx->ks` is set to point into the context's own `ks` field, which is what the generic modes pass
/// as the `key` argument to the block function.
///
/// `ctx->stream` is left **untouched** — the authority's C branch writes neither `stream.cbc` nor
/// `stream.ecb` nor `stream.ctr`, and the x86-64 branch writes `stream.cbc = NULL`. Both leave it
/// NULL, because `ossl_cipher_generic_initkey` does not write it and the context is `zalloc`'d, so
/// the generic CBC/ECB paths fall through to `block`. Setting it explicitly here would be a
/// difference from the C body that happens to agree with the assembly.
///
/// # Safety
/// The hw contract; `ctx` is live; `key` is readable for sixteen bytes.
unsafe extern "C" fn cipher_hw_sm4_initkey(
    ctx: *mut ProvCipherCtx,
    key: *const c_uchar,
    _keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract.
    unsafe {
        let sctx = ctx.cast::<ProvSm4Ctx>();
        let ks: *mut crate::sm4::Sm4Key = ptr::addr_of_mut!((*sctx).ks);
        (*ctx).ks = ks.cast();

        if (*ctx).enc_int() != 0
            || ((*ctx).mode != EVP_CIPH_ECB_MODE && (*ctx).mode != EVP_CIPH_CBC_MODE)
        {
            crate::sm4::ossl_sm4_set_key(key, ks);
            (*ctx).block = Some(sm4_block_encrypt);
        } else {
            crate::sm4::ossl_sm4_set_key(key, ks);
            (*ctx).block = Some(sm4_block_decrypt);
        }
        1
    }
}

/// `IMPLEMENT_CIPHER_HW_COPYCTX(cipher_hw_sm4_copyctx, PROV_SM4_CTX)` — `cipher_sm4_hw.c:124`.
///
/// The macro copies the whole row-specific struct onto the destination's base. Unlike ChaCha20's hw
/// this one **is** installed, because `sm4_dupctx` calls it.
///
/// # Safety
/// The hw contract; both contexts are live and `dst`'s row fields are uninitialised.
unsafe extern "C" fn cipher_hw_sm4_copyctx(dst: *mut ProvCipherCtx, src: *const ProvCipherCtx) {
    // SAFETY: the caller's contract. `ptr::copy` is the defined equivalent of the authority's
    // `*dctx = *sctx`, including a self-copy.
    unsafe {
        core::ptr::copy(src.cast::<ProvSm4Ctx>(), dst.cast::<ProvSm4Ctx>(), 1);
    }
}

/// `static void sm4_freectx(void *vctx)` — `cipher_sm4.c:20-25`. Cleared before release, because the
/// context holds a key schedule.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvSm4Ctx>::from_raw(vctx.cast())) };
}

/// `static void *sm4_dupctx(void *ctx)` — `cipher_sm4.c:27-41`.
///
/// Note what it does **not** do: it does not check `vctx` for NULL, and it copies only the base plus
/// whatever `copyctx` writes — so the `ks` field arrives through the hw, not through the allocation.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn sm4_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        let in_ = vctx.cast::<ProvSm4Ctx>();
        if is_running() == 0 {
            return ptr::null_mut();
        }
        let ret = CRYPTO_malloc(core::mem::size_of::<ProvSm4Ctx>(), FILE_SM4, LINE);
        if ret.is_null() {
            return ptr::null_mut();
        }
        let hw = (*in_).base.hw;
        if let Some(copyctx) = (*hw).copyctx {
            copyctx(ret.cast(), vctx.cast());
        }
        ret
    }
}

/// `PROV_CIPHER_HW_sm4_mode(mode)` — `cipher_sm4_hw.c:127-137`, the five tables. The `select`
/// variant's `#define`s are empty in the generic case and are transcribed separately below.
static SM4_ECB_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_sm4_initkey,
    cipher: ossl_cipher_hw_generic_ecb,
    copyctx: Some(cipher_hw_sm4_copyctx),
};
static SM4_CBC_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_sm4_initkey,
    cipher: ossl_cipher_hw_generic_cbc,
    copyctx: Some(cipher_hw_sm4_copyctx),
};
static SM4_OFB128_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_sm4_initkey,
    cipher: ossl_cipher_hw_generic_ofb128,
    copyctx: Some(cipher_hw_sm4_copyctx),
};
static SM4_CFB128_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_sm4_initkey,
    cipher: ossl_cipher_hw_generic_cfb128,
    copyctx: Some(cipher_hw_sm4_copyctx),
};
static SM4_CTR_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_sm4_initkey,
    cipher: ossl_cipher_hw_generic_ctr,
    copyctx: Some(cipher_hw_sm4_copyctx),
};

/// `const PROV_CIPHER_HW *ossl_prov_cipher_hw_sm4_ecb(size_t keybits)` —
/// `cipher_sm4_hw.c:139-146`, and the four siblings.
///
/// **Transcribed and uncalled.** The authority's `IMPLEMENT_generic_cipher` reaches its hw through
/// these, and on the x86-64 path they answer `hw_x86_64_sm4_<mode>` when the CPU reports the SM4
/// extension. Since that assembly is declined, the C table is this transcription's answer and each
/// row installs it directly — so these five have no caller in the crate, and they exist because
/// `cipher_sm4.h` declares them and a reader should find every declared name.
///
/// `keybits` is ignored by all five: SM4's key is sixteen bytes and there is one of them.
#[allow(dead_code)] // no caller by construction: the rows install the C tables directly (D266)
fn ossl_prov_cipher_hw_sm4_ecb(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(SM4_ECB_HW)
}
/// See [`ossl_prov_cipher_hw_sm4_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_sm4_cbc(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(SM4_CBC_HW)
}
/// See [`ossl_prov_cipher_hw_sm4_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_sm4_ofb128(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(SM4_OFB128_HW)
}
/// See [`ossl_prov_cipher_hw_sm4_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_sm4_cfb128(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(SM4_CFB128_HW)
}
/// See [`ossl_prov_cipher_hw_sm4_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_sm4_ctr(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(SM4_CTR_HW)
}

// `IMPLEMENT_generic_cipher(sm4, SM4, <mode>, <MODE>, 0, 128, <blkbits>, <ivbits>, <typ>)` —
// `cipher_sm4.c:44-52`'s five invocations. The `0` is the mode-flags argument, which is
// `EVP_CIPH_FLAG_DEFAULT_ASN1`-zero here: SM4 has no `CUSTOM_IV` and no `AEAD` flag.
cipher_row!(
    sm4128ecb_newctx,
    sm4128ecb_get_params,
    SM4128ECB_FUNCTIONS,
    ProvSm4Ctx,
    SM4_ECB_HW,
    128,
    SM4_BLK_BITS,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    sm4_freectx,
    sm4_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_SM4
);
cipher_row!(
    sm4128cbc_newctx,
    sm4128cbc_get_params,
    SM4128CBC_FUNCTIONS,
    ProvSm4Ctx,
    SM4_CBC_HW,
    128,
    SM4_BLK_BITS,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    sm4_freectx,
    sm4_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_SM4
);
cipher_row!(
    sm4128ctr_newctx,
    sm4128ctr_get_params,
    SM4128CTR_FUNCTIONS,
    ProvSm4Ctx,
    SM4_CTR_HW,
    128,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    sm4_freectx,
    sm4_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_SM4
);
cipher_row!(
    sm4128ofb128_newctx,
    sm4128ofb128_get_params,
    SM4128OFB128_FUNCTIONS,
    ProvSm4Ctx,
    SM4_OFB128_HW,
    128,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    sm4_freectx,
    sm4_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_SM4
);
cipher_row!(
    sm4128cfb128_newctx,
    sm4128cfb128_get_params,
    SM4128CFB128_FUNCTIONS,
    ProvSm4Ctx,
    SM4_CFB128_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    sm4_freectx,
    sm4_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_SM4
);

// ---------------------------------------------------------------------------------------------
// `cipher_aria.c` and `cipher_aria_hw.c` — the twenty-one `ARIA-*` mode rows
// ---------------------------------------------------------------------------------------------
//
// The ARIA rows are `cipher_sm4.c`'s shape with three differences that all matter.
//
// **The hw uses the `chunked` wrappers, not the plain generic ones.** `cipher_aria_hw.c:35-44`'s
// `PROV_CIPHER_HW_aria_mode` macro spells `ossl_cipher_hw_chunked_##mode`, and `ciphercommon.h:241-243`
// `#define`s three of those onto the generic functions, so ECB, CTR and CFB1 install the generic
// function itself while CBC, OFB, CFB and CFB8 take a chunking wrapper. `cipher_sm4_hw.c` uses the
// generic functions directly, which is why SM4's rows did not need `ciphercommon_hw.c:126-193` to be
// transcribed and ARIA's do.
//
// **There is one schedule function, not two.** `cipher_hw_aria_initkey` stores
// `(block128_f)ossl_aria_encrypt` **unconditionally**, where `cipher_hw_sm4_initkey` selects between
// an encrypt and a decrypt function. That is not a simplification: `src/aria.rs` records that this
// authority has no `ossl_aria_decrypt` at all, and `ossl_aria_set_decrypt_key` builds a schedule
// that the forward function decrypts with. So the branch here chooses which *schedule* to build and
// nothing else.
//
// **The branch has an error arm, and it is this stratum's first ARIA raise.** `ret < 0` raises
// `PROV_R_KEY_SETUP_FAILED` at `cipher_aria_hw.c:25` and answers 0. Both schedule functions answer
// 0, not negative, on success, and `-1` when the key pointer is NULL or `bits` is not 128, 192 or
// 256 -- so the arm is negative-return-driven exactly as `cipher_aria_hw.c` writes it.
//
// The six `ARIA-*-GCM` and `ARIA-*-CCM` rows precede these twenty-one in `deflt_ciphers[]` and are
// their own unit: they come from `cipher_aria_gcm.c` and `cipher_aria_ccm.c`, whose hw is the
// shared GCM and CCM machinery rather than `cipher_aria_hw.c`.

/// `ARIA_BLOCK_SIZE * 8` — the two block modes' `blkbits`. The five stream modes pass `8`, which is
/// `cipher_aria.c`'s one-byte block size for OFB, CFB, CFB1, CFB8 and CTR.
const ARIA_BLK_BITS: usize = crate::aria::ARIA_BLOCK_SIZE * 8;

/// The allocation-tracking `file` argument for this row's allocations. `cipher_aria.c` is a
/// **source-tree** file rather than a `.c.in` template, so its `__FILE__` carries the
/// `../../src/openssl-3.6.4/` prefix, as `cipher_sm4.c`'s and `cipher_chacha20.c`'s do.
const FILE_ARIA: *const c_char =
    c"../../src/openssl-3.6.4/providers/implementations/ciphers/cipher_aria.c".as_ptr();

/// `ossl_aria_encrypt` as the generic engine's `block128_f` — `cipher_aria_hw.c:29`'s cast, which is
/// unconditional and therefore serves both directions.
///
/// # Safety
/// As [`crate::aria::ossl_aria_encrypt`]; `key` is an `ARIA_KEY *`.
unsafe extern "C" fn aria_block_encrypt(
    in_: *const c_uchar,
    out: *mut c_uchar,
    key: *const c_void,
) {
    // SAFETY: the caller's contract.
    unsafe { crate::aria::ossl_aria_encrypt(in_, out, key.cast()) }
}

/// `struct prov_aria_ctx_st` — `cipher_aria.h:13-19`.
///
/// The authority's `ks` is a union with `OSSL_UNION_ALIGN` whose live member is `ARIA_KEY`, which is
/// 276 bytes and four-aligned, so the union is 280. `ARIA_KEY` is the **last** member of the
/// context, so the union's four trailing bytes and the struct's own four trailing bytes of padding
/// coincide: `size_of` is 192 + 280 = 472 with either model, and the unit test binds that number
/// rather than the reasoning (D269).
#[repr(C)]
pub(crate) struct ProvAriaCtx {
    /// `PROV_CIPHER_CTX base; /* Must be first */`.
    pub base: ProvCipherCtx,
    /// `union { OSSL_UNION_ALIGN; ARIA_KEY ks; } ks`.
    pub ks: crate::aria::AriaKey,
}

/// `static int cipher_hw_aria_initkey(PROV_CIPHER_CTX *dat, const unsigned char *key,
/// size_t keylen)` — `cipher_aria_hw.c:13-31`.
///
/// **The condition chooses the schedule; the block function is the same either way.** An
/// encrypting context always builds the encrypt schedule, and a decrypting one builds the decrypt
/// schedule for ECB and CBC and the encrypt schedule for the five stream modes -- because those
/// modes only ever run the block function forwards over a counter or a feedback register.
///
/// # Safety
/// The hw contract; `dat` is a live `ProvAriaCtx`; `key` is readable for `keylen` bytes.
unsafe extern "C" fn cipher_hw_aria_initkey(
    dat: *mut ProvCipherCtx,
    key: *const c_uchar,
    keylen: usize,
) -> c_int {
    // SAFETY: the caller's contract; `dat` is a `PROV_ARIA_CTX`.
    unsafe {
        let adat = dat.cast::<ProvAriaCtx>();
        let ks: *mut crate::aria::AriaKey = ptr::addr_of_mut!((*adat).ks);
        let mode = (*dat).mode;
        let ret =
            if (*dat).enc_int() != 0 || (mode != EVP_CIPH_ECB_MODE && mode != EVP_CIPH_CBC_MODE) {
                crate::aria::ossl_aria_set_encrypt_key(key, (keylen * 8) as c_int, ks)
            } else {
                crate::aria::ossl_aria_set_decrypt_key(key, (keylen * 8) as c_int, ks)
            };
        if ret < 0 {
            return fail_at(&err_sites::PROV_CIPHER_ARIA_HW_25);
        }
        (*dat).ks = ks.cast();
        (*dat).block = Some(aria_block_encrypt);
        1
    }
}

/// `IMPLEMENT_CIPHER_HW_COPYCTX(cipher_hw_aria_copyctx, PROV_ARIA_CTX)` — `cipher_aria_hw.c:33`.
///
/// # Safety
/// The hw contract; both contexts are live and `dst`'s row fields are uninitialised.
unsafe extern "C" fn cipher_hw_aria_copyctx(dst: *mut ProvCipherCtx, src: *const ProvCipherCtx) {
    // SAFETY: the caller's contract. `ptr::copy` is the defined equivalent of the authority's
    // `*dctx = *sctx`, including a self-copy.
    unsafe {
        ptr::copy(src.cast::<ProvAriaCtx>(), dst.cast::<ProvAriaCtx>(), 1);
    }
}

/// `static void aria_freectx(void *vctx)` — `cipher_aria.c:20-25`. Cleared before release, as
/// `sm4_freectx` is, because the context holds a key schedule.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aria_freectx(vctx: *mut c_void) {
    // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` is its release.
    unsafe { drop(OwnedCtx::<ProvAriaCtx>::from_raw(vctx.cast())) };
}

/// `static void *aria_dupctx(void *ctx)` — `cipher_aria.c:27-41`. No NULL check on `vctx`, and the
/// row fields arrive through `hw->copyctx` rather than through the allocation.
///
/// # Safety
/// The dispatch contract.
unsafe extern "C" fn aria_dupctx(vctx: *mut c_void) -> *mut c_void {
    // SAFETY: the caller's contract.
    unsafe {
        let in_ = vctx.cast::<ProvAriaCtx>();
        if is_running() == 0 {
            return ptr::null_mut();
        }
        let ret = CRYPTO_malloc(core::mem::size_of::<ProvAriaCtx>(), FILE_ARIA, LINE);
        if ret.is_null() {
            return ptr::null_mut();
        }
        let hw = (*in_).base.hw;
        if let Some(copyctx) = (*hw).copyctx {
            copyctx(ret.cast(), vctx.cast());
        }
        ret
    }
}

/// `PROV_CIPHER_HW_aria_mode(mode)` — `cipher_aria_hw.c:46-52`, the seven tables. **The three modes
/// whose `chunked` spelling is a `#define` onto the generic function install that function here**,
/// which is what `ciphercommon.h:241-243` says and what the authority's preprocessed text contains.
static ARIA_ECB_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aria_initkey,
    cipher: ossl_cipher_hw_generic_ecb,
    copyctx: Some(cipher_hw_aria_copyctx),
};
static ARIA_CBC_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aria_initkey,
    cipher: ossl_cipher_hw_chunked_cbc,
    copyctx: Some(cipher_hw_aria_copyctx),
};
static ARIA_OFB128_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aria_initkey,
    cipher: ossl_cipher_hw_chunked_ofb128,
    copyctx: Some(cipher_hw_aria_copyctx),
};
static ARIA_CFB128_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aria_initkey,
    cipher: ossl_cipher_hw_chunked_cfb128,
    copyctx: Some(cipher_hw_aria_copyctx),
};
static ARIA_CFB1_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aria_initkey,
    cipher: ossl_cipher_hw_generic_cfb1,
    copyctx: Some(cipher_hw_aria_copyctx),
};
static ARIA_CFB8_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aria_initkey,
    cipher: ossl_cipher_hw_chunked_cfb8,
    copyctx: Some(cipher_hw_aria_copyctx),
};
static ARIA_CTR_HW: ProvCipherHw = ProvCipherHw {
    init: cipher_hw_aria_initkey,
    cipher: ossl_cipher_hw_generic_ctr,
    copyctx: Some(cipher_hw_aria_copyctx),
};

/// `const PROV_CIPHER_HW *ossl_prov_cipher_hw_aria_<mode>(size_t keybits)` —
/// `cipher_aria_hw.c:41-52`, and the six siblings. `cipher_aria.h:21-22` also `#define`s
/// `ossl_prov_cipher_hw_aria_ofb` onto `_ofb128` and `_cfb` onto `_cfb128`.
///
/// **Transcribed and uncalled**, for `ossl_prov_cipher_hw_sm4_*`'s reason: the authority's
/// `IMPLEMENT_generic_cipher` reaches its hw through these, and each row installs the C table
/// directly here, so a reader of `cipher_aria.h` still finds every name it declares.
#[allow(dead_code)] // no caller by construction: the rows install the C tables directly
fn ossl_prov_cipher_hw_aria_ecb(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(ARIA_ECB_HW)
}
/// See [`ossl_prov_cipher_hw_aria_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_aria_cbc(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(ARIA_CBC_HW)
}
/// See [`ossl_prov_cipher_hw_aria_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_aria_ofb128(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(ARIA_OFB128_HW)
}
/// See [`ossl_prov_cipher_hw_aria_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_aria_cfb128(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(ARIA_CFB128_HW)
}
/// See [`ossl_prov_cipher_hw_aria_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_aria_cfb1(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(ARIA_CFB1_HW)
}
/// See [`ossl_prov_cipher_hw_aria_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_aria_cfb8(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(ARIA_CFB8_HW)
}
/// See [`ossl_prov_cipher_hw_aria_ecb`].
#[allow(dead_code)] // as above
fn ossl_prov_cipher_hw_aria_ctr(_keybits: usize) -> *const ProvCipherHw {
    ptr::addr_of!(ARIA_CTR_HW)
}

// `IMPLEMENT_generic_cipher(aria, ARIA, <mode>, <MODE>, 0, <kbits>, <blkbits>, <ivbits>, <typ>)` —
// `cipher_aria.c:37-73`'s twenty-one invocations. The `0` is the mode-flags argument: ARIA has
// neither `CUSTOM_IV` nor an AEAD flag. ECB's `ivbits` is `0` and CBC's is `128`; every stream mode
// is `8`/`128`, the one-byte block size that tells an alignment-reasoning caller it is a stream.
cipher_row!(
    aria256ecb_newctx,
    aria256ecb_get_params,
    ARIA256ECB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_ECB_HW,
    256,
    ARIA_BLK_BITS,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria192ecb_newctx,
    aria192ecb_get_params,
    ARIA192ECB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_ECB_HW,
    192,
    ARIA_BLK_BITS,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria128ecb_newctx,
    aria128ecb_get_params,
    ARIA128ECB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_ECB_HW,
    128,
    ARIA_BLK_BITS,
    0,
    EVP_CIPH_ECB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria256cbc_newctx,
    aria256cbc_get_params,
    ARIA256CBC_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CBC_HW,
    256,
    ARIA_BLK_BITS,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria192cbc_newctx,
    aria192cbc_get_params,
    ARIA192CBC_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CBC_HW,
    192,
    ARIA_BLK_BITS,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria128cbc_newctx,
    aria128cbc_get_params,
    ARIA128CBC_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CBC_HW,
    128,
    ARIA_BLK_BITS,
    128,
    EVP_CIPH_CBC_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_block_update,
    ossl_cipher_generic_block_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria256ofb128_newctx,
    aria256ofb128_get_params,
    ARIA256OFB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_OFB128_HW,
    256,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria192ofb128_newctx,
    aria192ofb128_get_params,
    ARIA192OFB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_OFB128_HW,
    192,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria128ofb128_newctx,
    aria128ofb128_get_params,
    ARIA128OFB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_OFB128_HW,
    128,
    8,
    128,
    EVP_CIPH_OFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria256cfb128_newctx,
    aria256cfb128_get_params,
    ARIA256CFB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB128_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria192cfb128_newctx,
    aria192cfb128_get_params,
    ARIA192CFB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB128_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria128cfb128_newctx,
    aria128cfb128_get_params,
    ARIA128CFB_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB128_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria256cfb1_newctx,
    aria256cfb1_get_params,
    ARIA256CFB1_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB1_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria192cfb1_newctx,
    aria192cfb1_get_params,
    ARIA192CFB1_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB1_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria128cfb1_newctx,
    aria128cfb1_get_params,
    ARIA128CFB1_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB1_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria256cfb8_newctx,
    aria256cfb8_get_params,
    ARIA256CFB8_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB8_HW,
    256,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria192cfb8_newctx,
    aria192cfb8_get_params,
    ARIA192CFB8_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB8_HW,
    192,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria128cfb8_newctx,
    aria128cfb8_get_params,
    ARIA128CFB8_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CFB8_HW,
    128,
    8,
    128,
    EVP_CIPH_CFB_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria256ctr_newctx,
    aria256ctr_get_params,
    ARIA256CTR_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CTR_HW,
    256,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria192ctr_newctx,
    aria192ctr_get_params,
    ARIA192CTR_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CTR_HW,
    192,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);
cipher_row!(
    aria128ctr_newctx,
    aria128ctr_get_params,
    ARIA128CTR_FUNCTIONS,
    ProvAriaCtx,
    ARIA_CTR_HW,
    128,
    8,
    128,
    EVP_CIPH_CTR_MODE,
    0,
    aria_freectx,
    aria_dupctx,
    ossl_cipher_generic_stream_update,
    ossl_cipher_generic_stream_final,
    ossl_cipher_generic_get_params,
    ossl_cipher_generic_get_ctx_params,
    ossl_cipher_generic_set_ctx_params,
    ossl_cipher_generic_gettable_ctx_params,
    ossl_cipher_generic_settable_ctx_params,
    FILE_ARIA
);

// =============================================================================================
// 16.1 slice 2 — `providers/legacyprov.c`'s `legacy_ciphers[]` rows
// =============================================================================================
//
// The 32 legacy cipher rows are thin instantiations of the generic cipher engine above over the
// crate's own primitives, exactly as `providers/implementations/ciphers/cipher_cast5.c` and its
// siblings are instantiations of `ciphercommon.c.in`'s macros. Each family transcribes its
// authority `*_hw.c` key-schedule hook and mode bodies; the crate reaches the same bytes the
// authority does because the mode bodies call the same primitive entry points.
//
// **The 64-bit block ciphers cannot use `ossl_cipher_hw_generic_*`.** `CRYPTO_cbc128_encrypt`
// and its siblings are hardcoded to 128-bit blocks (`crypto/modes/cbc128.c`), so CAST5, Blowfish,
// IDEA, SEED, RC2, DES and DESX each carry their own CBC/ECB/OFB/CFB bodies, which is what the
// authority's `IMPLEMENT_CIPHER_HW_*` macros expand to. SEED's block is 128-bit but the authority
// still reaches `SEED_cbc_encrypt` et al. rather than the generic helpers, so its own bodies are
// transcribed too.
//
// **`RC5` is absent by profile.** `OPENSSL_NO_RC5` compiles the authority's four `legacy_ciphers[]`
// RC5 rows out (module header), so they are not among the 32 and no row is written here.
//
// **One recorded divergence: the two `*_skey` dispatch slots.** The authority's `IMPLEMENT_des_cipher`,
// `IMPLEMENT_cipher` (RC2/RC4) and `IMPLEMENT_tdes_cipher` tables omit the
// `ENCRYPT_SKEY_INIT`/`DECRYPT_SKEY_INIT` slots, while the generic `IMPLEMENT_generic_cipher` and
// `IMPLEMENT_var_keylen_cipher` tables carry them. Every table here publishes the generic engine's
// two skey arms. This matches how the default provider's 3DES rows already land in this crate: the
// `cipher_row!` macro has always emitted the two slots for them (see `DEFLT_CIPHERS`). A caller
// that drives a skey through a DES/DESX/RC2/RC4/RC4-HMAC row therefore reaches
// `ossl_cipher_generic_skey_*` where the authority would answer `NULL`; no court in this stratum
// drives such a path.
//
// **DES's `RANDOM_KEY` get-ctx arm is not transcribed**, for the reason `ossl_tdes_get_ctx_params`
// already records for the 3DES rows (its body is `RAND_priv_bytes_ex`); the `gettable` list still
// advertises it, exactly as the authority's does.

pub(crate) mod legacy {
    use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void};
    use core::ptr;

    use super::*;
    use crate::asn1::a_type::{d2i_ASN1_TYPE, i2d_ASN1_TYPE, ASN1_TYPE_free, ASN1_TYPE_new};
    use crate::asn1::evp_asn1::{ASN1_TYPE_get_int_octetstring, ASN1_TYPE_set_int_octetstring};
    use crate::blowfish::{
        BF_cbc_encrypt, BF_cfb64_encrypt, BF_ecb_encrypt, BF_ofb64_encrypt, BF_set_key, BfKey,
    };
    use crate::cast::{
        CAST_cbc_encrypt, CAST_cfb64_encrypt, CAST_ecb_encrypt, CAST_ofb64_encrypt, CAST_set_key,
        CastKey,
    };
    use crate::des::{
        DES_cfb64_encrypt, DES_cfb_encrypt, DES_ecb_encrypt, DES_ncbc_encrypt, DES_ofb64_encrypt,
        DES_set_key_unchecked, DES_xcbc_encrypt, DesKeySchedule,
    };
    use crate::digest::md5::{MD5_Final, MD5_Init, MD5_Update, Md5Ctx};
    use crate::idea::{
        IDEA_cbc_encrypt, IDEA_cfb64_encrypt, IDEA_ecb_encrypt, IDEA_ofb64_encrypt,
        IDEA_set_decrypt_key, IDEA_set_encrypt_key, IdeaKeySchedule,
    };
    use crate::params::{
        OSSL_PARAM_get_size_t, OSSL_PARAM_get_uint, OSSL_PARAM_locate, OSSL_PARAM_locate_const,
        OSSL_PARAM_set_size_t,
    };
    use crate::rc2::{
        RC2_cbc_encrypt, RC2_cfb64_encrypt, RC2_ecb_encrypt, RC2_ofb64_encrypt, RC2_set_key, Rc2Key,
    };
    use crate::rc4::{RC4_set_key, Rc4Key, RC4};
    use crate::seed::{
        SEED_cbc_encrypt, SEED_cfb128_encrypt, SEED_ecb_encrypt, SEED_ofb128_encrypt, SEED_set_key,
        SeedKeySchedule,
    };

    /// `OSSL_CIPHER_PARAM_RC2_KEYBITS` — `include/openssl/core_names.h:206`.
    const OSSL_CIPHER_PARAM_RC2_KEYBITS: *const c_char = c"keybits".as_ptr();
    /// `OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS` — `include/openssl/core_names.h:187`.
    const OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS: *const c_char = c"algorithm-id-params".as_ptr();
    /// `OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS_OLD` — `core_names.h:188`.
    const OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS_OLD: *const c_char = c"alg_id_param".as_ptr();

    /// `MD5_DIGEST_LENGTH` — `include/openssl/md5.h`.
    const MD5_DIGEST_LENGTH: usize = 16;
    /// `NO_PAYLOAD_LENGTH` — `cipher_rc4_hmac_md5_hw.c:20`: `(size_t)-1`.
    const NO_PAYLOAD_LENGTH: usize = usize::MAX;

    /// `FILE_CAST5` — the invoking unit's own `__FILE__`.
    const FILE_CAST5: *const c_char = c"providers/implementations/ciphers/cipher_cast5.c".as_ptr();
    /// `FILE_BLOWFISH`.
    const FILE_BLOWFISH: *const c_char =
        c"providers/implementations/ciphers/cipher_blowfish.c".as_ptr();
    /// `FILE_IDEA`.
    const FILE_IDEA: *const c_char = c"providers/implementations/ciphers/cipher_idea.c".as_ptr();
    /// `FILE_SEED`.
    const FILE_SEED: *const c_char = c"providers/implementations/ciphers/cipher_seed.c".as_ptr();
    /// `FILE_RC2`.
    const FILE_RC2: *const c_char = c"providers/implementations/ciphers/cipher_rc2.c".as_ptr();
    /// `FILE_RC4`.
    const FILE_RC4: *const c_char = c"providers/implementations/ciphers/cipher_rc4.c".as_ptr();
    /// `FILE_RC4_HMAC_MD5`.
    const FILE_RC4_HMAC_MD5: *const c_char =
        c"providers/implementations/ciphers/cipher_rc4_hmac_md5.c".as_ptr();
    /// `FILE_DES`.
    const FILE_DES: *const c_char = c"providers/implementations/ciphers/cipher_des.c".as_ptr();

    // -----------------------------------------------------------------------------------------
    // The shared dispatch machinery
    // -----------------------------------------------------------------------------------------

    /// The generic row's `newctx`/`get_params` pair, `IMPLEMENT_generic_cipher_genfn`.
    macro_rules! legacy_newctx {
        ($newctx:ident, $getparams:ident, $ctx:ty, $hw:path, $kbits:expr, $blkbits:expr,
         $ivbits:expr, $mode:expr, $flags:expr, $file:expr) => {
            unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
                if is_running() == 0 {
                    return ptr::null_mut();
                }
                // The context block, allocated through the crate's allocator seam and owned by
                // `ctx` until it is handed to the caller below.
                let Some(ctx) = OwnedCtx::<$ctx>::new() else {
                    return ptr::null_mut();
                };
                // SAFETY: `ctx` is a fresh zeroed context of this row's type.
                unsafe {
                    ossl_cipher_generic_initkey(
                        ctx.as_ptr().cast(),
                        $kbits,
                        $blkbits,
                        $ivbits,
                        $mode,
                        $flags,
                        ptr::addr_of!($hw).cast::<ProvCipherHw>(),
                        provctx,
                    );
                }
                ctx.into_raw().cast()
            }

            unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
                // SAFETY: the dispatch contract.
                unsafe {
                    ossl_cipher_generic_get_params(params, $mode, $flags, $kbits, $blkbits, $ivbits)
                }
            }
        };
    }

    /// The dispatch table `IMPLEMENT_*_cipher_func` publishes, with the engine's own `cipher`
    /// slot and both skey arms.
    macro_rules! legacy_table {
        ($newctx:path, $getparams:path, $table:ident, $freectx:path, $dupctx:path, $einit:path,
         $dinit:path, $update:path, $final:path, $getctx:path, $setctx:path, $gettable:path,
         $settable:path) => {
            pub(crate) static $table: &[OsslDispatch] = &[
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_NEWCTX,
                    function: $newctx as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_FREECTX,
                    function: $freectx as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_DUPCTX,
                    function: $dupctx as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_ENCRYPT_INIT,
                    function: $einit as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_DECRYPT_INIT,
                    function: $dinit as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_UPDATE,
                    function: $update as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_FINAL,
                    function: $final as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_CIPHER,
                    function: ossl_cipher_generic_cipher as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_GET_PARAMS,
                    function: $getparams as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_GET_CTX_PARAMS,
                    function: $getctx as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_SET_CTX_PARAMS,
                    function: $setctx as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_GETTABLE_PARAMS,
                    function: ossl_cipher_generic_gettable_params as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
                    function: $gettable as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
                    function: $settable as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_ENCRYPT_SKEY_INIT,
                    function: ossl_cipher_generic_skey_einit as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_FUNC_CIPHER_DECRYPT_SKEY_INIT,
                    function: ossl_cipher_generic_skey_dinit as *mut c_void,
                },
                OsslDispatch {
                    function_id: OSSL_DISPATCH_END,
                    function: ptr::null_mut(),
                },
            ];
        };
    }

    /// `ossl_cipher_var_keylen_settable_ctx_params` — `ciphercommon.c.in:163-166`.
    static VAR_KEYLEN_SETTABLE_CTX_PARAMS: [OsslParam; 7] = [
        param_uint(OSSL_CIPHER_PARAM_PADDING),
        param_uint(OSSL_CIPHER_PARAM_NUM),
        param_uint(OSSL_CIPHER_PARAM_USE_BITS),
        param_uint(OSSL_CIPHER_PARAM_TLS_VERSION),
        param_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE),
        param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
        END,
    ];

    /// `ossl_cipher_var_keylen_settable_ctx_params`.
    ///
    /// # Notes
    /// The dispatch contract.
    extern "C" fn var_keylen_settable_ctx_params(
        _cctx: *mut c_void,
        _provctx: *mut c_void,
    ) -> *const OsslParam {
        VAR_KEYLEN_SETTABLE_CTX_PARAMS.as_ptr()
    }

    /// `int ossl_cipher_var_keylen_set_ctx_params(...)` — `ciphercommon.c.in:168-191`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn var_keylen_set_ctx_params(
        vctx: *mut c_void,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if vctx.is_null() || ossl_cipher_common_set_ctx_params(vctx.cast(), params) == 0 {
                return 0;
            }
            let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
            if !p.is_null() {
                let mut keylen: usize = 0;
                if OSSL_PARAM_get_size_t(p, &mut keylen) == 0 {
                    return 0;
                }
                let ctx = vctx.cast::<ProvCipherCtx>();
                if (*ctx).keylen != keylen {
                    (*ctx).keylen = keylen;
                    bits_set(ctx, CTX_KEY_SET, false);
                }
            }
            1
        }
    }

    // =========================================================================================
    // CAST5 — `cipher_cast5.c` / `cipher_cast5_hw.c`
    // =========================================================================================

    /// `PROV_CAST_CTX` — `cipher_cast.h:13-19`.
    #[repr(C)]
    pub(crate) struct ProvCastCtx {
        /// `PROV_CIPHER_CTX base`.
        pub base: ProvCipherCtx,
        /// `union { OSSL_UNION_ALIGN; CAST_KEY ks; } ks`.
        pub ks: CastKey,
    }

    /// `cipher_hw_cast5_initkey` — `cipher_cast5_hw.c:18-25`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract.
    unsafe extern "C" fn cipher_hw_cast5_initkey(
        ctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `ctx` is a `PROV_CAST_CTX`.
        unsafe {
            let bctx = ctx.cast::<ProvCastCtx>();
            CAST_set_key(ptr::addr_of_mut!((*bctx).ks), keylen as c_int, key);
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CBC(cbc, cast5, ..., CAST_cbc)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_cast5_cbc_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvCastCtx>()).ks);
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                CAST_cbc_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                CAST_cbc_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_ECB(ecb, cast5, ..., CAST_ecb)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_cast5_ecb_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let bl = (*ctx).blocksize;
            let key = ptr::addr_of!((*ctx.cast::<ProvCastCtx>()).ks);
            if len < bl {
                return 1;
            }
            let mut i = 0usize;
            let end = len - bl;
            while i <= end {
                CAST_ecb_encrypt(in_.add(i), out.add(i), key, (*ctx).enc_int());
                i += bl;
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_OFB(ofb64, cast5, ..., CAST_ofb64)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_cast5_ofb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvCastCtx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                CAST_ofb64_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                CAST_ofb64_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                );
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CFB(cfb64, cast5, ..., CAST_cfb64)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_cast5_cfb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvCastCtx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut chunk = MAXCHUNK;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            if l < chunk {
                chunk = l;
            }
            while l > 0 && l >= chunk {
                CAST_cfb64_encrypt(
                    pin,
                    pout,
                    chunk as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                    (*ctx).enc_int(),
                );
                l -= chunk;
                pin = pin.add(chunk);
                pout = pout.add(chunk);
                if l < chunk {
                    chunk = l;
                }
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    static CAST5_CBC_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_cast5_initkey,
        cipher: cipher_hw_cast5_cbc_cipher,
        copyctx: None,
    };
    static CAST5_ECB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_cast5_initkey,
        cipher: cipher_hw_cast5_ecb_cipher,
        copyctx: None,
    };
    static CAST5_OFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_cast5_initkey,
        cipher: cipher_hw_cast5_ofb64_cipher,
        copyctx: None,
    };
    static CAST5_CFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_cast5_initkey,
        cipher: cipher_hw_cast5_cfb64_cipher,
        copyctx: None,
    };

    /// `cast5_freectx` — `cipher_cast5.c:28-34`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn cast5_freectx(vctx: *mut c_void) {
        // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` releases it.
        unsafe { drop(OwnedCtx::<ProvCastCtx>::from_raw(vctx.cast())) };
    }

    /// `cast5_dupctx` — `cipher_cast5.c:36-50`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn cast5_dupctx(ctx: *mut c_void) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            let ret = CRYPTO_malloc(core::mem::size_of::<ProvCastCtx>(), FILE_CAST5, LINE);
            if !ret.is_null() {
                ptr::copy_nonoverlapping(ctx.cast::<ProvCastCtx>(), ret.cast::<ProvCastCtx>(), 1);
            }
            ret
        }
    }

    legacy_newctx!(
        cast5_ecb_newctx,
        cast5_ecb_get_params,
        ProvCastCtx,
        CAST5_ECB_HW,
        128,
        64,
        0,
        EVP_CIPH_ECB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_CAST5
    );
    legacy_table!(
        cast5_ecb_newctx,
        cast5_ecb_get_params,
        CAST5_ECB_FUNCTIONS,
        cast5_freectx,
        cast5_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        cast5_cbc_newctx,
        cast5_cbc_get_params,
        ProvCastCtx,
        CAST5_CBC_HW,
        128,
        64,
        64,
        EVP_CIPH_CBC_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_CAST5
    );
    legacy_table!(
        cast5_cbc_newctx,
        cast5_cbc_get_params,
        CAST5_CBC_FUNCTIONS,
        cast5_freectx,
        cast5_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        cast5_ofb64_newctx,
        cast5_ofb64_get_params,
        ProvCastCtx,
        CAST5_OFB_HW,
        128,
        8,
        64,
        EVP_CIPH_OFB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_CAST5
    );
    legacy_table!(
        cast5_ofb64_newctx,
        cast5_ofb64_get_params,
        CAST5_OFB_FUNCTIONS,
        cast5_freectx,
        cast5_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        cast5_cfb64_newctx,
        cast5_cfb64_get_params,
        ProvCastCtx,
        CAST5_CFB_HW,
        128,
        8,
        64,
        EVP_CIPH_CFB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_CAST5
    );
    legacy_table!(
        cast5_cfb64_newctx,
        cast5_cfb64_get_params,
        CAST5_CFB_FUNCTIONS,
        cast5_freectx,
        cast5_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    // =========================================================================================
    // Blowfish — `cipher_blowfish.c` / `cipher_blowfish_hw.c`
    // =========================================================================================

    /// `PROV_BLOWFISH_CTX` — `cipher_blowfish.h:13-19`.
    #[repr(C)]
    pub(crate) struct ProvBlowfishCtx {
        /// `PROV_CIPHER_CTX base`.
        pub base: ProvCipherCtx,
        /// `union { OSSL_UNION_ALIGN; BF_KEY ks; } ks`.
        pub ks: BfKey,
    }

    /// `cipher_hw_blowfish_initkey` — `cipher_blowfish_hw.c:18-25`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract.
    unsafe extern "C" fn cipher_hw_blowfish_initkey(
        ctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `ctx` is a `PROV_BLOWFISH_CTX`.
        unsafe {
            let bctx = ctx.cast::<ProvBlowfishCtx>();
            BF_set_key(ptr::addr_of_mut!((*bctx).ks), keylen as c_int, key);
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CBC(cbc, blowfish, ..., BF_cbc)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_blowfish_cbc_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvBlowfishCtx>()).ks);
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                BF_cbc_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                BF_cbc_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_ECB(ecb, blowfish, ..., BF_ecb)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_blowfish_ecb_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let bl = (*ctx).blocksize;
            let key = ptr::addr_of!((*ctx.cast::<ProvBlowfishCtx>()).ks);
            if len < bl {
                return 1;
            }
            let mut i = 0usize;
            let end = len - bl;
            while i <= end {
                BF_ecb_encrypt(in_.add(i), out.add(i), key, (*ctx).enc_int());
                i += bl;
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_OFB(ofb64, blowfish, ..., BF_ofb64)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_blowfish_ofb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvBlowfishCtx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                BF_ofb64_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                BF_ofb64_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                );
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CFB(cfb64, blowfish, ..., BF_cfb64)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_blowfish_cfb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvBlowfishCtx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut chunk = MAXCHUNK;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            if l < chunk {
                chunk = l;
            }
            while l > 0 && l >= chunk {
                BF_cfb64_encrypt(
                    pin,
                    pout,
                    chunk as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                    (*ctx).enc_int(),
                );
                l -= chunk;
                pin = pin.add(chunk);
                pout = pout.add(chunk);
                if l < chunk {
                    chunk = l;
                }
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    static BF_CBC_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_blowfish_initkey,
        cipher: cipher_hw_blowfish_cbc_cipher,
        copyctx: None,
    };
    static BF_ECB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_blowfish_initkey,
        cipher: cipher_hw_blowfish_ecb_cipher,
        copyctx: None,
    };
    static BF_OFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_blowfish_initkey,
        cipher: cipher_hw_blowfish_ofb64_cipher,
        copyctx: None,
    };
    static BF_CFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_blowfish_initkey,
        cipher: cipher_hw_blowfish_cfb64_cipher,
        copyctx: None,
    };

    /// `blowfish_freectx` — `cipher_blowfish.c:27-33`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn blowfish_freectx(vctx: *mut c_void) {
        // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` releases it.
        unsafe { drop(OwnedCtx::<ProvBlowfishCtx>::from_raw(vctx.cast())) };
    }

    /// `blowfish_dupctx` — `cipher_blowfish.c:35-49`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn blowfish_dupctx(ctx: *mut c_void) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            let ret = CRYPTO_malloc(core::mem::size_of::<ProvBlowfishCtx>(), FILE_BLOWFISH, LINE);
            if !ret.is_null() {
                ptr::copy_nonoverlapping(
                    ctx.cast::<ProvBlowfishCtx>(),
                    ret.cast::<ProvBlowfishCtx>(),
                    1,
                );
            }
            ret
        }
    }

    legacy_newctx!(
        bf_ecb_newctx,
        bf_ecb_get_params,
        ProvBlowfishCtx,
        BF_ECB_HW,
        128,
        64,
        0,
        EVP_CIPH_ECB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_BLOWFISH
    );
    legacy_table!(
        bf_ecb_newctx,
        bf_ecb_get_params,
        BF_ECB_FUNCTIONS,
        blowfish_freectx,
        blowfish_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        bf_cbc_newctx,
        bf_cbc_get_params,
        ProvBlowfishCtx,
        BF_CBC_HW,
        128,
        64,
        64,
        EVP_CIPH_CBC_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_BLOWFISH
    );
    legacy_table!(
        bf_cbc_newctx,
        bf_cbc_get_params,
        BF_CBC_FUNCTIONS,
        blowfish_freectx,
        blowfish_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        bf_ofb64_newctx,
        bf_ofb64_get_params,
        ProvBlowfishCtx,
        BF_OFB_HW,
        128,
        8,
        64,
        EVP_CIPH_OFB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_BLOWFISH
    );
    legacy_table!(
        bf_ofb64_newctx,
        bf_ofb64_get_params,
        BF_OFB_FUNCTIONS,
        blowfish_freectx,
        blowfish_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        bf_cfb64_newctx,
        bf_cfb64_get_params,
        ProvBlowfishCtx,
        BF_CFB_HW,
        128,
        8,
        64,
        EVP_CIPH_CFB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_BLOWFISH
    );
    legacy_table!(
        bf_cfb64_newctx,
        bf_cfb64_get_params,
        BF_CFB_FUNCTIONS,
        blowfish_freectx,
        blowfish_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    // =========================================================================================
    // IDEA — `cipher_idea.c` / `cipher_idea_hw.c`
    // =========================================================================================

    /// `PROV_IDEA_CTX` — `cipher_idea.h:13-19`.
    #[repr(C)]
    pub(crate) struct ProvIdeaCtx {
        /// `PROV_CIPHER_CTX base`.
        pub base: ProvCipherCtx,
        /// `union { OSSL_UNION_ALIGN; IDEA_KEY_SCHEDULE ks; } ks`.
        pub ks: IdeaKeySchedule,
    }

    /// `cipher_hw_idea_initkey` — `cipher_idea_hw.c:19-37`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract.
    unsafe extern "C" fn cipher_hw_idea_initkey(
        ctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `ctx` is a `PROV_IDEA_CTX`.
        unsafe {
            let _ = keylen;
            let ictx = ctx.cast::<ProvIdeaCtx>();
            let ks = ptr::addr_of_mut!((*ictx).ks);
            if (*ctx).enc_int() != 0
                || (*ctx).mode == EVP_CIPH_OFB_MODE
                || (*ctx).mode == EVP_CIPH_CFB_MODE
            {
                IDEA_set_encrypt_key(key, ks);
            } else {
                let mut tmp = core::mem::MaybeUninit::<IdeaKeySchedule>::uninit();
                IDEA_set_encrypt_key(key, tmp.as_mut_ptr());
                IDEA_set_decrypt_key(tmp.as_mut_ptr(), ks);
                OPENSSL_cleanse(
                    tmp.as_mut_ptr().cast(),
                    core::mem::size_of::<IdeaKeySchedule>(),
                );
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CBC(cbc, idea, ..., IDEA_cbc)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_idea_cbc_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvIdeaCtx>()).ks);
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                IDEA_cbc_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                IDEA_cbc_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_ECB(ecb, idea, ..., IDEA2_ecb)` — the `enc` argument is dropped.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_idea_ecb_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let bl = (*ctx).blocksize;
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvIdeaCtx>()).ks);
            if len < bl {
                return 1;
            }
            let mut i = 0usize;
            let end = len - bl;
            while i <= end {
                IDEA_ecb_encrypt(in_.add(i), out.add(i), key);
                i += bl;
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_OFB(ofb64, idea, ..., IDEA_ofb64)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_idea_ofb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvIdeaCtx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                IDEA_ofb64_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                IDEA_ofb64_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                );
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CFB(cfb64, idea, ..., IDEA_cfb64)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_idea_cfb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvIdeaCtx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut chunk = MAXCHUNK;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            if l < chunk {
                chunk = l;
            }
            while l > 0 && l >= chunk {
                IDEA_cfb64_encrypt(
                    pin,
                    pout,
                    chunk as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                    (*ctx).enc_int(),
                );
                l -= chunk;
                pin = pin.add(chunk);
                pout = pout.add(chunk);
                if l < chunk {
                    chunk = l;
                }
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    static IDEA_CBC_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_idea_initkey,
        cipher: cipher_hw_idea_cbc_cipher,
        copyctx: None,
    };
    static IDEA_ECB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_idea_initkey,
        cipher: cipher_hw_idea_ecb_cipher,
        copyctx: None,
    };
    static IDEA_OFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_idea_initkey,
        cipher: cipher_hw_idea_ofb64_cipher,
        copyctx: None,
    };
    static IDEA_CFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_idea_initkey,
        cipher: cipher_hw_idea_cfb64_cipher,
        copyctx: None,
    };

    /// `idea_freectx` — `cipher_idea.c:26-32`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn idea_freectx(vctx: *mut c_void) {
        // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` releases it.
        unsafe { drop(OwnedCtx::<ProvIdeaCtx>::from_raw(vctx.cast())) };
    }

    /// `idea_dupctx` — `cipher_idea.c:34-48`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn idea_dupctx(ctx: *mut c_void) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            let ret = CRYPTO_malloc(core::mem::size_of::<ProvIdeaCtx>(), FILE_IDEA, LINE);
            if !ret.is_null() {
                ptr::copy_nonoverlapping(ctx.cast::<ProvIdeaCtx>(), ret.cast::<ProvIdeaCtx>(), 1);
            }
            ret
        }
    }

    legacy_newctx!(
        idea_ecb_newctx,
        idea_ecb_get_params,
        ProvIdeaCtx,
        IDEA_ECB_HW,
        128,
        64,
        0,
        EVP_CIPH_ECB_MODE,
        0,
        FILE_IDEA
    );
    legacy_table!(
        idea_ecb_newctx,
        idea_ecb_get_params,
        IDEA_ECB_FUNCTIONS,
        idea_freectx,
        idea_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        idea_cbc_newctx,
        idea_cbc_get_params,
        ProvIdeaCtx,
        IDEA_CBC_HW,
        128,
        64,
        64,
        EVP_CIPH_CBC_MODE,
        0,
        FILE_IDEA
    );
    legacy_table!(
        idea_cbc_newctx,
        idea_cbc_get_params,
        IDEA_CBC_FUNCTIONS,
        idea_freectx,
        idea_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        idea_ofb64_newctx,
        idea_ofb64_get_params,
        ProvIdeaCtx,
        IDEA_OFB_HW,
        128,
        8,
        64,
        EVP_CIPH_OFB_MODE,
        0,
        FILE_IDEA
    );
    legacy_table!(
        idea_ofb64_newctx,
        idea_ofb64_get_params,
        IDEA_OFB_FUNCTIONS,
        idea_freectx,
        idea_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        idea_cfb64_newctx,
        idea_cfb64_get_params,
        ProvIdeaCtx,
        IDEA_CFB_HW,
        128,
        8,
        64,
        EVP_CIPH_CFB_MODE,
        0,
        FILE_IDEA
    );
    legacy_table!(
        idea_cfb64_newctx,
        idea_cfb64_get_params,
        IDEA_CFB_FUNCTIONS,
        idea_freectx,
        idea_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    // =========================================================================================
    // SEED — `cipher_seed.c` / `cipher_seed_hw.c`
    // =========================================================================================

    /// `PROV_SEED_CTX` — `cipher_seed.h:13-19`.
    #[repr(C)]
    pub(crate) struct ProvSeedCtx {
        /// `PROV_CIPHER_CTX base`.
        pub base: ProvCipherCtx,
        /// `union { OSSL_UNION_ALIGN; SEED_KEY_SCHEDULE ks; } ks`.
        pub ks: SeedKeySchedule,
    }

    /// `cipher_hw_seed_initkey` — `cipher_seed_hw.c:18-25`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract.
    unsafe extern "C" fn cipher_hw_seed_initkey(
        ctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `ctx` is a `PROV_SEED_CTX`.
        unsafe {
            let _ = keylen;
            let sctx = ctx.cast::<ProvSeedCtx>();
            SEED_set_key(key, ptr::addr_of_mut!((*sctx).ks));
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CBC(cbc, seed, ..., SEED_cbc)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_seed_cbc_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvSeedCtx>()).ks);
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                SEED_cbc_encrypt(
                    pin,
                    pout,
                    MAXCHUNK,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                SEED_cbc_encrypt(pin, pout, l, key, (*ctx).iv.as_mut_ptr(), (*ctx).enc_int());
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_ECB(ecb, seed, ..., SEED_ecb)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_seed_ecb_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let bl = (*ctx).blocksize;
            let key = ptr::addr_of!((*ctx.cast::<ProvSeedCtx>()).ks);
            if len < bl {
                return 1;
            }
            let mut i = 0usize;
            let end = len - bl;
            while i <= end {
                SEED_ecb_encrypt(in_.add(i), out.add(i), key, (*ctx).enc_int());
                i += bl;
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_OFB(ofb128, seed, ..., SEED_ofb128)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_seed_ofb128_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvSeedCtx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                SEED_ofb128_encrypt(pin, pout, MAXCHUNK, key, (*ctx).iv.as_mut_ptr(), &mut num);
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                SEED_ofb128_encrypt(pin, pout, l, key, (*ctx).iv.as_mut_ptr(), &mut num);
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CFB(cfb128, seed, ..., SEED_cfb128)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_seed_cfb128_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of!((*ctx.cast::<ProvSeedCtx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut chunk = MAXCHUNK;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            if l < chunk {
                chunk = l;
            }
            while l > 0 && l >= chunk {
                SEED_cfb128_encrypt(
                    pin,
                    pout,
                    chunk,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                    (*ctx).enc_int(),
                );
                l -= chunk;
                pin = pin.add(chunk);
                pout = pout.add(chunk);
                if l < chunk {
                    chunk = l;
                }
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    static SEED_CBC_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_seed_initkey,
        cipher: cipher_hw_seed_cbc_cipher,
        copyctx: None,
    };
    static SEED_ECB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_seed_initkey,
        cipher: cipher_hw_seed_ecb_cipher,
        copyctx: None,
    };
    static SEED_OFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_seed_initkey,
        cipher: cipher_hw_seed_ofb128_cipher,
        copyctx: None,
    };
    static SEED_CFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_seed_initkey,
        cipher: cipher_hw_seed_cfb128_cipher,
        copyctx: None,
    };

    /// `seed_freectx` — `cipher_seed.c:25-31`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn seed_freectx(vctx: *mut c_void) {
        // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` releases it.
        unsafe { drop(OwnedCtx::<ProvSeedCtx>::from_raw(vctx.cast())) };
    }

    /// `seed_dupctx` — `cipher_seed.c:33-47`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn seed_dupctx(ctx: *mut c_void) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            let ret = CRYPTO_malloc(core::mem::size_of::<ProvSeedCtx>(), FILE_SEED, LINE);
            if !ret.is_null() {
                ptr::copy_nonoverlapping(ctx.cast::<ProvSeedCtx>(), ret.cast::<ProvSeedCtx>(), 1);
            }
            ret
        }
    }

    legacy_newctx!(
        seed_ecb_newctx,
        seed_ecb_get_params,
        ProvSeedCtx,
        SEED_ECB_HW,
        128,
        128,
        0,
        EVP_CIPH_ECB_MODE,
        0,
        FILE_SEED
    );
    legacy_table!(
        seed_ecb_newctx,
        seed_ecb_get_params,
        SEED_ECB_FUNCTIONS,
        seed_freectx,
        seed_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        seed_cbc_newctx,
        seed_cbc_get_params,
        ProvSeedCtx,
        SEED_CBC_HW,
        128,
        128,
        128,
        EVP_CIPH_CBC_MODE,
        0,
        FILE_SEED
    );
    legacy_table!(
        seed_cbc_newctx,
        seed_cbc_get_params,
        SEED_CBC_FUNCTIONS,
        seed_freectx,
        seed_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        seed_ofb128_newctx,
        seed_ofb128_get_params,
        ProvSeedCtx,
        SEED_OFB_HW,
        128,
        8,
        128,
        EVP_CIPH_OFB_MODE,
        0,
        FILE_SEED
    );
    legacy_table!(
        seed_ofb128_newctx,
        seed_ofb128_get_params,
        SEED_OFB_FUNCTIONS,
        seed_freectx,
        seed_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        seed_cfb128_newctx,
        seed_cfb128_get_params,
        ProvSeedCtx,
        SEED_CFB_HW,
        128,
        8,
        128,
        EVP_CIPH_CFB_MODE,
        0,
        FILE_SEED
    );
    legacy_table!(
        seed_cfb128_newctx,
        seed_cfb128_get_params,
        SEED_CFB_FUNCTIONS,
        seed_freectx,
        seed_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    // =========================================================================================
    // RC2 — `cipher_rc2.c` / `cipher_rc2_hw.c`
    // =========================================================================================

    /// `PROV_RC2_CTX` — `cipher_rc2.h:13-20`.
    #[repr(C)]
    pub(crate) struct ProvRc2Ctx {
        /// `PROV_CIPHER_CTX base`.
        pub base: ProvCipherCtx,
        /// `union { OSSL_UNION_ALIGN; RC2_KEY ks; } ks`.
        pub ks: Rc2Key,
        /// `size_t key_bits`.
        pub key_bits: usize,
    }

    /// `cipher_hw_rc2_initkey` — `cipher_rc2_hw.c:18-26`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract.
    unsafe extern "C" fn cipher_hw_rc2_initkey(
        ctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        _keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `ctx` is a `PROV_RC2_CTX`.
        unsafe {
            let rctx = ctx.cast::<ProvRc2Ctx>();
            RC2_set_key(
                ptr::addr_of_mut!((*rctx).ks),
                (*ctx).keylen as c_int,
                key,
                (*rctx).key_bits as c_int,
            );
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CBC(cbc, rc2, ..., RC2_cbc)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_rc2_cbc_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvRc2Ctx>()).ks);
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                RC2_cbc_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                RC2_cbc_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    (*ctx).enc_int(),
                );
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_ECB(ecb, rc2, ..., RC2_ecb)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_rc2_ecb_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let bl = (*ctx).blocksize;
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvRc2Ctx>()).ks);
            if len < bl {
                return 1;
            }
            let mut i = 0usize;
            let end = len - bl;
            while i <= end {
                RC2_ecb_encrypt(in_.add(i), out.add(i), key, (*ctx).enc_int());
                i += bl;
            }
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_OFB(ofb64, rc2, ..., RC2_ofb64)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_rc2_ofb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvRc2Ctx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                RC2_ofb64_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                RC2_ofb64_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                );
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    /// `IMPLEMENT_CIPHER_HW_CFB(cfb64, rc2, ..., RC2_cfb64)`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_rc2_cfb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvRc2Ctx>()).ks);
            let mut num = (*ctx).num as c_int;
            let mut chunk = MAXCHUNK;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            if l < chunk {
                chunk = l;
            }
            while l > 0 && l >= chunk {
                RC2_cfb64_encrypt(
                    pin,
                    pout,
                    chunk as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr(),
                    &mut num,
                    (*ctx).enc_int(),
                );
                l -= chunk;
                pin = pin.add(chunk);
                pout = pout.add(chunk);
                if l < chunk {
                    chunk = l;
                }
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    static RC2_CBC_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_rc2_initkey,
        cipher: cipher_hw_rc2_cbc_cipher,
        copyctx: None,
    };
    static RC2_ECB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_rc2_initkey,
        cipher: cipher_hw_rc2_ecb_cipher,
        copyctx: None,
    };
    static RC2_OFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_rc2_initkey,
        cipher: cipher_hw_rc2_ofb64_cipher,
        copyctx: None,
    };
    static RC2_CFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_rc2_initkey,
        cipher: cipher_hw_rc2_cfb64_cipher,
        copyctx: None,
    };

    /// `RC2_40_MAGIC`/`RC2_64_MAGIC`/`RC2_128_MAGIC` — `cipher_rc2.c:23-25`.
    const RC2_40_MAGIC: c_int = 0xa0;
    const RC2_64_MAGIC: c_int = 0x78;
    const RC2_128_MAGIC: c_int = 0x3a;

    /// `rc2_keybits_to_magic` — `cipher_rc2.c:60-72`.
    fn rc2_keybits_to_magic(keybits: c_int) -> c_int {
        match keybits {
            128 => RC2_128_MAGIC,
            64 => RC2_64_MAGIC,
            40 => RC2_40_MAGIC,
            _ => 0,
        }
    }

    /// `rc2_magic_to_keybits` — `cipher_rc2.c:74-86`.
    fn rc2_magic_to_keybits(magic: c_int) -> c_int {
        match magic {
            RC2_128_MAGIC => 128,
            RC2_64_MAGIC => 64,
            RC2_40_MAGIC => 40,
            _ => 0,
        }
    }

    /// `rc2_freectx` — `cipher_rc2.c:36-42`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc2_freectx(vctx: *mut c_void) {
        // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` releases it.
        unsafe { drop(OwnedCtx::<ProvRc2Ctx>::from_raw(vctx.cast())) };
    }

    /// `rc2_dupctx` — `cipher_rc2.c:44-58`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc2_dupctx(ctx: *mut c_void) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            let ret = CRYPTO_malloc(core::mem::size_of::<ProvRc2Ctx>(), FILE_RC2, LINE);
            if !ret.is_null() {
                ptr::copy_nonoverlapping(ctx.cast::<ProvRc2Ctx>(), ret.cast::<ProvRc2Ctx>(), 1);
            }
            ret
        }
    }

    /// `rc2_get_ctx_params` — `cipher_rc2.c:106-172`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc2_get_ctx_params(vctx: *mut c_void, params: *mut OsslParam) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_cipher_generic_get_ctx_params(vctx, params) == 0 {
                return 0;
            }
            let ctx = vctx.cast::<ProvRc2Ctx>();
            let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_RC2_KEYBITS);
            if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).key_bits) == 0 {
                return 0;
            }
            let p1 = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
            let p2 = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS_OLD);
            if !p1.is_null() || !p2.is_null() {
                let mut d1 = if p1.is_null() {
                    ptr::null_mut()
                } else {
                    (*p1).data.cast::<c_uchar>()
                };
                let mut d2 = if p2.is_null() {
                    ptr::null_mut()
                } else {
                    (*p2).data.cast::<c_uchar>()
                };
                let dd1: *mut *mut c_uchar = if d1.is_null() {
                    ptr::null_mut()
                } else {
                    &mut d1
                };
                let dd2: *mut *mut c_uchar = if d2.is_null() {
                    ptr::null_mut()
                } else {
                    &mut d2
                };
                if (!p1.is_null() && (*p1).data_type != OSSL_PARAM_OCTET_STRING)
                    || (!p2.is_null() && (*p2).data_type != OSSL_PARAM_OCTET_STRING)
                {
                    return 0;
                }
                let type_ = ASN1_TYPE_new();
                if type_.is_null() {
                    return 0;
                }
                let num = rc2_keybits_to_magic((*ctx).key_bits as c_int) as c_long;
                if ASN1_TYPE_set_int_octetstring(
                    type_,
                    num,
                    (*ctx).base.iv.as_mut_ptr(),
                    (*ctx).base.ivlen as c_int,
                ) == 0
                {
                    ASN1_TYPE_free(type_);
                    return 0;
                }
                let mut i = i2d_ASN1_TYPE(type_, dd1);
                if !p1.is_null() && i >= 0 {
                    (*p1).return_size = i as usize;
                }
                if d1 != d2 {
                    i = i2d_ASN1_TYPE(type_, dd2);
                }
                if !p2.is_null() && i >= 0 {
                    (*p2).return_size = i as usize;
                }
                ASN1_TYPE_free(type_);
                if i < 0 {
                    return 0;
                }
            }
            1
        }
    }

    /// `rc2_set_ctx_params` — `cipher_rc2.c:174-221`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc2_set_ctx_params(vctx: *mut c_void, params: *const OsslParam) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_param_is_empty(params) {
                return 1;
            }
            if var_keylen_set_ctx_params(vctx, params) == 0 {
                return 0;
            }
            let ctx = vctx.cast::<ProvRc2Ctx>();
            let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_RC2_KEYBITS);
            if !p.is_null() && OSSL_PARAM_get_size_t(p, ptr::addr_of_mut!((*ctx).key_bits)) == 0 {
                return 0;
            }
            let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
            if !p.is_null() {
                let mut iv = [0u8; 16];
                let mut num: c_long = 0;
                let mut d = (*p).data.cast::<c_uchar>() as *const c_uchar;
                let mut ret = 1;
                if (*p).data_type != OSSL_PARAM_OCTET_STRING || (*ctx).base.ivlen > 16 {
                    return 0;
                }
                let type_ = d2i_ASN1_TYPE(ptr::null_mut(), &mut d, (*p).data_size as c_long);
                if type_.is_null()
                    || ASN1_TYPE_get_int_octetstring(
                        type_,
                        &mut num,
                        iv.as_mut_ptr(),
                        (*ctx).base.ivlen as c_int,
                    ) != (*ctx).base.ivlen as c_int
                    || ossl_cipher_generic_initiv(
                        ptr::addr_of_mut!((*ctx).base),
                        iv.as_ptr(),
                        (*ctx).base.ivlen,
                    ) == 0
                {
                    ASN1_TYPE_free(type_);
                    ret = 0;
                } else {
                    let kb = rc2_magic_to_keybits(num as c_int);
                    if kb == 0 {
                        ASN1_TYPE_free(type_);
                        ret = 0;
                    } else {
                        (*ctx).key_bits = kb as usize;
                        ASN1_TYPE_free(type_);
                    }
                }
                if ret == 0 {
                    return 0;
                }
                (*ctx).base.keylen = (*ctx).key_bits / 8;
            }
            1
        }
    }

    /// `rc2_gettable_ctx_params` — `cipher_rc2.c:223-226`.
    static RC2_GETTABLE_CTX_PARAMS: [OsslParam; 9] = [
        param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
        param_size_t(OSSL_CIPHER_PARAM_IVLEN),
        param_uint(OSSL_CIPHER_PARAM_PADDING),
        param_uint(OSSL_CIPHER_PARAM_NUM),
        param_octet_string(OSSL_CIPHER_PARAM_IV),
        param_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV),
        param_size_t(OSSL_CIPHER_PARAM_RC2_KEYBITS),
        param_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS),
        END,
    ];

    /// `rc2_gettable_ctx_params`.
    ///
    /// # Notes
    /// The dispatch contract.
    extern "C" fn rc2_gettable_ctx_params(
        _cctx: *mut c_void,
        _provctx: *mut c_void,
    ) -> *const OsslParam {
        RC2_GETTABLE_CTX_PARAMS.as_ptr()
    }

    /// `rc2_settable_ctx_params` — `cipher_rc2.c:228-232`.
    static RC2_SETTABLE_CTX_PARAMS: [OsslParam; 6] = [
        param_uint(OSSL_CIPHER_PARAM_PADDING),
        param_uint(OSSL_CIPHER_PARAM_NUM),
        param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
        param_size_t(OSSL_CIPHER_PARAM_RC2_KEYBITS),
        param_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS),
        END,
    ];

    /// `rc2_settable_ctx_params`.
    ///
    /// # Notes
    /// The dispatch contract.
    extern "C" fn rc2_settable_ctx_params(
        _cctx: *mut c_void,
        _provctx: *mut c_void,
    ) -> *const OsslParam {
        RC2_SETTABLE_CTX_PARAMS.as_ptr()
    }

    /// `rc2_einit` — `cipher_rc2.c:88-95`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc2_einit(
        ctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_cipher_generic_einit(ctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
                return 0;
            }
            rc2_set_ctx_params(ctx, params)
        }
    }

    /// `rc2_dinit` — `cipher_rc2.c:97-104`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc2_dinit(
        ctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_cipher_generic_dinit(ctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
                return 0;
            }
            rc2_set_ctx_params(ctx, params)
        }
    }

    /// The RC2 `newctx` carries the row's `key_bits` after `ossl_cipher_generic_initkey`.
    macro_rules! legacy_newctx_rc2 {
        ($newctx:ident, $getparams:ident, $hw:path, $kbits:expr, $blkbits:expr, $ivbits:expr,
         $mode:expr, $flags:expr) => {
            unsafe extern "C" fn $newctx(provctx: *mut c_void) -> *mut c_void {
                if is_running() == 0 {
                    return ptr::null_mut();
                }
                // The context block, allocated through the crate's allocator seam and owned by
                // `ctx` until it is handed to the caller below.
                let Some(ctx) = OwnedCtx::<ProvRc2Ctx>::new() else {
                    return ptr::null_mut();
                };
                // SAFETY: a fresh zeroed `PROV_RC2_CTX`.
                unsafe {
                    ossl_cipher_generic_initkey(
                        ctx.as_ptr().cast(),
                        $kbits,
                        $blkbits,
                        $ivbits,
                        $mode,
                        $flags,
                        ptr::addr_of!($hw).cast::<ProvCipherHw>(),
                        provctx,
                    );
                    (*ctx.as_ptr()).key_bits = $kbits;
                }
                ctx.into_raw().cast()
            }

            unsafe extern "C" fn $getparams(params: *mut OsslParam) -> c_int {
                // SAFETY: the dispatch contract.
                unsafe {
                    ossl_cipher_generic_get_params(params, $mode, $flags, $kbits, $blkbits, $ivbits)
                }
            }
        };
    }

    legacy_newctx_rc2!(
        rc2_ecb_newctx,
        rc2_ecb_get_params,
        RC2_ECB_HW,
        128,
        64,
        0,
        EVP_CIPH_ECB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH
    );
    legacy_table!(
        rc2_ecb_newctx,
        rc2_ecb_get_params,
        RC2_ECB_FUNCTIONS,
        rc2_freectx,
        rc2_dupctx,
        rc2_einit,
        rc2_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        rc2_get_ctx_params,
        rc2_set_ctx_params,
        rc2_gettable_ctx_params,
        rc2_settable_ctx_params
    );

    legacy_newctx_rc2!(
        rc2_cbc_newctx,
        rc2_cbc_get_params,
        RC2_CBC_HW,
        128,
        64,
        64,
        EVP_CIPH_CBC_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH
    );
    legacy_table!(
        rc2_cbc_newctx,
        rc2_cbc_get_params,
        RC2_CBC_FUNCTIONS,
        rc2_freectx,
        rc2_dupctx,
        rc2_einit,
        rc2_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        rc2_get_ctx_params,
        rc2_set_ctx_params,
        rc2_gettable_ctx_params,
        rc2_settable_ctx_params
    );

    legacy_newctx_rc2!(
        rc2_40cbc_newctx,
        rc2_40cbc_get_params,
        RC2_CBC_HW,
        40,
        64,
        64,
        EVP_CIPH_CBC_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH
    );
    legacy_table!(
        rc2_40cbc_newctx,
        rc2_40cbc_get_params,
        RC2_40CBC_FUNCTIONS,
        rc2_freectx,
        rc2_dupctx,
        rc2_einit,
        rc2_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        rc2_get_ctx_params,
        rc2_set_ctx_params,
        rc2_gettable_ctx_params,
        rc2_settable_ctx_params
    );

    legacy_newctx_rc2!(
        rc2_64cbc_newctx,
        rc2_64cbc_get_params,
        RC2_CBC_HW,
        64,
        64,
        64,
        EVP_CIPH_CBC_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH
    );
    legacy_table!(
        rc2_64cbc_newctx,
        rc2_64cbc_get_params,
        RC2_64CBC_FUNCTIONS,
        rc2_freectx,
        rc2_dupctx,
        rc2_einit,
        rc2_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        rc2_get_ctx_params,
        rc2_set_ctx_params,
        rc2_gettable_ctx_params,
        rc2_settable_ctx_params
    );

    legacy_newctx_rc2!(
        rc2_ofb128_newctx,
        rc2_ofb128_get_params,
        RC2_OFB_HW,
        128,
        8,
        64,
        EVP_CIPH_OFB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH
    );
    legacy_table!(
        rc2_ofb128_newctx,
        rc2_ofb128_get_params,
        RC2_OFB_FUNCTIONS,
        rc2_freectx,
        rc2_dupctx,
        rc2_einit,
        rc2_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        rc2_get_ctx_params,
        rc2_set_ctx_params,
        rc2_gettable_ctx_params,
        rc2_settable_ctx_params
    );

    legacy_newctx_rc2!(
        rc2_cfb128_newctx,
        rc2_cfb128_get_params,
        RC2_CFB_HW,
        128,
        8,
        64,
        EVP_CIPH_CFB_MODE,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH
    );
    legacy_table!(
        rc2_cfb128_newctx,
        rc2_cfb128_get_params,
        RC2_CFB_FUNCTIONS,
        rc2_freectx,
        rc2_dupctx,
        rc2_einit,
        rc2_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        rc2_get_ctx_params,
        rc2_set_ctx_params,
        rc2_gettable_ctx_params,
        rc2_settable_ctx_params
    );

    // =========================================================================================
    // RC4 — `cipher_rc4.c` / `cipher_rc4_hw.c`
    // =========================================================================================

    /// `PROV_RC4_CTX` — `cipher_rc4.h:13-19`.
    #[repr(C)]
    pub(crate) struct ProvRc4Ctx {
        /// `PROV_CIPHER_CTX base`.
        pub base: ProvCipherCtx,
        /// `union { OSSL_UNION_ALIGN; RC4_KEY ks; } ks`.
        pub ks: Rc4Key,
    }

    /// `cipher_hw_rc4_initkey` — `cipher_rc4_hw.c:18-25`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract.
    unsafe extern "C" fn cipher_hw_rc4_initkey(
        ctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `ctx` is a `PROV_RC4_CTX`.
        unsafe {
            let rctx = ctx.cast::<ProvRc4Ctx>();
            RC4_set_key(ptr::addr_of_mut!((*rctx).ks), keylen as c_int, key);
            1
        }
    }

    /// `cipher_hw_rc4_cipher` — `cipher_rc4_hw.c:27-34`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_rc4_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            RC4(
                ptr::addr_of_mut!((*ctx.cast::<ProvRc4Ctx>()).ks),
                len,
                in_,
                out,
            );
            1
        }
    }

    static RC4_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_rc4_initkey,
        cipher: cipher_hw_rc4_cipher,
        copyctx: None,
    };

    /// `rc4_freectx` — `cipher_rc4.c:29-35`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_freectx(vctx: *mut c_void) {
        // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` releases it.
        unsafe { drop(OwnedCtx::<ProvRc4Ctx>::from_raw(vctx.cast())) };
    }

    /// `rc4_dupctx` — `cipher_rc4.c:37-51`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_dupctx(ctx: *mut c_void) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            let ret = CRYPTO_malloc(core::mem::size_of::<ProvRc4Ctx>(), FILE_RC4, LINE);
            if !ret.is_null() {
                ptr::copy_nonoverlapping(ctx.cast::<ProvRc4Ctx>(), ret.cast::<ProvRc4Ctx>(), 1);
            }
            ret
        }
    }

    /// `rc4_einit` — `cipher_rc4.c:53-60`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_einit(
        ctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_cipher_generic_einit(ctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
                return 0;
            }
            var_keylen_set_ctx_params(ctx, params)
        }
    }

    /// `rc4_dinit` — `cipher_rc4.c:62-69`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_dinit(
        ctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_cipher_generic_dinit(ctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
                return 0;
            }
            var_keylen_set_ctx_params(ctx, params)
        }
    }

    legacy_newctx!(
        rc4_40_newctx,
        rc4_40_get_params,
        ProvRc4Ctx,
        RC4_HW,
        40,
        8,
        0,
        0,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_RC4
    );
    legacy_table!(
        rc4_40_newctx,
        rc4_40_get_params,
        RC4_40_FUNCTIONS,
        rc4_freectx,
        rc4_dupctx,
        rc4_einit,
        rc4_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    legacy_newctx!(
        rc4_128_newctx,
        rc4_128_get_params,
        ProvRc4Ctx,
        RC4_HW,
        128,
        8,
        0,
        0,
        PROV_CIPHER_FLAG_VARIABLE_LENGTH,
        FILE_RC4
    );
    legacy_table!(
        rc4_128_newctx,
        rc4_128_get_params,
        RC4_128_FUNCTIONS,
        rc4_freectx,
        rc4_dupctx,
        rc4_einit,
        rc4_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_cipher_generic_get_ctx_params,
        var_keylen_set_ctx_params,
        ossl_cipher_generic_gettable_ctx_params,
        var_keylen_settable_ctx_params
    );

    // =========================================================================================
    // DES — `cipher_des.c` / `cipher_des_hw.c`
    // =========================================================================================

    /// `void (*cbc)(const void *, void *, size_t, const DES_key_schedule *, unsigned char *)` —
    /// `cipher_des.h:21-24`. Never set on this portable profile.
    type DesCbcF = unsafe extern "C" fn(
        *const c_void,
        *mut c_void,
        usize,
        *const DesKeySchedule,
        *mut c_uchar,
    );

    /// `PROV_DES_CTX` — `cipher_des.h:15-26`.
    #[repr(C)]
    pub(crate) struct ProvDesCtx {
        /// `PROV_CIPHER_CTX base`.
        pub base: ProvCipherCtx,
        /// `union { OSSL_UNION_ALIGN; DES_key_schedule ks; } dks`.
        pub dks: DesKeySchedule,
        /// `union { void (*cbc)(...); } dstream`.
        pub dstream_cbc: Option<DesCbcF>,
    }

    /// `cipher_hw_des_initkey` — `cipher_des_hw.c:19-38`, portable arm.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract.
    unsafe extern "C" fn cipher_hw_des_initkey(
        ctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        _keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `ctx` is a `PROV_DES_CTX`.
        unsafe {
            let dctx = ctx.cast::<ProvDesCtx>();
            (*dctx).dstream_cbc = None;
            DES_set_key_unchecked(key as *mut [u8; 8], ptr::addr_of_mut!((*dctx).dks));
            1
        }
    }

    /// `cipher_hw_des_copyctx` — `cipher_des_hw.c:40-48`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::copyctx` contract.
    unsafe extern "C" fn cipher_hw_des_copyctx(dst: *mut ProvCipherCtx, src: *const ProvCipherCtx) {
        // SAFETY: both are `PROV_DES_CTX`; `ptr::copy` is the defined equivalent of the
        // authority's `*dctx = *sctx`, including a self-copy.
        unsafe {
            ptr::copy(src.cast::<ProvDesCtx>(), dst.cast::<ProvDesCtx>(), 1);
            (*dst.cast::<ProvDesCtx>()).base.ks =
                ptr::addr_of!((*dst.cast::<ProvDesCtx>()).dks).cast();
        }
    }

    /// `cipher_hw_des_ecb_cipher` — `cipher_des_hw.c:50-62`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_des_ecb_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let bl = (*ctx).blocksize;
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvDesCtx>()).dks);
            if len < bl {
                return 1;
            }
            let mut i = 0usize;
            let end = len - bl;
            while i <= end {
                DES_ecb_encrypt(
                    in_.add(i) as *mut [u8; 8],
                    out.add(i) as *mut [u8; 8],
                    key,
                    (*ctx).enc_int(),
                );
                i += bl;
            }
            1
        }
    }

    /// `cipher_hw_des_cbc_cipher` — `cipher_des_hw.c:64-86`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_des_cbc_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let dctx = ctx.cast::<ProvDesCtx>();
            let key = ptr::addr_of_mut!((*dctx).dks);
            if let Some(cbc) = (*dctx).dstream_cbc {
                cbc(in_.cast(), out.cast(), len, key, (*ctx).iv.as_mut_ptr());
                return 1;
            }
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                DES_ncbc_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    (*ctx).enc_int(),
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                DES_ncbc_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    (*ctx).enc_int(),
                );
            }
            1
        }
    }

    /// `cipher_hw_des_ofb64_cipher` — `cipher_des_hw.c:88-105`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_des_ofb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvDesCtx>()).dks);
            let mut num = (*ctx).num as c_int;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                DES_ofb64_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    &mut num,
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                DES_ofb64_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    &mut num,
                );
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    /// `cipher_hw_des_cfb64_cipher` — `cipher_des_hw.c:107-127`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_des_cfb64_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvDesCtx>()).dks);
            let mut num = (*ctx).num as c_int;
            let mut chunk = MAXCHUNK;
            let mut l = len;
            let mut pin = in_;
            let mut pout = out;
            if l < chunk {
                chunk = l;
            }
            while l > 0 && l >= chunk {
                DES_cfb64_encrypt(
                    pin,
                    pout,
                    chunk as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    &mut num,
                    (*ctx).enc_int(),
                );
                l -= chunk;
                pin = pin.add(chunk);
                pout = pout.add(chunk);
                if l < chunk {
                    chunk = l;
                }
            }
            (*ctx).num = num as c_uint;
            1
        }
    }

    /// `cipher_hw_des_cfb1_cipher` — `cipher_des_hw.c:133-158`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_des_cfb1_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        inl: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvDesCtx>()).dks);
            let mut chunk = MAXCHUNK / 8;
            let mut inl = inl;
            let mut pin = in_;
            let mut pout = out;
            let mut c = [0u8; 1];
            let mut d = [0u8; 1];
            if inl < chunk {
                chunk = inl;
            }
            while inl != 0 && inl >= chunk {
                let mut n = 0usize;
                while n < chunk * 8 {
                    c[0] = if pin.add(n / 8).read() & (1u8 << (7 - n % 8)) != 0 {
                        0x80
                    } else {
                        0
                    };
                    DES_cfb_encrypt(
                        c.as_ptr(),
                        d.as_mut_ptr(),
                        1,
                        1,
                        key,
                        (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                        (*ctx).enc_int(),
                    );
                    let cur = pout.add(n / 8).read();
                    pout.add(n / 8)
                        .write((cur & !(0x80u8 >> (n % 8))) | ((d[0] & 0x80) >> (n % 8)));
                    n += 1;
                }
                inl -= chunk;
                pin = pin.add(chunk);
                pout = pout.add(chunk);
                if inl < chunk {
                    chunk = inl;
                }
            }
            1
        }
    }

    /// `cipher_hw_des_cfb8_cipher` — `cipher_des_hw.c:160-176`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_des_cfb8_cipher(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        inl: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let key = ptr::addr_of_mut!((*ctx.cast::<ProvDesCtx>()).dks);
            let mut inl = inl;
            let mut pin = in_;
            let mut pout = out;
            while inl >= MAXCHUNK {
                DES_cfb_encrypt(
                    pin,
                    pout,
                    8,
                    MAXCHUNK as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    (*ctx).enc_int(),
                );
                inl -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if inl > 0 {
                DES_cfb_encrypt(
                    pin,
                    pout,
                    8,
                    inl as c_long,
                    key,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    (*ctx).enc_int(),
                );
            }
            1
        }
    }

    static DES_CBC_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_des_initkey,
        cipher: cipher_hw_des_cbc_cipher,
        copyctx: Some(cipher_hw_des_copyctx),
    };
    static DES_ECB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_des_initkey,
        cipher: cipher_hw_des_ecb_cipher,
        copyctx: Some(cipher_hw_des_copyctx),
    };
    static DES_OFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_des_initkey,
        cipher: cipher_hw_des_ofb64_cipher,
        copyctx: Some(cipher_hw_des_copyctx),
    };
    static DES_CFB_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_des_initkey,
        cipher: cipher_hw_des_cfb64_cipher,
        copyctx: Some(cipher_hw_des_copyctx),
    };
    static DES_CFB1_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_des_initkey,
        cipher: cipher_hw_des_cfb1_cipher,
        copyctx: Some(cipher_hw_des_copyctx),
    };
    static DES_CFB8_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_des_initkey,
        cipher: cipher_hw_des_cfb8_cipher,
        copyctx: Some(cipher_hw_des_copyctx),
    };

    /// `des_freectx` — `cipher_des.c:63-69`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn des_freectx(vctx: *mut c_void) {
        // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` releases it.
        unsafe { drop(OwnedCtx::<ProvDesCtx>::from_raw(vctx.cast())) };
    }

    /// `des_dupctx` — `cipher_des.c:47-61`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn des_dupctx(ctx: *mut c_void) -> *mut c_void {
        // SAFETY: the caller's contract.
        unsafe {
            if is_running() == 0 {
                return ptr::null_mut();
            }
            // The copy, allocated through the crate's allocator seam; the one unreachable NULL
            // arm releases it through the owner's `Drop` (the authority's plain `CRYPTO_free`).
            let Some(ret) = OwnedRaw::<ProvDesCtx>::adopt(
                CRYPTO_malloc(core::mem::size_of::<ProvDesCtx>(), FILE_DES, LINE).cast(),
            ) else {
                return ptr::null_mut();
            };
            let in_ = ctx.cast::<ProvDesCtx>();
            let copy = match (*(*in_).base.hw).copyctx {
                Some(f) => f,
                // The authority calls through this pointer unconditionally; every DES hw static
                // publishes one, so this arm is unreachable for a correct transcription.
                None => return ptr::null_mut(),
            };
            copy(
                ret.as_ptr().cast::<ProvCipherCtx>(),
                ctx.cast::<ProvCipherCtx>(),
            );
            ret.into_raw().cast()
        }
    }

    /// `des_init` — `cipher_des.c:71-102`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe fn des_init(
        vctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
        enc: c_int,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let ctx = vctx.cast::<ProvCipherCtx>();
            if is_running() == 0 {
                return 0;
            }
            (*ctx).num = 0;
            (*ctx).bufsz = 0;
            bits_set(ctx, CTX_ENC, enc != 0);
            if !iv.is_null() {
                if ossl_cipher_generic_initiv(ctx, iv, ivlen) == 0 {
                    return 0;
                }
            } else if bits(ctx) & CTX_IV_SET != 0 {
                ptr::copy_nonoverlapping((*ctx).oiv.as_ptr(), (*ctx).iv.as_mut_ptr(), (*ctx).ivlen);
            }
            if !key.is_null() {
                if keylen != (*ctx).keylen {
                    return 0;
                }
                let hw = (*ctx).hw;
                if ((*hw).init)(ctx, key, keylen) == 0 {
                    return 0;
                }
                bits_set(ctx, CTX_KEY_SET, true);
            }
            ossl_cipher_generic_set_ctx_params(vctx, params)
        }
    }

    /// `des_einit` — `cipher_des.c:104-109`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn des_einit(
        vctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe { des_init(vctx, key, keylen, iv, ivlen, params, 1) }
    }

    /// `des_dinit` — `cipher_des.c:111-116`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn des_dinit(
        vctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe { des_init(vctx, key, keylen, iv, ivlen, params, 0) }
    }

    legacy_newctx!(
        des_ecb_newctx,
        des_ecb_get_params,
        ProvDesCtx,
        DES_ECB_HW,
        64,
        64,
        0,
        EVP_CIPH_ECB_MODE,
        PROV_CIPHER_FLAG_RAND_KEY,
        FILE_DES
    );
    legacy_table!(
        des_ecb_newctx,
        des_ecb_get_params,
        DES_ECB_FUNCTIONS,
        des_freectx,
        des_dupctx,
        des_einit,
        des_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_tdes_get_ctx_params,
        ossl_tdes_set_ctx_params,
        ossl_tdes_gettable_ctx_params,
        ossl_tdes_settable_ctx_params
    );

    legacy_newctx!(
        des_cbc_newctx,
        des_cbc_get_params,
        ProvDesCtx,
        DES_CBC_HW,
        64,
        64,
        64,
        EVP_CIPH_CBC_MODE,
        PROV_CIPHER_FLAG_RAND_KEY,
        FILE_DES
    );
    legacy_table!(
        des_cbc_newctx,
        des_cbc_get_params,
        DES_CBC_FUNCTIONS,
        des_freectx,
        des_dupctx,
        des_einit,
        des_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_tdes_get_ctx_params,
        ossl_tdes_set_ctx_params,
        ossl_tdes_gettable_ctx_params,
        ossl_tdes_settable_ctx_params
    );

    legacy_newctx!(
        des_ofb64_newctx,
        des_ofb64_get_params,
        ProvDesCtx,
        DES_OFB_HW,
        64,
        8,
        64,
        EVP_CIPH_OFB_MODE,
        PROV_CIPHER_FLAG_RAND_KEY,
        FILE_DES
    );
    legacy_table!(
        des_ofb64_newctx,
        des_ofb64_get_params,
        DES_OFB_FUNCTIONS,
        des_freectx,
        des_dupctx,
        des_einit,
        des_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_tdes_get_ctx_params,
        ossl_tdes_set_ctx_params,
        ossl_tdes_gettable_ctx_params,
        ossl_tdes_settable_ctx_params
    );

    legacy_newctx!(
        des_cfb64_newctx,
        des_cfb64_get_params,
        ProvDesCtx,
        DES_CFB_HW,
        64,
        8,
        64,
        EVP_CIPH_CFB_MODE,
        PROV_CIPHER_FLAG_RAND_KEY,
        FILE_DES
    );
    legacy_table!(
        des_cfb64_newctx,
        des_cfb64_get_params,
        DES_CFB_FUNCTIONS,
        des_freectx,
        des_dupctx,
        des_einit,
        des_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_tdes_get_ctx_params,
        ossl_tdes_set_ctx_params,
        ossl_tdes_gettable_ctx_params,
        ossl_tdes_settable_ctx_params
    );

    legacy_newctx!(
        des_cfb1_newctx,
        des_cfb1_get_params,
        ProvDesCtx,
        DES_CFB1_HW,
        64,
        8,
        64,
        EVP_CIPH_CFB_MODE,
        PROV_CIPHER_FLAG_RAND_KEY,
        FILE_DES
    );
    legacy_table!(
        des_cfb1_newctx,
        des_cfb1_get_params,
        DES_CFB1_FUNCTIONS,
        des_freectx,
        des_dupctx,
        des_einit,
        des_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_tdes_get_ctx_params,
        ossl_tdes_set_ctx_params,
        ossl_tdes_gettable_ctx_params,
        ossl_tdes_settable_ctx_params
    );

    legacy_newctx!(
        des_cfb8_newctx,
        des_cfb8_get_params,
        ProvDesCtx,
        DES_CFB8_HW,
        64,
        8,
        64,
        EVP_CIPH_CFB_MODE,
        PROV_CIPHER_FLAG_RAND_KEY,
        FILE_DES
    );
    legacy_table!(
        des_cfb8_newctx,
        des_cfb8_get_params,
        DES_CFB8_FUNCTIONS,
        des_freectx,
        des_dupctx,
        des_einit,
        des_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        ossl_tdes_get_ctx_params,
        ossl_tdes_set_ctx_params,
        ossl_tdes_gettable_ctx_params,
        ossl_tdes_settable_ctx_params
    );

    // =========================================================================================
    // DESX — `cipher_desx.c` / `cipher_desx_hw.c`
    // =========================================================================================

    /// `cipher_hw_desx_cbc_initkey` — `cipher_desx_hw.c:27-38`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract; `key` is twenty-four bytes.
    unsafe extern "C" fn cipher_hw_desx_cbc_initkey(
        ctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        _keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `ctx` is a `PROV_TDES_CTX`.
        unsafe {
            let tctx = ctx.cast::<ProvTdesCtx>();
            DES_set_key_unchecked(key as *mut [u8; 8], ptr::addr_of_mut!((*tctx).tks[0]));
            ptr::copy_nonoverlapping(
                key.add(8),
                ptr::addr_of_mut!((*tctx).tks[1]).cast::<u8>(),
                8,
            );
            ptr::copy_nonoverlapping(
                key.add(16),
                ptr::addr_of_mut!((*tctx).tks[2]).cast::<u8>(),
                8,
            );
            1
        }
    }

    /// `cipher_hw_desx_cbc` — `cipher_desx_hw.c:50-68`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_desx_cbc(
        ctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        inl: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let tctx = ctx.cast::<ProvTdesCtx>();
            let ks = ptr::addr_of_mut!((*tctx).tks).cast::<DesKeySchedule>();
            let mut l = inl;
            let mut pin = in_;
            let mut pout = out;
            while l >= MAXCHUNK {
                DES_xcbc_encrypt(
                    pin,
                    pout,
                    MAXCHUNK as c_long,
                    ks,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    ptr::addr_of_mut!((*tctx).tks[1]).cast::<[u8; 8]>(),
                    ptr::addr_of_mut!((*tctx).tks[2]).cast::<[u8; 8]>(),
                    (*ctx).enc_int(),
                );
                l -= MAXCHUNK;
                pin = pin.add(MAXCHUNK);
                pout = pout.add(MAXCHUNK);
            }
            if l > 0 {
                DES_xcbc_encrypt(
                    pin,
                    pout,
                    l as c_long,
                    ks,
                    (*ctx).iv.as_mut_ptr() as *mut [u8; 8],
                    ptr::addr_of_mut!((*tctx).tks[1]).cast::<[u8; 8]>(),
                    ptr::addr_of_mut!((*tctx).tks[2]).cast::<[u8; 8]>(),
                    (*ctx).enc_int(),
                );
            }
            1
        }
    }

    static TDES_DESX_CBC_HW: ProvCipherHw = ProvCipherHw {
        init: cipher_hw_desx_cbc_initkey,
        cipher: cipher_hw_desx_cbc,
        copyctx: Some(cipher_hw_tdes_copyctx),
    };

    /// `tdes_newctx`'s DESX instantiation, with the row's `ossl_tdes_get_params`.
    ///
    /// # Safety
    /// No caller precondition on `provctx` (it is stored, not dereferenced); the returned block
    /// is owned by the caller and must be passed exactly once to `tdes_freectx`.
    unsafe extern "C" fn tdes_desx_cbc_newctx(provctx: *mut c_void) -> *mut c_void {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `ctx` until
        // it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvTdesCtx>::new() else {
            return ptr::null_mut();
        };
        // SAFETY: a fresh zeroed `PROV_TDES_CTX`.
        unsafe {
            ossl_cipher_generic_initkey(
                ctx.as_ptr().cast(),
                192,
                64,
                64,
                EVP_CIPH_CBC_MODE,
                TDES_FLAGS,
                ptr::addr_of!(TDES_DESX_CBC_HW),
                provctx,
            );
        }
        ctx.into_raw().cast()
    }

    /// `tdes_desx_cbc_get_params` — `cipher_desx.c:20`'s `IMPLEMENT_tdes_cipher`.
    ///
    /// # Safety
    /// `params` is NULL or a key-terminated `OSSL_PARAM` array whose located `data` slots are
    /// writable for their `data_size` (the dispatch's `GET_PARAMS` contract).
    unsafe extern "C" fn tdes_desx_cbc_get_params(params: *mut OsslParam) -> c_int {
        // SAFETY: the dispatch contract.
        unsafe { ossl_tdes_get_params(params, EVP_CIPH_CBC_MODE, TDES_FLAGS, 192, 64, 64) }
    }

    legacy_table!(
        tdes_desx_cbc_newctx,
        tdes_desx_cbc_get_params,
        TDES_DESX_CBC_FUNCTIONS,
        tdes_freectx,
        tdes_dupctx,
        ossl_cipher_generic_einit,
        ossl_cipher_generic_dinit,
        ossl_cipher_generic_block_update,
        ossl_cipher_generic_block_final,
        ossl_tdes_get_ctx_params,
        ossl_tdes_set_ctx_params,
        ossl_tdes_gettable_ctx_params,
        ossl_tdes_settable_ctx_params
    );

    // =========================================================================================
    // RC4-HMAC-MD5 — `cipher_rc4_hmac_md5.c` / `cipher_rc4_hmac_md5_hw.c`
    // =========================================================================================

    /// `PROV_RC4_HMAC_MD5_CTX` — `cipher_rc4_hmac_md5.h:14-23`.
    #[repr(C)]
    pub(crate) struct ProvRc4HmacMd5Ctx {
        /// `PROV_CIPHER_CTX base`.
        pub base: ProvCipherCtx,
        /// `union { OSSL_UNION_ALIGN; RC4_KEY ks; } ks`.
        pub ks: Rc4Key,
        /// `MD5_CTX head`.
        pub head: Md5Ctx,
        /// `MD5_CTX tail`.
        pub tail: Md5Ctx,
        /// `MD5_CTX md`.
        pub md: Md5Ctx,
        /// `size_t payload_length`.
        pub payload_length: usize,
        /// `size_t tls_aad_pad_sz`.
        pub tls_aad_pad_sz: usize,
    }

    /// `PROV_CIPHER_HW_RC4_HMAC_MD5` — `cipher_rc4_hmac_md5.h:25-31`.
    #[repr(C)]
    struct ProvCipherHwRc4HmacMd5 {
        /// `PROV_CIPHER_HW base`.
        base: ProvCipherHw,
        /// `int (*tls_init)(PROV_CIPHER_CTX *, unsigned char *, size_t)`.
        tls_init: unsafe extern "C" fn(*mut ProvCipherCtx, *mut c_uchar, usize) -> c_int,
        /// `void (*init_mackey)(PROV_CIPHER_CTX *, const unsigned char *, size_t)`.
        init_mackey: unsafe extern "C" fn(*mut ProvCipherCtx, *const c_uchar, usize),
    }

    /// `cipher_hw_rc4_hmac_md5_initkey` — `cipher_rc4_hmac_md5_hw.c:35-47`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW::init` contract.
    unsafe extern "C" fn cipher_hw_rc4_hmac_md5_initkey(
        bctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        keylen: usize,
    ) -> c_int {
        // SAFETY: the caller's contract; `bctx` is a `PROV_RC4_HMAC_MD5_CTX`.
        unsafe {
            let ctx = bctx.cast::<ProvRc4HmacMd5Ctx>();
            RC4_set_key(ptr::addr_of_mut!((*ctx).ks), keylen as c_int, key);
            MD5_Init(ptr::addr_of_mut!((*ctx).head));
            ptr::copy_nonoverlapping(
                ptr::addr_of!((*ctx).head),
                ptr::addr_of_mut!((*ctx).tail),
                1,
            );
            ptr::copy_nonoverlapping(ptr::addr_of!((*ctx).head), ptr::addr_of_mut!((*ctx).md), 1);
            (*ctx).payload_length = NO_PAYLOAD_LENGTH;
            (*bctx).removetlsfixed = MD5_DIGEST_LENGTH;
            1
        }
    }

    /// `cipher_hw_rc4_hmac_md5_cipher` — `cipher_rc4_hmac_md5_hw.c:49-163`, portable arm.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_FN` contract.
    unsafe extern "C" fn cipher_hw_rc4_hmac_md5_cipher(
        bctx: *mut ProvCipherCtx,
        out: *mut c_uchar,
        in_: *const c_uchar,
        len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let ctx = bctx.cast::<ProvRc4HmacMd5Ctx>();
            let ks = ptr::addr_of_mut!((*ctx).ks);
            let mut plen = (*ctx).payload_length;
            if plen != NO_PAYLOAD_LENGTH && len != plen + MD5_DIGEST_LENGTH {
                return 0;
            }
            if (*bctx).enc_int() != 0 {
                if plen == NO_PAYLOAD_LENGTH {
                    plen = len;
                }
                MD5_Update(ptr::addr_of_mut!((*ctx).md), in_.cast(), plen);
                if plen != len {
                    if in_ != out {
                        ptr::copy_nonoverlapping(in_, out, plen);
                    }
                    MD5_Final(out.add(plen), ptr::addr_of_mut!((*ctx).md));
                    ptr::copy_nonoverlapping(
                        ptr::addr_of!((*ctx).tail),
                        ptr::addr_of_mut!((*ctx).md),
                        1,
                    );
                    MD5_Update(
                        ptr::addr_of_mut!((*ctx).md),
                        out.add(plen).cast(),
                        MD5_DIGEST_LENGTH,
                    );
                    MD5_Final(out.add(plen), ptr::addr_of_mut!((*ctx).md));
                    RC4(ks, len, out, out);
                } else {
                    RC4(ks, len, in_, out);
                }
            } else {
                let mut mac = [0u8; MD5_DIGEST_LENGTH];
                RC4(ks, len, in_, out);
                if plen != NO_PAYLOAD_LENGTH {
                    MD5_Update(ptr::addr_of_mut!((*ctx).md), out.cast(), plen);
                    MD5_Final(mac.as_mut_ptr(), ptr::addr_of_mut!((*ctx).md));
                    ptr::copy_nonoverlapping(
                        ptr::addr_of!((*ctx).tail),
                        ptr::addr_of_mut!((*ctx).md),
                        1,
                    );
                    MD5_Update(
                        ptr::addr_of_mut!((*ctx).md),
                        mac.as_ptr().cast(),
                        MD5_DIGEST_LENGTH,
                    );
                    MD5_Final(mac.as_mut_ptr(), ptr::addr_of_mut!((*ctx).md));
                    if CRYPTO_memcmp(out.add(plen).cast(), mac.as_ptr().cast(), MD5_DIGEST_LENGTH)
                        != 0
                    {
                        return 0;
                    }
                } else {
                    MD5_Update(ptr::addr_of_mut!((*ctx).md), out.cast(), len);
                }
            }
            (*ctx).payload_length = NO_PAYLOAD_LENGTH;
            1
        }
    }

    /// `cipher_hw_rc4_hmac_md5_tls_init` — `cipher_rc4_hmac_md5_hw.c:165-188`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_RC4_HMAC_MD5::tls_init` contract.
    unsafe extern "C" fn cipher_hw_rc4_hmac_md5_tls_init(
        bctx: *mut ProvCipherCtx,
        aad: *mut c_uchar,
        aad_len: usize,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let ctx = bctx.cast::<ProvRc4HmacMd5Ctx>();
            if aad_len != EVP_AEAD_TLS1_AAD_LEN {
                return 0;
            }
            let mut len = ((*aad.add(aad_len - 2)) as u32) << 8 | (*aad.add(aad_len - 1)) as u32;
            if (*bctx).enc_int() == 0 {
                if len < MD5_DIGEST_LENGTH as u32 {
                    return 0;
                }
                len -= MD5_DIGEST_LENGTH as u32;
                *aad.add(aad_len - 2) = (len >> 8) as c_uchar;
                *aad.add(aad_len - 1) = len as c_uchar;
            }
            (*ctx).payload_length = len as usize;
            ptr::copy_nonoverlapping(ptr::addr_of!((*ctx).head), ptr::addr_of_mut!((*ctx).md), 1);
            MD5_Update(ptr::addr_of_mut!((*ctx).md), aad.cast(), aad_len);
            MD5_DIGEST_LENGTH as c_int
        }
    }

    /// `cipher_hw_rc4_hmac_md5_init_mackey` — `cipher_rc4_hmac_md5_hw.c:190-219`.
    ///
    /// # Safety
    /// The `PROV_CIPHER_HW_RC4_HMAC_MD5::init_mackey` contract.
    unsafe extern "C" fn cipher_hw_rc4_hmac_md5_init_mackey(
        bctx: *mut ProvCipherCtx,
        key: *const c_uchar,
        len: usize,
    ) {
        // SAFETY: the caller's contract.
        unsafe {
            let ctx = bctx.cast::<ProvRc4HmacMd5Ctx>();
            let mut hmac_key = [0u8; 64];
            if len > hmac_key.len() {
                MD5_Init(ptr::addr_of_mut!((*ctx).head));
                MD5_Update(ptr::addr_of_mut!((*ctx).head), key.cast(), len);
                MD5_Final(hmac_key.as_mut_ptr(), ptr::addr_of_mut!((*ctx).head));
            } else {
                ptr::copy_nonoverlapping(key, hmac_key.as_mut_ptr(), len);
            }
            for b in hmac_key.iter_mut() {
                *b ^= 0x36;
            }
            MD5_Init(ptr::addr_of_mut!((*ctx).head));
            MD5_Update(
                ptr::addr_of_mut!((*ctx).head),
                hmac_key.as_ptr().cast(),
                hmac_key.len(),
            );
            for b in hmac_key.iter_mut() {
                *b ^= 0x36 ^ 0x5c;
            }
            MD5_Init(ptr::addr_of_mut!((*ctx).tail));
            MD5_Update(
                ptr::addr_of_mut!((*ctx).tail),
                hmac_key.as_ptr().cast(),
                hmac_key.len(),
            );
            OPENSSL_cleanse(hmac_key.as_mut_ptr().cast(), hmac_key.len());
        }
    }

    static RC4_HMAC_MD5_HW: ProvCipherHwRc4HmacMd5 = ProvCipherHwRc4HmacMd5 {
        base: ProvCipherHw {
            init: cipher_hw_rc4_hmac_md5_initkey,
            cipher: cipher_hw_rc4_hmac_md5_cipher,
            copyctx: None,
        },
        tls_init: cipher_hw_rc4_hmac_md5_tls_init,
        init_mackey: cipher_hw_rc4_hmac_md5_init_mackey,
    };

    /// `GET_HW(ctx)` — `cipher_rc4_hmac_md5.c:31`.
    ///
    /// # Safety
    /// `ctx` is a live `PROV_RC4_HMAC_MD5_CTX` whose `base.hw` is `RC4_HMAC_MD5_HW`'s base.
    unsafe fn rc4_hmac_md5_hw(ctx: *mut ProvCipherCtx) -> *const ProvCipherHwRc4HmacMd5 {
        // SAFETY: the caller's contract.
        unsafe { (*ctx).hw.cast() }
    }

    /// `rc4_hmac_md5_freectx` — `cipher_rc4_hmac_md5.c:67-73`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_hmac_md5_freectx(vctx: *mut c_void) {
        // SAFETY: `vctx` is NULL or a live context; `from_raw` reclaims it and `Drop` releases it.
        unsafe { drop(OwnedCtx::<ProvRc4HmacMd5Ctx>::from_raw(vctx.cast())) };
    }

    /// `rc4_hmac_md5_dupctx` — `cipher_rc4_hmac_md5.c:75-82`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_hmac_md5_dupctx(vctx: *mut c_void) -> *mut c_void {
        // SAFETY: `vctx` is a live context.
        unsafe {
            if vctx.is_null() {
                return ptr::null_mut();
            }
            let ret = CRYPTO_malloc(
                core::mem::size_of::<ProvRc4HmacMd5Ctx>(),
                FILE_RC4_HMAC_MD5,
                LINE,
            );
            if !ret.is_null() {
                ptr::copy_nonoverlapping(
                    vctx.cast::<ProvRc4HmacMd5Ctx>(),
                    ret.cast::<ProvRc4HmacMd5Ctx>(),
                    1,
                );
            }
            ret
        }
    }

    /// `rc4_hmac_md5_einit` — `cipher_rc4_hmac_md5.c:84-91`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_hmac_md5_einit(
        ctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_cipher_generic_einit(ctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
                return 0;
            }
            rc4_hmac_md5_set_ctx_params(ctx, params)
        }
    }

    /// `rc4_hmac_md5_dinit` — `cipher_rc4_hmac_md5.c:93-100`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_hmac_md5_dinit(
        ctx: *mut c_void,
        key: *const c_uchar,
        keylen: usize,
        iv: *const c_uchar,
        ivlen: usize,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_cipher_generic_dinit(ctx, key, keylen, iv, ivlen, ptr::null()) == 0 {
                return 0;
            }
            rc4_hmac_md5_set_ctx_params(ctx, params)
        }
    }

    /// `rc4_hmac_md5_known_gettable_ctx_params` — `cipher_rc4_hmac_md5.c:102-107`.
    static RC4_HMAC_MD5_GETTABLE_CTX_PARAMS: [OsslParam; 4] = [
        param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
        param_size_t(OSSL_CIPHER_PARAM_IVLEN),
        param_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD),
        END,
    ];

    /// `rc4_hmac_md5_gettable_ctx_params` — `cipher_rc4_hmac_md5.c:108-112`.
    ///
    /// # Notes
    /// The dispatch contract.
    extern "C" fn rc4_hmac_md5_gettable_ctx_params(
        _cctx: *mut c_void,
        _provctx: *mut c_void,
    ) -> *const OsslParam {
        RC4_HMAC_MD5_GETTABLE_CTX_PARAMS.as_ptr()
    }

    /// `rc4_hmac_md5_get_ctx_params` — `cipher_rc4_hmac_md5.c:114-136`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_hmac_md5_get_ctx_params(
        vctx: *mut c_void,
        params: *mut OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            let ctx = vctx.cast::<ProvRc4HmacMd5Ctx>();
            let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
            if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).base.keylen) == 0 {
                return 0;
            }
            let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
            if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).base.ivlen) == 0 {
                return 0;
            }
            let p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD);
            if !p.is_null() && OSSL_PARAM_set_size_t(p, (*ctx).tls_aad_pad_sz) == 0 {
                return 0;
            }
            1
        }
    }

    /// `rc4_hmac_md5_known_settable_ctx_params` — `cipher_rc4_hmac_md5.c:138-143`.
    static RC4_HMAC_MD5_SETTABLE_CTX_PARAMS: [OsslParam; 4] = [
        param_size_t(OSSL_CIPHER_PARAM_KEYLEN),
        param_size_t(OSSL_CIPHER_PARAM_IVLEN),
        param_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD),
        END,
    ];

    /// `rc4_hmac_md5_settable_ctx_params` — `cipher_rc4_hmac_md5.c:144-148`.
    ///
    /// # Notes
    /// The dispatch contract.
    extern "C" fn rc4_hmac_md5_settable_ctx_params(
        _cctx: *mut c_void,
        _provctx: *mut c_void,
    ) -> *const OsslParam {
        RC4_HMAC_MD5_SETTABLE_CTX_PARAMS.as_ptr()
    }

    /// `rc4_hmac_md5_set_ctx_params` — `cipher_rc4_hmac_md5.c:150-213`.
    ///
    /// # Safety
    /// The dispatch contract.
    unsafe extern "C" fn rc4_hmac_md5_set_ctx_params(
        vctx: *mut c_void,
        params: *const OsslParam,
    ) -> c_int {
        // SAFETY: the caller's contract.
        unsafe {
            if ossl_param_is_empty(params) {
                return 1;
            }
            let ctx = vctx.cast::<ProvRc4HmacMd5Ctx>();
            let mut sz: usize = 0;

            let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
            if !p.is_null() {
                if OSSL_PARAM_get_size_t(p, &mut sz) == 0 {
                    return 0;
                }
                if (*ctx).base.keylen != sz {
                    return 0;
                }
            }
            let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IVLEN);
            if !p.is_null() {
                if OSSL_PARAM_get_size_t(p, &mut sz) == 0 {
                    return 0;
                }
                if (*ctx).base.ivlen != sz {
                    return 0;
                }
            }
            let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
            if !p.is_null() {
                if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                    return 0;
                }
                let hw = rc4_hmac_md5_hw(vctx.cast());
                let r = ((*hw).tls_init)(vctx.cast(), (*p).data.cast(), (*p).data_size);
                if r == 0 {
                    return 0;
                }
                (*ctx).tls_aad_pad_sz = r as usize;
            }
            let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_MAC_KEY);
            if !p.is_null() {
                if (*p).data_type != OSSL_PARAM_OCTET_STRING {
                    return 0;
                }
                let hw = rc4_hmac_md5_hw(vctx.cast());
                ((*hw).init_mackey)(vctx.cast(), (*p).data.cast(), (*p).data_size);
            }
            let p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_VERSION);
            if !p.is_null() {
                let mut v: c_uint = 0;
                if OSSL_PARAM_get_uint(p, &mut v) == 0 {
                    return 0;
                }
                (*ctx).base.tlsversion = v;
            }
            1
        }
    }

    /// `rc4_hmac_md5_get_params` — `cipher_rc4_hmac_md5.c:215-222`.
    ///
    /// # Safety
    /// `params` is NULL or a key-terminated `OSSL_PARAM` array whose located `data` slots are
    /// writable for their `data_size` (the dispatch's `GET_PARAMS` contract).
    unsafe extern "C" fn rc4_hmac_md5_get_params(params: *mut OsslParam) -> c_int {
        // SAFETY: the dispatch contract.
        unsafe { ossl_cipher_generic_get_params(params, 0, RC4_HMAC_MD5_FLAGS, 128, 8, 0) }
    }

    /// `RC4_HMAC_MD5_FLAGS` — `cipher_rc4_hmac_md5.c:23-24`.
    const RC4_HMAC_MD5_FLAGS: u64 = PROV_CIPHER_FLAG_VARIABLE_LENGTH | PROV_CIPHER_FLAG_AEAD;

    /// `rc4_hmac_md5_newctx` — `cipher_rc4_hmac_md5.c:48-65`.
    ///
    /// # Safety
    ///
    /// `OSSL_FUNC_cipher_newctx_fn`'s ABI contract: `provctx` is NULL or the live provider
    /// context of the provider that published this row (`ossl_provider_ctx` of the method's
    /// `prov`, passed by `crate::evp::cipher_ctx`'s two constructors). It is only forwarded to
    /// `ossl_cipher_generic_initkey`, which reads it through `prov_libctx_of` when non-NULL and
    /// never releases it, so the caller keeps ownership. The answer is NULL or a new context
    /// allocated through the crate's `CRYPTO_*` seam, owned by the caller and released by this
    /// row's `freectx` (`rc4_hmac_md5_freectx` through the same dispatch table); nothing else is
    /// transferred.
    unsafe extern "C" fn rc4_hmac_md5_newctx(provctx: *mut c_void) -> *mut c_void {
        if is_running() == 0 {
            return ptr::null_mut();
        }
        // The context block, allocated through the crate's allocator seam and owned by `ctx` until
        // it is handed to the caller below.
        let Some(ctx) = OwnedCtx::<ProvRc4HmacMd5Ctx>::new() else {
            return ptr::null_mut();
        };
        // SAFETY: a fresh zeroed `PROV_RC4_HMAC_MD5_CTX`.
        unsafe {
            ossl_cipher_generic_initkey(
                ctx.as_ptr().cast(),
                128,
                8,
                0,
                0,
                RC4_HMAC_MD5_FLAGS,
                ptr::addr_of!(RC4_HMAC_MD5_HW).cast::<ProvCipherHw>(),
                provctx,
            );
        }
        ctx.into_raw().cast()
    }

    legacy_table!(
        rc4_hmac_md5_newctx,
        rc4_hmac_md5_get_params,
        RC4_HMAC_MD5_FUNCTIONS,
        rc4_hmac_md5_freectx,
        rc4_hmac_md5_dupctx,
        rc4_hmac_md5_einit,
        rc4_hmac_md5_dinit,
        ossl_cipher_generic_stream_update,
        ossl_cipher_generic_stream_final,
        rc4_hmac_md5_get_ctx_params,
        rc4_hmac_md5_set_ctx_params,
        rc4_hmac_md5_gettable_ctx_params,
        rc4_hmac_md5_settable_ctx_params
    );

    // The legacy rows' per-context destructors: each is exactly what its `*_freectx` performed by
    // hand, minus the block release `OwnedCtx`'s `Drop` now owns.

    // SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
    // exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
    // (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
    unsafe impl CipherDestroy for ProvCastCtx {
        const FILE: *const c_char = FILE_CAST5;
        /// # Safety
        /// `ptr` is a live, fully constructed `ProvCastCtx` at `size_of::<ProvCastCtx>()`, owned
        /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it
        /// frees the TLS MAC (if installed) and zeroes the reusable CAST5 state through
        /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
        unsafe fn destroy_body(ptr: *mut ProvCastCtx) {
            // SAFETY: `ptr` is a live context per the trait contract.
            unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
        }
    }

    // SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
    // exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
    // (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
    unsafe impl CipherDestroy for ProvBlowfishCtx {
        const FILE: *const c_char = FILE_BLOWFISH;
        /// # Safety
        /// `ptr` is a live, fully constructed `ProvBlowfishCtx` at `size_of::<ProvBlowfishCtx>()`,
        /// owned exclusively by the caller. The body runs this unit's `*_freectx` member release: it
        /// frees the TLS MAC (if installed) and zeroes the reusable Blowfish state through
        /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
        unsafe fn destroy_body(ptr: *mut ProvBlowfishCtx) {
            // SAFETY: `ptr` is a live context per the trait contract.
            unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
        }
    }

    // SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
    // exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
    // (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
    unsafe impl CipherDestroy for ProvIdeaCtx {
        const FILE: *const c_char = FILE_IDEA;
        /// # Safety
        /// `ptr` is a live, fully constructed `ProvIdeaCtx` at `size_of::<ProvIdeaCtx>()`, owned
        /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it
        /// frees the TLS MAC (if installed) and zeroes the reusable IDEA state through
        /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
        unsafe fn destroy_body(ptr: *mut ProvIdeaCtx) {
            // SAFETY: `ptr` is a live context per the trait contract.
            unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
        }
    }

    // SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
    // exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
    // (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
    unsafe impl CipherDestroy for ProvSeedCtx {
        const FILE: *const c_char = FILE_SEED;
        /// # Safety
        /// `ptr` is a live, fully constructed `ProvSeedCtx` at `size_of::<ProvSeedCtx>()`, owned
        /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it
        /// frees the TLS MAC (if installed) and zeroes the reusable SEED state through
        /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
        unsafe fn destroy_body(ptr: *mut ProvSeedCtx) {
            // SAFETY: `ptr` is a live context per the trait contract.
            unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
        }
    }

    // SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
    // exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
    // (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
    unsafe impl CipherDestroy for ProvRc2Ctx {
        const FILE: *const c_char = FILE_RC2;
        /// # Safety
        /// `ptr` is a live, fully constructed `ProvRc2Ctx` at `size_of::<ProvRc2Ctx>()`, owned
        /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it
        /// frees the TLS MAC (if installed) and zeroes the reusable RC2 state through
        /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
        unsafe fn destroy_body(ptr: *mut ProvRc2Ctx) {
            // SAFETY: `ptr` is a live context per the trait contract.
            unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
        }
    }

    // SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
    // exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
    // (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
    unsafe impl CipherDestroy for ProvRc4Ctx {
        const FILE: *const c_char = FILE_RC4;
        /// # Safety
        /// `ptr` is a live, fully constructed `ProvRc4Ctx` at `size_of::<ProvRc4Ctx>()`, owned
        /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it
        /// frees the TLS MAC (if installed) and zeroes the reusable RC4 state through
        /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
        unsafe fn destroy_body(ptr: *mut ProvRc4Ctx) {
            // SAFETY: `ptr` is a live context per the trait contract.
            unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
        }
    }

    // SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
    // exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
    // (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
    unsafe impl CipherDestroy for ProvDesCtx {
        const FILE: *const c_char = FILE_DES;
        /// # Safety
        /// `ptr` is a live, fully constructed `ProvDesCtx` at `size_of::<ProvDesCtx>()`, owned
        /// exclusively by the caller. The body runs this unit's `*_freectx` member release: it
        /// frees the TLS MAC (if installed) and zeroes the reusable DES state through
        /// `ossl_cipher_generic_reset_ctx`; it never frees the enclosing block.
        unsafe fn destroy_body(ptr: *mut ProvDesCtx) {
            // SAFETY: `ptr` is a live context per the trait contract.
            unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
        }
    }

    // SAFETY: (a) holds: `destroy_body` is the authority's `*_freectx` body minus the block --
    // exactly the context's own members, each releaser NULL/zero tolerant, never the enclosing block.
    // (b) holds: an all-zero context is valid with every release a no-op -- what `OwnedCtx::new` leans on.
    unsafe impl CipherDestroy for ProvRc4HmacMd5Ctx {
        const FILE: *const c_char = FILE_RC4_HMAC_MD5;
        /// # Safety
        /// `ptr` is a live, fully constructed `ProvRc4HmacMd5Ctx` at
        /// `size_of::<ProvRc4HmacMd5Ctx>()`, owned exclusively by the caller. The body runs this
        /// unit's `*_freectx` member release: it frees the TLS MAC (if installed) and zeroes the
        /// reusable RC4-HMAC-MD5 state through `ossl_cipher_generic_reset_ctx`; it never frees the
        /// enclosing block.
        unsafe fn destroy_body(ptr: *mut ProvRc4HmacMd5Ctx) {
            // SAFETY: `ptr` is a live context per the trait contract.
            unsafe { ossl_cipher_generic_reset_ctx(ptr.cast()) };
        }
    }
}

// Compile-time control: the converted dispatcher keeps its exact C signature.
#[cfg(test)]
const _: extern "C" fn(*mut c_void) -> *const OsslParam = ossl_cipher_generic_gettable_params;

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::aes::AES_MAXNR;

    #[test]
    fn the_polyval_helpers_match_the_authority_oracle() {
        // The three values are `courts/layout/oracle-polyval.c`'s, which calls the authority's own
        // `ossl_polyval_ghash_init`/`_hash` out of the pinned static archive. They are the only
        // direct observation of the byte-order bridging this module makes: through the provider the
        // same error would look identical to an error anywhere else in the construction.
        let h_key = [
            0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let block1 = [
            0x10u8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let block2 = [
            0x20u8, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
            0x2e, 0x2f,
        ];
        let hex = |p: &[u8; 16]| -> String { p.iter().map(|b| std::format!("{b:02x}")).collect() };

        let mut table = [0u64; 32];
        polyval_ghash_init(&mut table, &h_key);

        let mut tag = [0u8; 16];
        polyval_ghash_hash(&table, &mut tag, &block1);
        assert_eq!(hex(&tag), "60ae5488532667200d8e39a83e060a00", "polyval.one");

        let mut two = [0u8; 32];
        two[0..16].copy_from_slice(&block1);
        two[16..32].copy_from_slice(&block2);
        tag = [0u8; 16];
        polyval_ghash_hash(&table, &mut tag, &two);
        assert_eq!(hex(&tag), "a9041791b80bbad7e122c3efc71bc600", "polyval.two");

        // A nonzero starting accumulator, which is the shape two calls make.
        tag = [0u8; 16];
        polyval_ghash_hash(&table, &mut tag, &block1);
        polyval_ghash_hash(&table, &mut tag, &block2);
        assert_eq!(
            hex(&tag),
            "a9041791b80bbad7e122c3efc71bc600",
            "polyval.split"
        );
    }

    #[test]
    fn the_cipher_table_terminates_and_names_the_rows() {
        assert_eq!(DEFLT_CIPHERS.len(), 140);
        // SAFETY: every entry up to the terminator is initialised.
        let last = DEFLT_CIPHERS[139].alg.algorithm_names;
        assert!(last.is_null(), "the table is NULL-name terminated");
        // SAFETY: the first row's name is a `'static` C string.
        let first = unsafe { core::ffi::CStr::from_ptr(DEFLT_CIPHERS[0].alg.algorithm_names) };
        assert_eq!(first.to_bytes(), b"NULL");
        // SAFETY: the last *named* row's name is a `'static` C string, and it is the authority's
        // last cipher row (`defltprov.c:327`).
        let penultimate =
            unsafe { core::ffi::CStr::from_ptr(DEFLT_CIPHERS[138].alg.algorithm_names) };
        assert_eq!(penultimate.to_bytes(), b"ChaCha20-Poly1305");
        // The filtered copy the `OSSL_OP_CIPHER` arm answers is the same length, so the two
        // cannot drift apart silently. Read it through the `Once`-guarded accessor: going through
        // the cell directly would bypass the publication edge the `Sync` impl relies on.
        let filtered = exported_ciphers();
        // SAFETY: `exported_ciphers` answers the Once-initialised 140-row table; row 139 is its
        // terminator (`DEFLT_CIPHERS` is 139 named rows plus the NULL row).
        assert!(unsafe { (*filtered.add(139)).algorithm_names.is_null() });
    }

    #[test]
    fn the_generic_engine_pads_an_ecb_block() {
        let mut ctx = ProvAesCtx {
            base: ProvCipherCtx {
                oiv: [0; 16],
                buf: [0; 16],
                iv: [0; 16],
                block: None,
                stream: ProvCipherStream { cbc: None },
                mode: EVP_CIPH_ECB_MODE,
                keylen: 16,
                ivlen: 0,
                blocksize: 16,
                bufsz: 0,
                cts_mode: 0,
                bits: 0,
                tlsversion: 0,
                tlsmac: ptr::null_mut(),
                alloced: 0,
                tlsmacsize: 0,
                removetlspad: 0,
                removetlsfixed: 0,
                num: 0,
                hw: ptr::addr_of!(AES_ECB_HW),
                ks: ptr::null(),
                libctx: ptr::null_mut(),
            },
            ks: AesKeyUnion {
                ks: AesKey {
                    rd_key: [0; 4 * (AES_MAXNR + 1)],
                    rounds: 0,
                },
            },
            plat: 0,
        };
        // SAFETY: the context is this frame's and `get_params` writes the caller's descs.
        unsafe {
            ossl_cipher_generic_initkey(
                ptr::addr_of_mut!(ctx).cast(),
                128,
                128,
                0,
                EVP_CIPH_ECB_MODE,
                0,
                ptr::addr_of!(AES_ECB_HW),
                ptr::null_mut(),
            );
        }
        assert_eq!(ctx.base.keylen, 16);
        assert_eq!(ctx.base.blocksize, 16);
        assert_eq!(ctx.base.bits & CTX_PAD, CTX_PAD, "padding defaults on");
    }

    /// **The `ChaCha20` row's context, field for field.** The numbers are the authority's own,
    /// measured by `courts/layout/measure-chacha-ctx.c` compiled against the pinned build's internal
    /// headers: `sizeof(PROV_CIPHER_CTX)` is 192 and `sizeof(PROV_CHACHA20_CTX)` is 312, with `key`
    /// at 192, `counter` at 224, `buf` at 240 and `partial_len` at 304. The allocation request is
    /// what a `CRYPTO_set_mem_functions` application's allocator receives, so the size is contract.
    ///
    /// The three offsets matter as much as the size: `chacha20_initkey` and `chacha20_initiv` cast
    /// the base pointer onto this struct, and `chacha20_cipher` reads `counter` and `partial_len`
    /// through it, so a field in the wrong place is a silent wrong keystream rather than a crash.
    #[test]
    fn the_chacha20_context_is_the_authoritys_size() {
        assert_eq!(core::mem::size_of::<ProvCipherCtx>(), 192);
        assert_eq!(core::mem::size_of::<ProvChacha20Ctx>(), 312);
        assert_eq!(core::mem::align_of::<ProvChacha20Ctx>(), 8);
        assert_eq!(core::mem::offset_of!(ProvChacha20Ctx, key), 192);
        assert_eq!(core::mem::offset_of!(ProvChacha20Ctx, counter), 224);
        assert_eq!(core::mem::offset_of!(ProvChacha20Ctx, buf), 240);
        assert_eq!(core::mem::offset_of!(ProvChacha20Ctx, partial_len), 304);
        // `PROV_CIPHER_HW_CHACHA20` is the generic three pointers plus `initiv`.
        assert_eq!(core::mem::size_of::<ProvCipherHwChacha20>(), 32);
        assert_eq!(CHACHA20_KEYLEN, 32);
        assert_eq!(CHACHA20_BLKLEN, 1);
        assert_eq!(CHACHA20_IVLEN, 16);
    }

    /// **The `ChaCha20-Poly1305` row's context and vtable.** The numbers are the authority's own,
    /// measured by `courts/layout/measure-chacha20-poly1305-ctx.c`: 848 bytes, with `base` at 0,
    /// `chacha` at 192, `poly1305` at 504, `nonce` at 752, `tag` at 764, `tls_aad` at 780, `len` at
    /// 800, the bitfield lane at 816, `tag_len` at 824, `tls_payload_length` at 832 and
    /// `tls_aad_pad_sz` at 840.
    ///
    /// Three of those offsets carry behaviour rather than bookkeeping. `poly1305` is where the hw's
    /// `aead_cipher` casts the base pointer onto, so a field out of place there is a silent wrong
    /// tag. The lane at 816 is followed by four bytes of padding because the next member is a
    /// `usize`, which is why `len` and the lane are separate fields instead of one packed word. And
    /// `tag_len` at 824 is where the authority's `unsigned int aad : 1; unsigned int mac_inited : 1;`
    /// ends up after the compiler has aligned what follows it.
    ///
    /// The vtable's shape is measured too -- 56 bytes, base at 0 and the four function pointers at
    /// 24, 32, 40 and 48 -- by `courts/layout/oracle-chacha20-poly1305-hw.c`, which also prints the
    /// three base members: `init` non-null, `cipher` and `copyctx` **NULL**. That is why this row's
    /// base is [`Chacha20Poly1305HwBase`] and not a [`ProvCipherHw`].
    #[test]
    fn the_chacha20_poly1305_context_is_the_authoritys_size() {
        assert_eq!(core::mem::size_of::<ProvChacha20Poly1305Ctx>(), 848);
        assert_eq!(core::mem::align_of::<ProvChacha20Poly1305Ctx>(), 8);
        assert_eq!(core::mem::offset_of!(ProvChacha20Poly1305Ctx, base), 0);
        assert_eq!(core::mem::offset_of!(ProvChacha20Poly1305Ctx, chacha), 192);
        assert_eq!(
            core::mem::offset_of!(ProvChacha20Poly1305Ctx, poly1305),
            504
        );
        assert_eq!(core::mem::offset_of!(ProvChacha20Poly1305Ctx, nonce), 752);
        assert_eq!(core::mem::offset_of!(ProvChacha20Poly1305Ctx, tag), 764);
        assert_eq!(core::mem::offset_of!(ProvChacha20Poly1305Ctx, tls_aad), 780);
        assert_eq!(core::mem::offset_of!(ProvChacha20Poly1305Ctx, len), 800);
        assert_eq!(core::mem::offset_of!(ProvChacha20Poly1305Ctx, flags), 816);
        assert_eq!(core::mem::offset_of!(ProvChacha20Poly1305Ctx, tag_len), 824);
        assert_eq!(
            core::mem::offset_of!(ProvChacha20Poly1305Ctx, tls_payload_length),
            832
        );
        assert_eq!(
            core::mem::offset_of!(ProvChacha20Poly1305Ctx, tls_aad_pad_sz),
            840
        );
        // `POLY1305` is the authority's `struct poly1305_context`, `double opaque[24]` and all;
        // 248 bytes is what makes the whole context 848 rather than something smaller.
        assert_eq!(core::mem::size_of::<crate::mac::poly1305::Poly1305>(), 248);
        assert_eq!(POLY1305_BLOCK_SIZE, 16);
        assert_eq!(CHACHA20_POLY1305_KEYLEN, 32);
        assert_eq!(CHACHA20_POLY1305_BLKLEN, 1);
        assert_eq!(CHACHA20_POLY1305_IVLEN, 12);
        assert_eq!(CHACHA20_POLY1305_FLAGS, 3);
        assert_eq!(NO_TLS_PAYLOAD_LENGTH, usize::MAX);

        assert_eq!(core::mem::size_of::<Chacha20Poly1305HwBase>(), 24);
        assert_eq!(core::mem::size_of::<ProvCipherHwChacha20Poly1305>(), 56);
        assert_eq!(core::mem::align_of::<ProvCipherHwChacha20Poly1305>(), 8);
        // The base is `ProvCipherHw`'s first 24 bytes in the same order, which is what makes the
        // cast in `ossl_prov_cipher_hw_chacha20_poly1305` a layout equivalence.
        assert_eq!(core::mem::size_of::<ProvCipherHw>(), 24);
        assert_eq!(core::mem::offset_of!(Chacha20Poly1305HwBase, init), 0);
        // The two nulls are `None`, and this is the assertion that says so rather than a comment.
        assert!(CHACHA20_POLY1305_HW.base.cipher.is_none());
        assert!(CHACHA20_POLY1305_HW.base.copyctx.is_none());
    }

    /// **Every landed provider cipher context, measured against the authority's own compiler.**
    /// The allocation request is what a `CRYPTO_set_mem_functions` application's allocator receives,
    /// so each size is contract, and so is each `ks` offset. The numbers are from
    /// `courts/layout/measure-provider-ctxs.c`, compiled against the pinned build's internal headers.
    #[test]
    fn the_provider_contexts_are_the_authoritys_sizes() {
        assert_eq!(core::mem::size_of::<ProvCipherCtx>(), 192);
        assert_eq!(core::mem::size_of::<ProvAesCtx>(), 448);
        assert_eq!(core::mem::offset_of!(ProvAesCtx, ks), 192);
        assert_eq!(core::mem::size_of::<ProvCamelliaCtx>(), 472);
        assert_eq!(core::mem::offset_of!(ProvCamelliaCtx, ks), 192);
        assert_eq!(core::mem::size_of::<ProvTdesCtx>(), 584);
        assert_eq!(core::mem::offset_of!(ProvTdesCtx, tks), 192);
        assert_eq!(core::mem::size_of::<ProvAesXtsCtx>(), 736);
        assert_eq!(core::mem::offset_of!(ProvAesXtsCtx, ks1), 192);
        assert_eq!(core::mem::offset_of!(ProvAesXtsCtx, ks2), 440);
        assert_eq!(core::mem::offset_of!(ProvAesXtsCtx, xts), 688);
        assert_eq!(core::mem::size_of::<ProvAesOcbCtx>(), 944);
        assert_eq!(core::mem::offset_of!(ProvAesOcbCtx, ksenc), 192);
        assert_eq!(core::mem::offset_of!(ProvAesOcbCtx, ksdec), 440);
        assert_eq!(core::mem::offset_of!(ProvAesOcbCtx, ocb), 688);
        assert_eq!(core::mem::offset_of!(ProvAesOcbCtx, iv_state), 864);
        assert_eq!(core::mem::offset_of!(ProvAesOcbCtx, taglen), 872);
        assert_eq!(core::mem::size_of::<ProvAesCcmCtx>(), 416);
        assert_eq!(core::mem::offset_of!(ProvAesCcmCtx, ks), 152);
        assert_eq!(core::mem::size_of::<ProvAesSivCtx>(), 120);
        assert_eq!(core::mem::size_of::<ProvAesWrapCtx>(), 448);
        assert_eq!(core::mem::size_of::<ProvChacha20Ctx>(), 312);
        assert_eq!(core::mem::size_of::<ProvSm4Ctx>(), 320);
        assert_eq!(core::mem::size_of::<ProvAriaCtx>(), 472);
        assert_eq!(core::mem::offset_of!(ProvAriaCtx, ks), 192);
        assert_eq!(core::mem::size_of::<ProvAriaCcmCtx>(), 432);
        assert_eq!(core::mem::offset_of!(ProvAriaCcmCtx, ks), 152);
        assert_eq!(core::mem::size_of::<ProvSm4CcmCtx>(), 280);
        assert_eq!(core::mem::offset_of!(ProvSm4CcmCtx, ks), 152);
        assert_eq!(core::mem::size_of::<ProvSm4XtsCtx>(), 504);
        assert_eq!(core::mem::offset_of!(ProvSm4XtsCtx, ks1), 192);
        assert_eq!(core::mem::offset_of!(ProvSm4XtsCtx, ks2), 320);
        assert_eq!(core::mem::offset_of!(ProvSm4XtsCtx, xts_standard), 448);
        assert_eq!(core::mem::offset_of!(ProvSm4XtsCtx, xts), 456);
        assert_eq!(core::mem::offset_of!(ProvSm4XtsCtx, stream_gb), 488);
        assert_eq!(core::mem::offset_of!(ProvSm4XtsCtx, stream), 496);
    }

    /// **The row's two parameter lists are its own, not the generic ones.** `ChaCha20` publishes a
    /// *three*-key getter whose third key is `octet_string` -- the counter block as it would be read
    /// back -- and a two-key setter whose entries exist to be *rejected* rather than applied. A
    /// transcription that had reused `CIPHER_GETTABLE_CTX_PARAMS` would pass every encrypt/decrypt
    /// observation and answer both of these wrongly.
    #[test]
    fn the_chacha20_param_lists_are_the_rows_own() {
        // SAFETY: every key is a `'static` C string literal, and the terminator's is NULL.
        unsafe {
            assert_eq!(CHACHA20_GETTABLE_CTX_PARAMS.len(), 4);
            for (i, want) in [b"keylen".as_slice(), b"ivlen", b"updated-iv"]
                .into_iter()
                .enumerate()
            {
                let k = core::ffi::CStr::from_ptr(CHACHA20_GETTABLE_CTX_PARAMS[i].key.cast());
                assert_eq!(k.to_bytes(), want);
            }
            // `updated-iv` is the odd one: `OCTET_STRING`, not the `size_t` of the two above it.
            assert_eq!(CHACHA20_GETTABLE_CTX_PARAMS[2].data_type, 5);
            assert_eq!(CHACHA20_GETTABLE_CTX_PARAMS[2].data_size, 0);
            assert!(CHACHA20_GETTABLE_CTX_PARAMS[3].key.is_null());

            assert_eq!(CHACHA20_SETTABLE_CTX_PARAMS.len(), 3);
            for (i, want) in [b"keylen".as_slice(), b"ivlen"].into_iter().enumerate() {
                let k = core::ffi::CStr::from_ptr(CHACHA20_SETTABLE_CTX_PARAMS[i].key.cast());
                assert_eq!(k.to_bytes(), want);
                assert_eq!(CHACHA20_SETTABLE_CTX_PARAMS[i].data_size, 8);
            }
            assert!(CHACHA20_SETTABLE_CTX_PARAMS[2].key.is_null());
        }

        // Fourteen entries and the terminator, and the four the row overrides are the two inits and
        // the two ctx-params accessors.
        assert_eq!(CHACHA20_FUNCTIONS.len(), 15);
        assert_eq!(
            CHACHA20_FUNCTIONS[3].function_id,
            OSSL_FUNC_CIPHER_ENCRYPT_INIT
        );
        assert_eq!(
            CHACHA20_FUNCTIONS[3].function as usize,
            ossl_chacha20_einit as *const c_void as usize
        );
        assert_eq!(
            CHACHA20_FUNCTIONS[4].function as usize,
            ossl_chacha20_dinit as *const c_void as usize
        );
        assert_eq!(CHACHA20_FUNCTIONS[14].function_id, OSSL_DISPATCH_END);
        assert!(CHACHA20_FUNCTIONS[14].function.is_null());
    }

    /// **`chacha20_hw`'s `copyctx` is NULL, and `initiv` is not.** This is the row that made
    /// `ProvCipherHw::copyctx` an `Option`: the authority's initialiser names only `initkey`,
    /// `cipher` and `initiv`, so a non-nullable field could not have held the truth. `copyctx` is
    /// never called for this row -- `chacha20_dupctx` is a `memdup`.
    #[test]
    fn the_chacha20_hw_leaves_copyctx_null() {
        assert!(CHACHA20_HW.base.copyctx.is_none());
        assert_eq!(
            CHACHA20_HW.base.init as usize,
            chacha20_initkey as *const c_void as usize
        );
        assert_eq!(
            CHACHA20_HW.base.cipher as usize,
            chacha20_cipher as *const c_void as usize
        );
        assert_eq!(
            CHACHA20_HW.initiv as usize,
            chacha20_initiv as *const c_void as usize
        );
        // `ossl_prov_cipher_hw_chacha20` ignores its argument and answers the same pointer.
        assert_eq!(
            ossl_prov_cipher_hw_chacha20(256) as usize,
            core::ptr::addr_of!(CHACHA20_HW) as usize
        );
        // The `#[repr(C)]` cast the initctx makes is an address identity, not a copy.
        assert_eq!(
            ossl_prov_cipher_hw_chacha20(256) as usize,
            core::ptr::addr_of!(CHACHA20_HW.base) as usize
        );
    }

    /// `chacha20_initkey` collects the key as **eight little-endian words**, and a NULL key only
    /// resets `partial_len`. The second half is what makes a re-init without a key resume the
    /// stream, and the word order is what makes the keystream the standard's rather than its
    /// byte-reverse.
    #[test]
    fn chacha20_initkey_collects_little_endian_words_and_tolerates_null() {
        let mut ctx = ProvChacha20Ctx {
            base: zeroed_ctx(),
            key: [0; 8],
            counter: [0; 4],
            buf: [0; 64],
            partial_len: 0,
        };
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }

        // SAFETY: `ctx` is this frame's and `key` is a live local of thirty-two bytes.
        unsafe {
            assert_eq!(
                chacha20_initkey(core::ptr::addr_of_mut!(ctx).cast(), key.as_ptr(), key.len()),
                1
            );
        }
        assert_eq!(ctx.key[0], 0x0302_0100);
        assert_eq!(ctx.key[1], 0x0706_0504);
        assert_eq!(ctx.key[7], 0x1f1e_1d1c);

        // A held partial block is discarded on every init, with or without a key.
        ctx.partial_len = 17;
        // SAFETY: a NULL key takes the early arm and writes only `partial_len`.
        unsafe {
            assert_eq!(
                chacha20_initkey(core::ptr::addr_of_mut!(ctx).cast(), core::ptr::null(), 0),
                1
            );
        }
        assert_eq!(ctx.partial_len, 0);
        // The key survived the keyless init, which is the whole point of the `key != NULL` test.
        assert_eq!(ctx.key[0], 0x0302_0100);
    }

    /// **`chacha20_initiv` collects the counter block only when the base has an IV set.** That
    /// conditional is the row's most easily-lost behaviour: without it, an init that supplies no IV
    /// would silently reset the counter to zero and a resumed stream would restart.
    #[test]
    fn chacha20_initiv_needs_the_base_to_have_an_iv() {
        let mut ctx = ProvChacha20Ctx {
            base: zeroed_ctx(),
            key: [0; 8],
            counter: [0xdead_beef; 4],
            buf: [0; 64],
            partial_len: 9,
        };
        for (i, b) in ctx.base.oiv.iter_mut().enumerate() {
            *b = i as u8;
        }

        // No IV bit: the counter is left exactly as it was, and only `partial_len` resets.
        // SAFETY: `ctx` is this frame's.
        unsafe {
            assert_eq!(chacha20_initiv(core::ptr::addr_of_mut!(ctx).cast()), 1);
        }
        assert_eq!(ctx.counter, [0xdead_beef; 4]);
        assert_eq!(ctx.partial_len, 0);

        // With the bit: the counter block is collected little-endian from `oiv`.
        ctx.base.bits |= CTX_IV_SET;
        // SAFETY: as above.
        unsafe {
            assert_eq!(chacha20_initiv(core::ptr::addr_of_mut!(ctx).cast()), 1);
        }
        assert_eq!(ctx.counter[0], 0x0302_0100);
        assert_eq!(ctx.counter[3], 0x0f0e_0d0c);
    }

    /// The `ChaCha20` row is present in `DEFLT_CIPHERS`, carries the authority's own spelling of the
    /// name, and is the row that sits after the DES EDE family. `PROV_NAMES_ChaCha20` is spelled in
    /// **mixed case** (`prov/names.h:176`), unlike every other name constant in that header, so the
    /// alias sequence is asserted rather than assumed.
    #[test]
    fn the_deflt_ciphers_table_carries_the_chacha20_row() {
        // The terminator's name is NULL, so the scan skips it rather than dereferencing it, and the
        // "not found" answer is a sentinel rather than an `Option` -- an `expect` here would be a
        // `clippy::expect_used` failure under the CI's `-D warnings`.
        let mut found = usize::MAX;
        for (i, row) in DEFLT_CIPHERS.iter().enumerate() {
            if row.alg.algorithm_names.is_null() {
                continue;
            }
            // SAFETY: each landed row's name is a `'static` C string literal, checked non-NULL.
            let name = unsafe { core::ffi::CStr::from_ptr(row.alg.algorithm_names) };
            if name.to_bytes() == b"ChaCha20" {
                found = i;
            }
        }
        assert_ne!(found, usize::MAX, "the ChaCha20 row is published");
        // SAFETY: the row's property is the default provider's own `'static` literal.
        unsafe {
            let props = core::ffi::CStr::from_ptr(DEFLT_CIPHERS[found].alg.property_definition);
            assert_eq!(props.to_bytes(), b"provider=default");
            assert_eq!(
                DEFLT_CIPHERS[found].alg.implementation as usize,
                CHACHA20_FUNCTIONS.as_ptr() as usize
            );
        }
    }

    /// **The capability filter really filters, and the counter is what says so.** The mechanism
    /// exists for the thirteen `ALGC` rows whose `capable` is a host-CPU test, and a version of it
    /// that copied every row but never called the predicate would be indistinguishable from a
    /// working one on any table whose `capable` is `NULL` -- which every landed row's is. So the
    /// test uses a synthetic table with three predicates and asserts both the resulting aliases and
    /// the number of times the predicates were consulted: an implementation that skipped the call
    /// would pass the aliases check by accident if the refusing row happened to be absent for
    /// another reason, and cannot pass the counter.
    ///
    /// The second half exercises the authority's own guard, which is `if (out[0].algorithm_names
    /// == NULL)`: a second fill against an already-filled destination must change nothing. That is
    /// what makes the call idempotent when `ossl_default_provider_init` runs twice, and it is a
    /// behaviour rather than an implementation detail.
    #[test]
    fn the_capability_filter_drops_a_row_whose_predicate_refuses() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        static CONSULTED: AtomicUsize = AtomicUsize::new(0);

        extern "C" fn refuses() -> c_int {
            CONSULTED.fetch_add(1, Ordering::SeqCst);
            0
        }
        extern "C" fn accepts() -> c_int {
            CONSULTED.fetch_add(1, Ordering::SeqCst);
            1
        }

        static ROWS: [OsslAlgorithmCapable; 4] = [
            // `ALG(NAMES, FUNC)` -- no predicate, always published.
            capable_row(c"KEPT-A".as_ptr(), ptr::null(), None),
            capable_row(c"REFUSED".as_ptr(), ptr::null(), Some(refuses)),
            capable_row(c"KEPT-B".as_ptr(), ptr::null(), Some(accepts)),
            OsslAlgorithmCapable {
                alg: OsslAlgorithm {
                    algorithm_names: ptr::null(),
                    property_definition: ptr::null(),
                    implementation: ptr::null(),
                    algorithm_description: ptr::null(),
                },
                capable: None,
            },
        ];
        const NULL_ROW: OsslAlgorithm = OsslAlgorithm {
            algorithm_names: ptr::null(),
            property_definition: ptr::null(),
            implementation: ptr::null(),
            algorithm_description: ptr::null(),
        };

        let mut out = [NULL_ROW; 4];
        // SAFETY: `ROWS` is `NULL`-named terminated and `out` has a row for each plus the terminator.
        unsafe { ossl_prov_cache_exported_algorithms(ROWS.as_ptr(), out.as_mut_ptr()) };
        // SAFETY: the first two rows are `'static` C strings and the third is the terminator.
        let names: Vec<&[u8]> = unsafe {
            (0..3)
                .map(|i| {
                    let p = out[i].algorithm_names;
                    if p.is_null() {
                        b"<term>".as_slice()
                    } else {
                        core::ffi::CStr::from_ptr(p).to_bytes()
                    }
                })
                .collect()
        };
        assert_eq!(names, [b"KEPT-A".as_slice(), b"KEPT-B", b"<term>"]);
        assert!(
            out[3].algorithm_names.is_null(),
            "the terminator is copied too"
        );
        assert_eq!(
            CONSULTED.load(Ordering::SeqCst),
            2,
            "the predicate is consulted once per row that has one, and never for a NULL one"
        );

        // The guard: a second fill against the same destination is a no-op.
        // SAFETY: the caller's contract; `out` is filled, which is the case the guard is for.
        unsafe { ossl_prov_cache_exported_algorithms(ROWS.as_ptr(), out.as_mut_ptr()) };
        assert_eq!(
            CONSULTED.load(Ordering::SeqCst),
            2,
            "the guard skipped the second fill"
        );
        // SAFETY: as above; the destination still holds the first fill's rows.
        let after = unsafe { core::ffi::CStr::from_ptr(out[0].algorithm_names) };
        assert_eq!(after.to_bytes(), b"KEPT-A");

        // And on the **real** table, where the filter is doing work rather than passing everything
        // through. Thirteen of the 128 rows carry a predicate: the four non-ETM
        // `AES-*-CBC-HMAC-*` rows, whose predicate is the process capability model's AES-NI bit
        // (so `OPENSSL_ia32cap` can clear it), and the nine ETM rows, whose predicate is the
        // profile's constant 0 because `AES_CBC_HMAC_SHA_ETM_CAPABLE` is aarch64-only and the hw
        // files compile the stub. The expected kept sequence is *derived by calling the same
        // predicates*, so the test states the relation rather than a copy of the table, and the
        // refused set is asserted by name -- which is what makes "the nine ETM rows are dropped on
        // this profile, and the four CBC-HMAC rows follow AES-NI" an observation.
        let mut real = [NULL_ROW; DEFLT_CIPHERS.len()];
        // SAFETY: `DEFLT_CIPHERS` is `NULL`-named terminated with 130 rows; `real` has 131 slots.
        unsafe { ossl_prov_cache_exported_algorithms(DEFLT_CIPHERS.as_ptr(), real.as_mut_ptr()) };

        let mut kept: Vec<*const c_char> = Vec::new();
        let mut refused: Vec<&[u8]> = Vec::new();
        let mut gated = 0usize;
        for row in DEFLT_CIPHERS.iter().take(DEFLT_CIPHERS.len() - 1) {
            let accepted = match row.capable {
                None => true,
                // SAFETY: a compile-time predicate taking no arguments and holding no state.
                Some(pred) => (unsafe { pred() }) != 0,
            };
            if row.capable.is_some() {
                gated += 1;
            }
            if accepted {
                kept.push(row.alg.algorithm_names);
            } else {
                // SAFETY: the row's name is a `'static` C string literal.
                refused
                    .push(unsafe { core::ffi::CStr::from_ptr(row.alg.algorithm_names) }.to_bytes());
            }
        }
        assert_eq!(gated, 13, "the thirteen gated rows are the CBC-HMAC family");
        // The nine ETM rows are refused unconditionally on this profile; the four non-ETM rows
        // are refused exactly when AES-NI is unavailable *or* `OPENSSL_ia32cap` clears it.
        let aes_available = crate::runtime::cpu::has_aes();
        assert_eq!(
            refused.len(),
            if aes_available { 9 } else { 13 },
            "the ETM rows, plus the CBC-HMAC rows when AES-NI is unavailable, are refused"
        );
        for name in &refused {
            assert!(
                name.ends_with(b"-ETM".as_slice()) || !aes_available,
                "{name:?} is refused but is not an ETM row, so the profile's predicates changed"
            );
        }
        let got: Vec<*const c_char> = real[..kept.len()]
            .iter()
            .map(|r| r.algorithm_names)
            .collect();
        assert_eq!(
            got, kept,
            "the filter kept exactly the rows whose predicates accepted"
        );
        assert!(
            real[kept.len()].algorithm_names.is_null(),
            "the terminator is copied too"
        );
    }

    /// A `PROV_CIPHER_CTX` with every field zero, for the two hw tests above. Written out rather
    /// than `zeroed()` because `ProvCipherCtx` holds raw pointers and a hand-built zero keeps the
    /// tests free of the type's `Default`.
    fn zeroed_ctx() -> ProvCipherCtx {
        ProvCipherCtx {
            oiv: [0; GENERIC_BLOCK_SIZE],
            buf: [0; GENERIC_BLOCK_SIZE],
            iv: [0; GENERIC_BLOCK_SIZE],
            block: None,
            stream: ProvCipherStream { cbc: None },
            mode: 0,
            keylen: 0,
            ivlen: 0,
            blocksize: 0,
            bufsz: 0,
            cts_mode: 0,
            bits: 0,
            tlsversion: 0,
            tlsmac: core::ptr::null_mut(),
            alloced: 0,
            tlsmacsize: 0,
            removetlspad: 0,
            removetlsfixed: 0,
            num: 0,
            hw: core::ptr::null(),
            ks: core::ptr::null(),
            libctx: core::ptr::null_mut(),
        }
    }

    /// D1/D2 negative control: `OwnedCtx::new` hands `Drop` an all-zero block, so `hw` is NULL and
    /// the destructor body must be a no-op. Before the guard this test dereferenced NULL; it runs
    /// without the process-global allocator hook and asserts the zero state it is testing.
    #[test]
    fn a_zeroed_siv_context_drops_without_a_hardware_table() {
        let Some(siv) = OwnedCtx::<ProvAesSivCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        // SAFETY: `siv` owns a live, zero-initialised block of `ProvAesSivCtx` for this read.
        unsafe {
            let ctx = siv.as_ptr();
            assert!((*ctx).hw.is_null(), "the zero state has no hardware table");
            assert!((*ctx).ctr.is_null());
            assert!((*ctx).cbc.is_null());
            assert_eq!((*ctx).keylen, 0);
        }
        // `Drop` runs `ProvAesSivCtx::destroy_body` and the single cleansing block release. The
        // body must skip `hw->cleanup`; reaching here without a fault proves the null guard.
        drop(siv);

        let Some(gsiv) = OwnedCtx::<ProvAesGcmSivCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        // SAFETY: `gsiv` owns a live, zero-initialised block of `ProvAesGcmSivCtx` for this read.
        unsafe {
            let ctx = gsiv.as_ptr();
            assert!((*ctx).hw.is_null(), "the zero state has no hardware table");
            assert!((*ctx).ecb_ctx.is_null());
            assert!((*ctx).aad.is_null());
            assert_eq!((*ctx).aad_len, 0);
        }
        // `Drop` runs the AAD release (NULL, length 0), skips `hw->clean_ctx`, and releases the
        // block exactly once through `OwnedCtx`.
        drop(gsiv);
    }

    /// C183/C187 regression: the authority's `outsize < inl` check accepts a buffer that cannot
    /// hold the encrypting arm's padded output. With encryption and padding on, a nine-byte input
    /// produces `up8(9) + 8 == 24` bytes, so a 16-byte destination must be refused before the wrap
    /// function runs. The buffer is filled with a canary to prove nothing was written.
    #[test]
    fn aes_wrap_cipher_refuses_a_padded_output_extent() {
        let Some(wrap) = OwnedCtx::<ProvAesWrapCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let ctx = wrap.as_ptr().cast::<ProvCipherCtx>();
        // SAFETY: `wrap` owns a live, zero-initialised `ProvAesWrapCtx`; only the `bits` lane is
        // touched, and this frame has exclusive access to it.
        unsafe {
            bits_set(ctx, CTX_ENC, true);
            bits_set(ctx, CTX_PAD, true);
        }

        let input = [0x5au8; 9];
        let mut out = [0xaau8; 16];
        let mut outl = usize::MAX;
        // SAFETY: the context is live and the buffers are this frame's; `out` is deliberately
        // shorter than the padded output so the extent check must fire before any write.
        let ret = unsafe {
            aes_wrap_cipher(
                wrap.as_ptr().cast(),
                out.as_mut_ptr(),
                &mut outl,
                out.len(),
                input.as_ptr(),
                input.len(),
            )
        };
        assert_eq!(ret, 0, "an under-sized destination must be refused");
        assert_eq!(outl, usize::MAX, "the failure must not publish a length");
        assert!(
            out.iter().all(|&b| b == 0xaa),
            "the refusal must not write through the caller's buffer"
        );
    }

    /// The authority's size-query arm is `out == NULL` (`cipher_aes_wrp.c:203`), not a NULL
    /// input. The added extent check must not preempt it: a query carries no writable buffer, so
    /// `outsize` may be smaller than the would-be output. Both the no-padding (`inl + 8`) and the
    /// padded (`up8(inl) + 8`) query results are observed.
    #[test]
    fn aes_wrap_cipher_length_query_is_not_preempted() {
        let Some(wrap) = OwnedCtx::<ProvAesWrapCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let ctx = wrap.as_ptr().cast::<ProvCipherCtx>();
        // SAFETY: `wrap` owns a live context and this frame has exclusive access to its `bits`.
        unsafe { bits_set(ctx, CTX_ENC, true) };

        let input = [0x5au8; 9];
        let mut outl = 0usize;
        // No padding, eight-byte input: the authority's query answer is `inl + 8`.
        // SAFETY: `out` is NULL (the query arm) and `input` is readable for `inl`.
        let ret = unsafe {
            aes_wrap_cipher(
                wrap.as_ptr().cast(),
                ptr::null_mut(),
                &mut outl,
                8,
                input.as_ptr(),
                8,
            )
        };
        assert_eq!(ret, 1, "the size query must succeed");
        assert_eq!(outl, 16, "no-padding query answer is inl + 8");

        // Padding on, nine-byte input: the query answer is `up8(9) + 8 == 24`.
        // SAFETY: as above; this frame still owns the context exclusively.
        unsafe { bits_set(ctx, CTX_PAD, true) };
        let mut padded_outl = 0usize;
        // SAFETY: `out` is NULL (the query arm) and `input` is readable for `inl`.
        let ret = unsafe {
            aes_wrap_cipher(
                wrap.as_ptr().cast(),
                ptr::null_mut(),
                &mut padded_outl,
                9,
                input.as_ptr(),
                9,
            )
        };
        assert_eq!(ret, 1, "the padded size query must succeed");
        assert_eq!(padded_outl, 24, "padded query answer is up8(inl) + 8");
    }

    /// A NULL input is not a size query: the authority's helper returns 0 before any write or
    /// length check (`cipher_aes_wrp.c:174`). The added extent check must not turn that into an
    /// `OUTPUT_BUFFER_TOO_SMALL` error.
    #[test]
    fn aes_wrap_cipher_null_input_returns_zero() {
        let Some(wrap) = OwnedCtx::<ProvAesWrapCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let ctx = wrap.as_ptr().cast::<ProvCipherCtx>();
        // SAFETY: `wrap` owns a live context and this frame has exclusive access to its `bits`.
        unsafe { bits_set(ctx, CTX_ENC, true) };

        let mut out = [0xaau8; 16];
        let mut outl = usize::MAX;
        crate::runtime::err::ERR_clear_error();
        // SAFETY: `input` is NULL, which the contract permits; `out` is writable for `outsize`.
        let ret = unsafe {
            aes_wrap_cipher(
                wrap.as_ptr().cast(),
                out.as_mut_ptr(),
                &mut outl,
                8,
                ptr::null(),
                8,
            )
        };
        assert_eq!(ret, 0, "a NULL input returns 0, not a length");
        assert_eq!(
            crate::runtime::err::peek_last_reason(),
            0,
            "a NULL input must not raise an output-extent error"
        );
        assert!(
            out.iter().all(|&b| b == 0xaa),
            "a NULL input must not write through the caller's buffer"
        );
    }

    /// Error precedence: for an invalid no-padding input the authority reaches its own
    /// `INVALID_INPUT_LENGTH` (`cipher_aes_wrp.c:190`) before any write. The added extent check
    /// must not answer `OUTPUT_BUFFER_TOO_SMALL` first. The authority's `-1` becomes `SIZE_MAX` in
    /// `aes_wrap_cipher`'s `size_t len`, so the row answers success with `*outl = SIZE_MAX` while
    /// the error is queued -- the quirk the helper's own comment records.
    #[test]
    fn aes_wrap_cipher_keeps_invalid_input_error_precedence() {
        let Some(wrap) = OwnedCtx::<ProvAesWrapCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let ctx = wrap.as_ptr().cast::<ProvCipherCtx>();
        // SAFETY: `wrap` owns a live context; encryption without padding is the arm under test.
        unsafe {
            bits_set(ctx, CTX_ENC, true);
            bits_set(ctx, CTX_PAD, false);
        }

        let input = [0x5au8; 9];
        let mut out = [0xaau8; 16];
        let mut outl = 0usize;
        crate::runtime::err::ERR_clear_error();
        // SAFETY: the context is live and both buffers are this frame's. `outsize` passes the
        // authority's `outsize < inl` check, so the helper's validation arm is reached.
        let ret = unsafe {
            aes_wrap_cipher(
                wrap.as_ptr().cast(),
                out.as_mut_ptr(),
                &mut outl,
                9,
                input.as_ptr(),
                input.len(),
            )
        };
        assert_eq!(ret, 1, "the authority's SIZE_MAX arm reports success");
        assert_eq!(outl, usize::MAX, "the refused call publishes SIZE_MAX");
        assert_eq!(
            crate::runtime::err::peek_last_reason(),
            err_sites::PROV_CIPHER_AES_WRP_190.reason as core::ffi::c_ulong,
            "the helper's INVALID_INPUT_LENGTH must win over the extent check"
        );
        assert!(
            out.iter().all(|&b| b == 0xaa),
            "the refused call must not write through the caller's buffer"
        );
    }

    /// C516/C517 regression: the authority ends both set-MAC-key bodies with
    /// `OPENSSL_cleanse(hmac_key, sizeof(hmac_key))`. The scratch is supplied by this test so the
    /// post-call bytes are observable; they must all be zero, not the pre-filled canary.
    #[test]
    fn set_mac_key_cleanses_its_scratch() {
        let mac = [0x5au8; 48];

        let Some(sha1) = OwnedCtx::<ProvAesHmacSha1Ctx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let mut sha1_scratch = [0xaau8; 64];
        // SAFETY: `sha1` owns a live context and `mac`/`sha1_scratch` are this frame's buffers.
        unsafe {
            aesni_cbc_hmac_sha1_set_mac_key_body(
                sha1.as_ptr(),
                mac.as_ptr(),
                mac.len(),
                &mut sha1_scratch,
            );
        }
        assert_eq!(
            sha1_scratch, [0u8; 64],
            "the SHA-1 ipad/opad scratch must be cleansed before return"
        );

        let Some(sha256) = OwnedCtx::<ProvAesHmacSha256Ctx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let mut sha256_scratch = [0xaau8; 64];
        // SAFETY: `sha256` owns a live context and `mac`/`sha256_scratch` are this frame's buffers.
        unsafe {
            aesni_cbc_hmac_sha256_set_mac_key_body(
                sha256.as_ptr(),
                mac.as_ptr(),
                mac.len(),
                &mut sha256_scratch,
            );
        }
        assert_eq!(
            sha256_scratch, [0u8; 64],
            "the SHA-256 ipad/opad scratch must be cleansed before return"
        );
    }

    /// C122/C123/C126/C132 regression: `IMPLEMENT_CIPHER_HW_COPYCTX` is `*dctx = *sctx`, which is
    /// defined for `dst == src`. The crate's `ptr::copy` must keep that property while still
    /// repairing the destination's key-schedule pointer.
    #[test]
    fn copyctx_self_copy_is_defined() {
        let Some(aes) = OwnedCtx::<ProvAesCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let aes_ctx = aes.as_ptr().cast::<ProvCipherCtx>();
        // SAFETY: `aes` owns a live `ProvAesCtx`; a self-copy is the case under test.
        unsafe {
            cipher_hw_aes_copyctx(aes_ctx, aes_ctx);
            assert_eq!(
                (*aes_ctx.cast::<ProvAesCtx>()).base.ks,
                ptr::addr_of!((*aes_ctx.cast::<ProvAesCtx>()).ks.ks).cast()
            );
        }

        let Some(tdes) = OwnedCtx::<ProvTdesCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let tdes_ctx = tdes.as_ptr().cast::<ProvCipherCtx>();
        // SAFETY: `tdes` owns a live `ProvTdesCtx`; a self-copy is the case under test.
        unsafe {
            cipher_hw_tdes_copyctx(tdes_ctx, tdes_ctx);
            assert_eq!(
                (*tdes_ctx.cast::<ProvTdesCtx>()).base.ks,
                ptr::addr_of!((*tdes_ctx.cast::<ProvTdesCtx>()).tks).cast()
            );
        }
    }

    /// The eight legacy `CipherDestroy` bodies are all `ossl_cipher_generic_reset_ctx`: their
    /// only releasable member is `base.tlsmac`, and `reset_ctx` tests `base.alloced` before
    /// touching it. An all-zero block is therefore a valid input whose release is a no-op. This
    /// runs each body directly on the zero state (then again through `Drop`) so the witness is
    /// executed, not asserted from the table.
    #[test]
    fn every_legacy_cipher_destroy_body_is_zero_valid() {
        macro_rules! zero_valid {
            ($t:ty) => {{
                let Some(ctx) = OwnedCtx::<$t>::new() else {
                    panic!("CRYPTO_zalloc answered NULL");
                };
                let p = ctx.as_ptr();
                // SAFETY: `ctx` owns a live, freshly zeroed `$t`; the trait contract is satisfied.
                unsafe { <$t as CipherDestroy>::destroy_body(p) };
                // SAFETY: `p` is still owned by `ctx` and has not been released.
                unsafe {
                    assert_eq!((*p).base.alloced, 0, "the zero state has nothing allocated");
                    assert!(
                        (*p).base.tlsmac.is_null(),
                        "the zero state owns no TLS-MAC block"
                    );
                }
                // `Drop` runs the same body again: with `alloced == 0` it must stay a no-op.
                drop(ctx);
            }};
        }

        zero_valid!(legacy::ProvCastCtx);
        zero_valid!(legacy::ProvBlowfishCtx);
        zero_valid!(legacy::ProvIdeaCtx);
        zero_valid!(legacy::ProvSeedCtx);
        zero_valid!(legacy::ProvRc2Ctx);
        zero_valid!(legacy::ProvRc4Ctx);
        zero_valid!(legacy::ProvDesCtx);
        zero_valid!(legacy::ProvRc4HmacMd5Ctx);
    }

    /// C463/C464: a duplicate onto its own block would clear the source's embedded SIV pointers
    /// after the copy. A zeroed context would also fail later in `ossl_siv128_copy_ctx`, so this
    /// test installs a real `cipher_ctx` sentinel: the guard must return before clearing it, which
    /// distinguishes the guard from the incidental failure of the zero state.
    #[test]
    fn siv_dupctx_refuses_a_self_duplicate() {
        let Some(siv) = OwnedCtx::<ProvAesSivCtx>::new() else {
            panic!("CRYPTO_zalloc answered NULL");
        };
        let ctx = siv.as_ptr();
        // SAFETY: `ctx` is a live, zero-initialised context owned by `siv`.
        let sentinel = EVP_CIPHER_CTX_new();
        assert!(!sentinel.is_null(), "the sentinel context must allocate");
        // SAFETY: `ctx` is live and this frame has exclusive access; the sentinel is a real
        // `EVP_CIPHER_CTX` the guard must leave untouched.
        unsafe { (*ctx).siv.cipher_ctx = sentinel };

        // SAFETY: `siv` owns a live context; the identity arm reads only addresses and must not
        // touch the embedded state.
        let ret = unsafe { aes_siv_dupctx(ctx.cast(), ctx.cast()) };
        assert_eq!(ret, 0, "a self-duplicate must be refused");
        // SAFETY: `ctx` is still live and owned by `siv`.
        let observed = unsafe { (*ctx).siv.cipher_ctx };
        assert_eq!(
            observed, sentinel,
            "the guard must return before clearing the source's embedded context"
        );
        // SAFETY: the sentinel is this frame's allocation and has not been handed out.
        unsafe { EVP_CIPHER_CTX_free(sentinel) };
    }

    /// C463/C464 failure arm: `aes_siv_dupctx` takes the two cipher references before
    /// `ossl_siv128_copy_ctx`, and that function returns 0 on an unarmed source `cipher_ctx`
    /// (`EVP_CIPHER_CTX_copy` refuses a NULL `in->cipher`). The failure path must release exactly
    /// the two references it took — the refcounts returning to 1 prove both the release and the
    /// absence of a second release (a double free would drive one to 0 and destroy the dummy).
    #[test]
    fn siv_dupctx_failure_releases_only_the_refs_it_acquired() {
        use core::sync::atomic::{AtomicI32, Ordering};

        fn dummy_dynamic_cipher() -> EvpCipher {
            // SAFETY: `EvpCipher` is a `#[repr(C)]` record of raw pointers, function options and
            // an `AtomicI32`; the all-zero image is valid, and the two fields written below are
            // the ones `EVP_CIPHER_up_ref`/`free` inspect.
            let mut cipher: EvpCipher = unsafe { core::mem::zeroed() };
            // `EVP_ORIG_DYNAMIC` is `0` (`include/crypto/evp.h`, and private to `evp::cipher`).
            cipher.origin = 0;
            cipher.refcnt = AtomicI32::new(1);
            cipher
        }

        let _g = crate::test_support::lock_global_state();
        let cbc = Box::new(dummy_dynamic_cipher());
        let ctr = Box::new(dummy_dynamic_cipher());
        // SAFETY: a source `PROV_AES_SIV_CTX`; the all-zero image is the state `OwnedCtx::new`
        // produces, and every field the duplicate reads is written below.
        let mut src: ProvAesSivCtx = unsafe { core::mem::zeroed() };
        let unarmed = EVP_CIPHER_CTX_new();
        assert!(
            !unarmed.is_null(),
            "the unarmed source context must allocate"
        );
        src.hw = &AES_SIV_HW;
        src.cbc = (&*cbc as *const EvpCipher).cast_mut();
        src.ctr = (&*ctr as *const EvpCipher).cast_mut();
        // An unarmed `EVP_CIPHER_CTX` (`cipher == NULL`) makes `ossl_siv128_copy_ctx` return 0
        // **after** `aes_siv_dupctx` has taken both cipher references.
        src.siv.cipher_ctx = unarmed;

        // SAFETY: `src` is a live root for the duration of the call; its `hw` and cipher pointers
        // are installed above.
        let dup = unsafe { siv_dupctx((&mut src as *mut ProvAesSivCtx).cast()) };
        assert!(
            dup.is_null(),
            "the duplicate must be refused when the embedded copy fails"
        );
        assert_eq!(
            cbc.refcnt.load(Ordering::Acquire),
            1,
            "the CBC reference taken before the failure came back"
        );
        assert_eq!(
            ctr.refcnt.load(Ordering::Acquire),
            1,
            "the CTR reference taken before the failure came back"
        );
        // SAFETY: `unarmed` is this frame's allocation and the duplicate did not take it.
        unsafe { EVP_CIPHER_CTX_free(unarmed) };
    }

    // -------------------------------------------------------------------------------------
    // AES-CCM and ChaCha20-Poly1305: the AEAD cluster's vectors and adversarial cases
    // -------------------------------------------------------------------------------------

    fn hex_bytes(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "hex strings are byte-aligned");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// NIST CAVS AES-CCM, as pinned in the authority's own test data
    /// (`forensics/authorities/src/openssl-3.5.9/test/recipes/30-test_evp_data/evpciph_aes_ccm_cavs.txt:1692-1699`):
    /// `K = f9fdca4a..7571`, `N = 5a8aa485c316e9` (so `L = 8`), a 28-byte AAD, a 24-byte
    /// plaintext, `M = 4`, `C = 6be31860..d65b3`, `T = 38f125fa`.
    ///
    /// Both directions run, so neither the tag emission nor the tag check can drift without the
    /// comparison failing.
    #[test]
    fn aes_ccm_cavs_aad_and_message_is_byte_exact() {
        let key = hex_bytes("f9fdca4ac64fe7f014de0f43039c7571");
        let nonce = hex_bytes("5a8aa485c316e9");
        let aad = hex_bytes("3796cf51b8726652a4204733b8fbb047cf00fb91a9837e22ec22b1a268f88e2c");
        let pt = hex_bytes("a265480ca88d5f536db0dc6abc40faf0d05be7a966977768");
        let want_ct = hex_bytes("6be31860ca271ef448de8f8d8b39346daf4b81d7e92d65b3");
        let want_tag = hex_bytes("38f125fa");

        // SAFETY: every pointer below is a live local of this frame for the duration of the call,
        // each buffer is sized by its own slice, and the context is freed exactly once.
        unsafe {
            let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
            assert!(!ctx.is_null(), "the AES-CCM context must allocate");
            // A tag *length* with a NULL data pointer is how `M` is set on the encrypting side.
            // The tag length must reach the mode context, which `ccm_generic_aes_initkey`
            // initialises from `ctx->m`; `ccm_init` applies its parameter list *after* the key
            // (`ciphercommon_ccm.c:484-489`), so the parameter has to arrive first -- exactly the
            // order `EVP_CIPHER_CTX_ctrl(EVP_CTRL_AEAD_SET_TAG, 4, NULL)` before init produces.
            let mut tag_len = param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG);
            tag_len.data_size = 4;
            let params = [tag_len, END];
            assert_eq!(
                ossl_ccm_set_ctx_params(ctx, params.as_ptr()),
                1,
                "tag length"
            );
            assert_eq!(
                ossl_ccm_einit(
                    ctx,
                    key.as_ptr(),
                    key.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    ptr::null(),
                ),
                1,
                "init"
            );
            let mut outl = 0usize;
            // AES-CCM requires the message length before AAD (`ciphercommon_ccm.c:419-421`),
            // which `EVP_EncryptUpdate(ctx, NULL, &outl, NULL, len)` reaches through the update
            // entry point, not the one-shot `ossl_ccm_cipher`.
            assert_eq!(
                ossl_ccm_stream_update(
                    ctx,
                    ptr::null_mut(),
                    &mut outl,
                    pt.len(),
                    ptr::null(),
                    pt.len()
                ),
                1,
                "message length"
            );
            assert_eq!(
                ossl_ccm_cipher(
                    ctx,
                    ptr::null_mut(),
                    &mut outl,
                    aad.len(),
                    aad.as_ptr(),
                    aad.len()
                ),
                1,
                "AAD"
            );
            let mut ct = vec![0u8; pt.len()];
            assert_eq!(
                ossl_ccm_cipher(
                    ctx,
                    ct.as_mut_ptr(),
                    &mut outl,
                    ct.len(),
                    pt.as_ptr(),
                    pt.len()
                ),
                1,
                "encrypt"
            );
            assert_eq!(outl, pt.len());
            assert_eq!(
                ossl_ccm_cipher(ctx, ptr::null_mut(), &mut outl, 0, ptr::null(), 0),
                1,
                "finish"
            );
            let mut tag = [0u8; 4];
            let mut get = [
                param_octet_string_with(OSSL_CIPHER_PARAM_AEAD_TAG, tag.as_mut_ptr().cast(), 4),
                END,
            ];
            assert_eq!(ossl_ccm_get_ctx_params(ctx, get.as_mut_ptr()), 1, "get tag");
            assert_eq!(
                ct.as_slice(),
                want_ct.as_slice(),
                "CAVS AAD+message ciphertext"
            );
            assert_eq!(tag.as_slice(), want_tag.as_slice(), "CAVS AAD+message tag");
            aes_ccm_freectx(ctx);

            // The decrypting side takes the tag as an input parameter.
            let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
            assert!(!ctx.is_null());
            let mut supplied = want_tag.clone();
            let params = [
                param_octet_string_with(
                    OSSL_CIPHER_PARAM_AEAD_TAG,
                    supplied.as_mut_ptr().cast(),
                    supplied.len(),
                ),
                END,
            ];
            assert_eq!(ossl_ccm_set_ctx_params(ctx, params.as_ptr()), 1, "tag");
            assert_eq!(
                ossl_ccm_dinit(
                    ctx,
                    key.as_ptr(),
                    key.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    ptr::null(),
                ),
                1,
                "dinit"
            );
            let mut outl = 0usize;
            assert_eq!(
                ossl_ccm_stream_update(
                    ctx,
                    ptr::null_mut(),
                    &mut outl,
                    pt.len(),
                    ptr::null(),
                    pt.len()
                ),
                1,
                "message length"
            );
            assert_eq!(
                ossl_ccm_cipher(
                    ctx,
                    ptr::null_mut(),
                    &mut outl,
                    aad.len(),
                    aad.as_ptr(),
                    aad.len()
                ),
                1,
                "AAD"
            );
            let mut out = vec![0u8; pt.len()];
            assert_eq!(
                ossl_ccm_cipher(
                    ctx,
                    out.as_mut_ptr(),
                    &mut outl,
                    out.len(),
                    want_ct.as_ptr(),
                    want_ct.len()
                ),
                1,
                "decrypt"
            );
            assert_eq!(outl, pt.len());
            assert_eq!(out.as_slice(), pt.as_slice(), "CAVS AAD+message plaintext");
            assert_eq!(
                ossl_ccm_cipher(ctx, ptr::null_mut(), &mut outl, 0, ptr::null(), 0),
                1,
                "finish"
            );
            aes_ccm_freectx(ctx);
        }
    }

    /// A tag mismatch must answer `0`, leave `*outl` at zero, and leave **no plaintext** in the
    /// caller's buffer: `ossl_ccm_generic_auth_decrypt` cleanses it, which is an observable effect
    /// of the authority's own design and not an added one.
    #[test]
    fn aes_ccm_tampered_tag_writes_no_plaintext() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 7];
        let aad = [0x33u8; 16];
        let pt = *b"sixteen bytes!!!";

        // SAFETY: as above; all buffers are frame locals.
        unsafe {
            let mut ct = [0u8; 16];
            let mut tag = [0u8; 16];
            {
                let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
                assert!(!ctx.is_null());
                let mut tag_len = param_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG);
                tag_len.data_size = 16;
                let params = [tag_len, END];
                assert_eq!(ossl_ccm_set_ctx_params(ctx, params.as_ptr()), 1);
                assert_eq!(
                    ossl_ccm_einit(ctx, key.as_ptr(), 16, nonce.as_ptr(), 7, ptr::null()),
                    1
                );
                let mut outl = 0usize;
                assert_eq!(
                    ossl_ccm_stream_update(
                        ctx,
                        ptr::null_mut(),
                        &mut outl,
                        pt.len(),
                        ptr::null(),
                        pt.len()
                    ),
                    1,
                    "message length"
                );
                assert_eq!(
                    ossl_ccm_cipher(
                        ctx,
                        ptr::null_mut(),
                        &mut outl,
                        aad.len(),
                        aad.as_ptr(),
                        aad.len()
                    ),
                    1
                );
                assert_eq!(
                    ossl_ccm_cipher(
                        ctx,
                        ct.as_mut_ptr(),
                        &mut outl,
                        ct.len(),
                        pt.as_ptr(),
                        pt.len()
                    ),
                    1
                );
                assert_eq!(
                    ossl_ccm_cipher(ctx, ptr::null_mut(), &mut outl, 0, ptr::null(), 0),
                    1
                );
                let mut get = [
                    param_octet_string_with(
                        OSSL_CIPHER_PARAM_AEAD_TAG,
                        tag.as_mut_ptr().cast(),
                        16,
                    ),
                    END,
                ];
                assert_eq!(ossl_ccm_get_ctx_params(ctx, get.as_mut_ptr()), 1);
                aes_ccm_freectx(ctx);
            }
            tag[0] ^= 0x01;

            let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
            assert!(!ctx.is_null());
            let params = [
                param_octet_string_with(
                    OSSL_CIPHER_PARAM_AEAD_TAG,
                    tag.as_mut_ptr().cast(),
                    tag.len(),
                ),
                END,
            ];
            assert_eq!(ossl_ccm_set_ctx_params(ctx, params.as_ptr()), 1);
            assert_eq!(
                ossl_ccm_dinit(ctx, key.as_ptr(), 16, nonce.as_ptr(), 7, ptr::null()),
                1
            );
            let mut outl = 0usize;
            assert_eq!(
                ossl_ccm_stream_update(
                    ctx,
                    ptr::null_mut(),
                    &mut outl,
                    ct.len(),
                    ptr::null(),
                    ct.len()
                ),
                1,
                "message length"
            );
            assert_eq!(
                ossl_ccm_cipher(
                    ctx,
                    ptr::null_mut(),
                    &mut outl,
                    aad.len(),
                    aad.as_ptr(),
                    aad.len()
                ),
                1
            );
            let mut out = [0xa5u8; 16];
            assert_eq!(
                ossl_ccm_cipher(
                    ctx,
                    out.as_mut_ptr(),
                    &mut outl,
                    out.len(),
                    ct.as_ptr(),
                    ct.len()
                ),
                0,
                "a flipped tag must be refused"
            );
            assert_eq!(outl, 0, "a refused decrypt reports no output");
            assert_eq!(out, [0u8; 16], "the staged plaintext must be cleansed");
            aes_ccm_freectx(ctx);
        }
    }

    /// CCM's tag window is `[4, 16]` and even (`ciphercommon_ccm.c:190`); a three-byte tag is a
    /// truncated tag and is refused at init, before any record is processed.
    #[test]
    fn aes_ccm_tag_shorter_than_four_bytes_is_refused() {
        // SAFETY: frame locals only; `params` borrows `short` for the call's duration.
        unsafe {
            let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
            assert!(!ctx.is_null());
            let mut short = [0u8; 3];
            let params = [
                param_octet_string_with(
                    OSSL_CIPHER_PARAM_AEAD_TAG,
                    short.as_mut_ptr().cast(),
                    short.len(),
                ),
                END,
            ];
            assert_eq!(
                ossl_ccm_set_ctx_params(ctx, params.as_ptr()),
                0,
                "a three-byte CCM tag must be refused"
            );
            aes_ccm_freectx(ctx);
        }
    }

    /// The TLS 1.2 record shape: no explicit IV in the AAD length on encrypt, `8 + payload + 12`
    /// on decrypt, in-place operation only. Covers a zero-length payload, a too-small record and a
    /// maximum-size (16384-byte) payload.
    #[test]
    fn aes_ccm_tls_record_round_trip_and_limits() {
        fn aad13(payload_len: usize) -> [u8; 13] {
            let mut a = [0u8; 13];
            a[8] = 0x17;
            a[9] = 0x03;
            a[10] = 0x03;
            a[11] = (payload_len >> 8) as u8;
            a[12] = payload_len as u8;
            a
        }

        // SAFETY: every buffer is a frame local sized by its slice; the context is freed once per
        // direction, and the in-place contract (`out == in`) is satisfied by construction.
        unsafe {
            for plen in [0usize, 16, 16384] {
                let key = [0x5au8; 16];
                let fixed = [0x01u8, 0x02, 0x03, 0x04];
                let pt: Vec<u8> = (0..plen).map(|i| (i * 7) as u8).collect();
                let mut rec = vec![0u8; 8 + plen + 12];
                rec[8..8 + plen].copy_from_slice(&pt);

                let mut ivlen = 12usize;
                let mut ivlen_param = param_size_t(OSSL_CIPHER_PARAM_IVLEN);
                ivlen_param.data = (&mut ivlen as *mut usize).cast();
                let mut aad = aad13(8 + plen);
                let params = [
                    ivlen_param,
                    param_octet_string_with(
                        OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
                        aad.as_mut_ptr().cast(),
                        aad.len(),
                    ),
                    param_octet_string_with(
                        OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED,
                        fixed.as_ptr().cast_mut().cast(),
                        fixed.len(),
                    ),
                    END,
                ];
                let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
                assert!(!ctx.is_null());
                assert_eq!(
                    ossl_ccm_einit(ctx, key.as_ptr(), 16, ptr::null(), 0, params.as_ptr()),
                    1,
                    "TLS init (plen={plen})"
                );
                let mut outl = 0usize;
                assert_eq!(
                    ossl_ccm_cipher(
                        ctx,
                        rec.as_mut_ptr(),
                        &mut outl,
                        rec.len(),
                        rec.as_ptr(),
                        rec.len()
                    ),
                    1,
                    "TLS encrypt (plen={plen})"
                );
                assert_eq!(outl, rec.len());
                aes_ccm_freectx(ctx);

                // The record's last twelve bytes are the tag; decrypt rewrites only the payload.
                let mut aad_dec = aad13(rec.len());
                let params_dec = [
                    ivlen_param,
                    param_octet_string_with(
                        OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
                        aad_dec.as_mut_ptr().cast(),
                        aad_dec.len(),
                    ),
                    param_octet_string_with(
                        OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED,
                        fixed.as_ptr().cast_mut().cast(),
                        fixed.len(),
                    ),
                    END,
                ];
                let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
                assert!(!ctx.is_null());
                assert_eq!(
                    ossl_ccm_dinit(ctx, key.as_ptr(), 16, ptr::null(), 0, params_dec.as_ptr()),
                    1,
                    "TLS dinit (plen={plen})"
                );
                let mut outl = 0usize;
                assert_eq!(
                    ossl_ccm_cipher(
                        ctx,
                        rec.as_mut_ptr(),
                        &mut outl,
                        rec.len(),
                        rec.as_ptr(),
                        rec.len()
                    ),
                    1,
                    "TLS decrypt (plen={plen})"
                );
                // `ossl_ccm_cipher` answers the **input** length on both sides
                // (`ciphercommon_ccm.c:330`); `ccm_tls_cipher`'s own `padlen` is overwritten by
                // its caller, so the record length is what the dispatch reports.
                assert_eq!(outl, rec.len(), "decrypt reports the record length");
                assert_eq!(&rec[8..8 + plen], pt.as_slice(), "round trip (plen={plen})");
                aes_ccm_freectx(ctx);
            }

            // One byte short of `explicit IV + tag`: refused without output.
            let mut short = [0u8; 8 + 12 - 1];
            let mut ivlen = 12usize;
            let mut ivlen_param = param_size_t(OSSL_CIPHER_PARAM_IVLEN);
            ivlen_param.data = (&mut ivlen as *mut usize).cast();
            let fixed = [0x01u8, 0x02, 0x03, 0x04];
            let mut aad = aad13(short.len());
            let params = [
                ivlen_param,
                param_octet_string_with(
                    OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
                    aad.as_mut_ptr().cast(),
                    aad.len(),
                ),
                param_octet_string_with(
                    OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED,
                    fixed.as_ptr().cast_mut().cast(),
                    fixed.len(),
                ),
                END,
            ];
            let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
            assert!(!ctx.is_null());
            assert_eq!(
                ossl_ccm_einit(
                    ctx,
                    [0x5au8; 16].as_ptr(),
                    16,
                    ptr::null(),
                    0,
                    params.as_ptr()
                ),
                1
            );
            let mut outl = 0usize;
            assert_eq!(
                ossl_ccm_cipher(
                    ctx,
                    short.as_mut_ptr(),
                    &mut outl,
                    short.len(),
                    short.as_ptr(),
                    short.len()
                ),
                0,
                "a record shorter than explicit IV + tag is refused"
            );
            assert_eq!(outl, 0);
            aes_ccm_freectx(ctx);

            // A decryption AAD whose length field is shorter than the tag is refused at init.
            let ctx = aes_ccm_newctx(ptr::null_mut(), 128);
            assert!(!ctx.is_null());
            let mut aad_trunc = aad13(11);
            let mut ivlen = 12usize;
            let mut ivlen_param = param_size_t(OSSL_CIPHER_PARAM_IVLEN);
            ivlen_param.data = (&mut ivlen as *mut usize).cast();
            let params = [
                ivlen_param,
                param_octet_string_with(
                    OSSL_CIPHER_PARAM_AEAD_TLS1_AAD,
                    aad_trunc.as_mut_ptr().cast(),
                    aad_trunc.len(),
                ),
                END,
            ];
            assert_eq!(
                ossl_ccm_dinit(
                    ctx,
                    [0x5au8; 16].as_ptr(),
                    16,
                    ptr::null(),
                    0,
                    params.as_ptr()
                ),
                0,
                "an AAD length below the explicit IV must be refused"
            );
            aes_ccm_freectx(ctx);
        }
    }

    /// **RFC 8439 §2.8.2** for ChaCha20-Poly1305, driven through the generic (non-TLS) provider
    /// path: `K = 808182..9f`, `N = 070000004041424344454647`, `A = 50515253c0c1c2c3c4c5c6c7`,
    /// 114 bytes of plaintext, and the RFC's ciphertext and tag.
    #[test]
    fn chacha20_poly1305_rfc8439_is_byte_exact() {
        let key = hex_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = hex_bytes("070000004041424344454647");
        let aad = hex_bytes("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let want_ct = hex_bytes(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );
        let want_tag = hex_bytes("1ae10b594f09e26a7e902ecbd0600691");
        assert_eq!(pt.len(), 114);

        // SAFETY: frame-local buffers only; the context is freed once per direction.
        unsafe {
            let ctx = chacha20_poly1305_newctx(ptr::null_mut());
            assert!(!ctx.is_null());
            assert_eq!(
                chacha20_poly1305_einit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                1
            );
            let mut outl = 0usize;
            assert_eq!(
                chacha20_poly1305_cipher(
                    ctx,
                    ptr::null_mut(),
                    &mut outl,
                    aad.len(),
                    aad.as_ptr(),
                    aad.len()
                ),
                1
            );
            let mut ct = vec![0u8; pt.len()];
            assert_eq!(
                chacha20_poly1305_cipher(
                    ctx,
                    ct.as_mut_ptr(),
                    &mut outl,
                    ct.len(),
                    pt.as_ptr(),
                    pt.len()
                ),
                1
            );
            assert_eq!(outl, pt.len());
            assert_eq!(
                chacha20_poly1305_final(ctx, ptr::null_mut(), &mut outl, 0),
                1
            );
            let mut tag = [0u8; 16];
            let mut get = [
                param_octet_string_with(OSSL_CIPHER_PARAM_AEAD_TAG, tag.as_mut_ptr().cast(), 16),
                END,
            ];
            assert_eq!(chacha20_poly1305_get_ctx_params(ctx, get.as_mut_ptr()), 1);
            assert_eq!(ct, want_ct, "RFC 8439 §2.8.2 ciphertext");
            assert_eq!(tag.to_vec(), want_tag, "RFC 8439 §2.8.2 tag");
            chacha20_poly1305_freectx(ctx);

            let ctx = chacha20_poly1305_newctx(ptr::null_mut());
            assert!(!ctx.is_null());
            let mut supplied = want_tag.clone();
            let params = [
                param_octet_string_with(
                    OSSL_CIPHER_PARAM_AEAD_TAG,
                    supplied.as_mut_ptr().cast(),
                    supplied.len(),
                ),
                END,
            ];
            assert_eq!(
                chacha20_poly1305_dinit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, params.as_ptr()),
                1
            );
            let mut outl = 0usize;
            assert_eq!(
                chacha20_poly1305_cipher(
                    ctx,
                    ptr::null_mut(),
                    &mut outl,
                    aad.len(),
                    aad.as_ptr(),
                    aad.len()
                ),
                1
            );
            let mut out = vec![0u8; want_ct.len()];
            assert_eq!(
                chacha20_poly1305_cipher(
                    ctx,
                    out.as_mut_ptr(),
                    &mut outl,
                    out.len(),
                    want_ct.as_ptr(),
                    want_ct.len()
                ),
                1
            );
            assert_eq!(out, pt.to_vec(), "RFC 8439 §2.8.2 plaintext");
            assert_eq!(
                chacha20_poly1305_final(ctx, ptr::null_mut(), &mut outl, 0),
                1
            );
            chacha20_poly1305_freectx(ctx);
        }
    }

    /// The TLS record path of ChaCha20-Poly1305. The payload keystream is RFC 8439 §2.8.2's, so
    /// the ciphertext is that vector exactly; the tag is recomputed at the primitive layer because
    /// the TLS AAD is sixteen bytes (thirteen plus three zero pads) while the length block declares
    /// thirteen -- the authority's own framing, pinned here rather than assumed.
    #[test]
    fn chacha20_poly1305_tls_record_round_trip_and_limits() {
        fn tls_aad(len: usize) -> [u8; 13] {
            let mut a = [0u8; 13];
            a[8] = 0x17;
            a[9] = 0x03;
            a[10] = 0x03;
            a[11] = (len >> 8) as u8;
            a[12] = len as u8;
            a
        }

        fn expected_tag(key: &[u8], nonce: &[u8; 12], aad: &[u8; 13], ct: &[u8]) -> [u8; 16] {
            // SAFETY: every pointer is a live frame local; the counter block is the RFC 8439
            // little-endian layout and each buffer is sized by its own slice.
            unsafe {
                let mut iv = [0u8; 16];
                iv[4..].copy_from_slice(nonce);
                let mut words = [0u32; 4];
                for i in 0..4 {
                    words[i] = crate::chacha::u8tou32(&iv[i * 4..i * 4 + 4]);
                }
                let mut block = [0u8; 64];
                crate::chacha::ChaCha20_ctr32(
                    block.as_mut_ptr(),
                    CHACHA20_POLY1305_ZERO.as_ptr(),
                    block.len(),
                    key.as_ptr().cast(),
                    words.as_ptr(),
                );
                let mut poly = core::mem::MaybeUninit::<crate::mac::poly1305::Poly1305>::uninit();
                crate::mac::poly1305::Poly1305_Init(poly.as_mut_ptr(), block.as_ptr());
                let mut aad16 = [0u8; 16];
                aad16[..13].copy_from_slice(aad);
                crate::mac::poly1305::Poly1305_Update(
                    poly.as_mut_ptr(),
                    aad16.as_ptr(),
                    aad16.len(),
                );
                crate::mac::poly1305::Poly1305_Update(poly.as_mut_ptr(), ct.as_ptr(), ct.len());
                // Poly1305 pads each half to a sixteen-byte boundary, and the provider hashes
                // the ciphertext plus its zero pad as one contiguous run.
                let pad =
                    (POLY1305_BLOCK_SIZE - ct.len() % POLY1305_BLOCK_SIZE) % POLY1305_BLOCK_SIZE;
                if pad != 0 {
                    crate::mac::poly1305::Poly1305_Update(
                        poly.as_mut_ptr(),
                        CHACHA20_POLY1305_ZERO.as_ptr(),
                        pad,
                    );
                }
                let mut tail = [0u8; 16];
                tail[..8].copy_from_slice(&13u64.to_le_bytes());
                tail[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
                crate::mac::poly1305::Poly1305_Update(poly.as_mut_ptr(), tail.as_ptr(), tail.len());
                let mut tag = [0u8; 16];
                crate::mac::poly1305::Poly1305_Final(poly.as_mut_ptr(), tag.as_mut_ptr());
                tag
            }
        }

        let key = hex_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce: [u8; 12] = hex_bytes("070000004041424344454647").try_into().unwrap();
        let rfc_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let want_ct = hex_bytes(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );

        // SAFETY: frame-local buffers; each context is freed once.
        unsafe {
            let mut rec = vec![0u8; rfc_pt.len() + 16];
            rec[..rfc_pt.len()].copy_from_slice(rfc_pt);
            let mut aad = tls_aad(rfc_pt.len());
            let ctx = chacha20_poly1305_newctx(ptr::null_mut());
            assert!(!ctx.is_null());
            assert_eq!(
                chacha20_poly1305_einit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                1
            );
            assert_eq!(
                chacha_poly1305_tls_init(ctx.cast(), aad.as_mut_ptr(), aad.len()),
                16,
                "the TLS AAD pad is the sixteen-byte Poly1305 block"
            );
            let mut outl = 0usize;
            assert_eq!(
                chacha20_poly1305_tls_cipher(
                    ctx.cast(),
                    rec.as_mut_ptr(),
                    &mut outl,
                    rec.as_ptr(),
                    rec.len()
                ),
                1
            );
            assert_eq!(outl, rec.len());
            assert_eq!(
                &rec[..rfc_pt.len()],
                want_ct.as_slice(),
                "RFC 8439 §2.8.2 ciphertext"
            );
            assert_eq!(
                &rec[rfc_pt.len()..],
                expected_tag(&key, &nonce, &aad, &want_ct).as_slice(),
                "the TLS framing's tag"
            );
            chacha20_poly1305_freectx(ctx);

            // Decrypt: the AAD's length field carries payload + tag.
            let mut aad_dec = tls_aad(rfc_pt.len() + 16);
            let ctx = chacha20_poly1305_newctx(ptr::null_mut());
            assert!(!ctx.is_null());
            assert_eq!(
                chacha20_poly1305_dinit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                1
            );
            assert_eq!(
                chacha_poly1305_tls_init(ctx.cast(), aad_dec.as_mut_ptr(), aad_dec.len()),
                16
            );
            let mut outl = 0usize;
            assert_eq!(
                chacha20_poly1305_tls_cipher(
                    ctx.cast(),
                    rec.as_mut_ptr(),
                    &mut outl,
                    rec.as_ptr(),
                    rec.len()
                ),
                1
            );
            assert_eq!(outl, rfc_pt.len());
            assert_eq!(&rec[..rfc_pt.len()], rfc_pt.as_slice());
            chacha20_poly1305_freectx(ctx);
        }

        // Zero-length payload, maximum-size payload and a truncated tag.
        for plen in [0usize, 16384] {
            // SAFETY: as above.
            unsafe {
                let pt: Vec<u8> = (0..plen).map(|i| (i * 3) as u8).collect();
                let mut rec = vec![0u8; plen + 16];
                rec[..plen].copy_from_slice(&pt);
                let mut aad = tls_aad(plen);
                let ctx = chacha20_poly1305_newctx(ptr::null_mut());
                assert!(!ctx.is_null());
                assert_eq!(
                    chacha20_poly1305_einit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                    1
                );
                assert_eq!(
                    chacha_poly1305_tls_init(ctx.cast(), aad.as_mut_ptr(), 13),
                    16
                );
                let mut outl = 0usize;
                assert_eq!(
                    chacha20_poly1305_tls_cipher(
                        ctx.cast(),
                        rec.as_mut_ptr(),
                        &mut outl,
                        rec.as_ptr(),
                        rec.len()
                    ),
                    1,
                    "encrypt (plen={plen})"
                );
                chacha20_poly1305_freectx(ctx);

                let mut aad_dec = tls_aad(plen + 16);
                let ctx = chacha20_poly1305_newctx(ptr::null_mut());
                assert!(!ctx.is_null());
                assert_eq!(
                    chacha20_poly1305_dinit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                    1
                );
                assert_eq!(
                    chacha_poly1305_tls_init(ctx.cast(), aad_dec.as_mut_ptr(), 13),
                    16
                );
                let mut outl = 0usize;
                assert_eq!(
                    chacha20_poly1305_tls_cipher(
                        ctx.cast(),
                        rec.as_mut_ptr(),
                        &mut outl,
                        rec.as_ptr(),
                        rec.len()
                    ),
                    1,
                    "decrypt (plen={plen})"
                );
                assert_eq!(outl, plen);
                assert_eq!(&rec[..plen], pt.as_slice(), "round trip (plen={plen})");
                chacha20_poly1305_freectx(ctx);
            }
        }

        // A record one tag byte short is a truncated tag: `aead_cipher` refuses it before the
        // cipher sees a payload, and the output length stays zero.
        // SAFETY: as above.
        unsafe {
            let mut rec = vec![0u8; 16 + 15];
            let mut aad = tls_aad(16);
            let ctx = chacha20_poly1305_newctx(ptr::null_mut());
            assert!(!ctx.is_null());
            assert_eq!(
                chacha20_poly1305_dinit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                1
            );
            assert_eq!(
                chacha_poly1305_tls_init(ctx.cast(), aad.as_mut_ptr(), 13),
                16
            );
            let mut outl = 0usize;
            assert_eq!(
                chacha20_poly1305_aead_cipher(
                    ctx.cast(),
                    rec.as_mut_ptr(),
                    &mut outl,
                    rec.as_ptr(),
                    rec.len()
                ),
                0,
                "a truncated tag is refused"
            );
            assert_eq!(outl, 0);
            chacha20_poly1305_freectx(ctx);
        }

        // A TLS AAD whose length is below the tag is refused by the AAD handler itself.
        // SAFETY: as above.
        unsafe {
            let mut aad = tls_aad(15);
            let ctx = chacha20_poly1305_newctx(ptr::null_mut());
            assert!(!ctx.is_null());
            assert_eq!(
                chacha20_poly1305_dinit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                1
            );
            assert_eq!(
                chacha_poly1305_tls_init(ctx.cast(), aad.as_mut_ptr(), 13),
                0,
                "an AAD length below the Poly1305 block is refused"
            );
            chacha20_poly1305_freectx(ctx);
        }
    }

    /// A failed tag on the TLS one-shot path must answer `0` and leave **no plaintext** in the
    /// record: the staged plaintext is zeroed and the computed tag is cleansed.
    #[test]
    fn chacha20_poly1305_tls_tampered_tag_wipes_plaintext() {
        // SAFETY: frame-local buffers; each context is freed once.
        unsafe {
            let key = [0x42u8; 32];
            let nonce = [0x24u8; 12];
            let pt = *b"attack at dawn!!";
            let mut rec = vec![0u8; pt.len() + 16];
            rec[..pt.len()].copy_from_slice(&pt);
            let mut aad = [0u8; 13];
            aad[8] = 0x17;
            aad[9] = 0x03;
            aad[10] = 0x03;
            aad[12] = pt.len() as u8;
            let ctx = chacha20_poly1305_newctx(ptr::null_mut());
            assert!(!ctx.is_null());
            assert_eq!(
                chacha20_poly1305_einit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                1
            );
            assert_eq!(
                chacha_poly1305_tls_init(ctx.cast(), aad.as_mut_ptr(), 13),
                16
            );
            let mut outl = 0usize;
            assert_eq!(
                chacha20_poly1305_tls_cipher(
                    ctx.cast(),
                    rec.as_mut_ptr(),
                    &mut outl,
                    rec.as_ptr(),
                    rec.len()
                ),
                1
            );
            chacha20_poly1305_freectx(ctx);

            let last = rec.len() - 1;
            rec[last] ^= 0x80;
            let mut aad_dec = aad;
            aad_dec[11] = (rec.len() >> 8) as u8;
            aad_dec[12] = rec.len() as u8;
            let ctx = chacha20_poly1305_newctx(ptr::null_mut());
            assert!(!ctx.is_null());
            assert_eq!(
                chacha20_poly1305_dinit(ctx, key.as_ptr(), 32, nonce.as_ptr(), 12, ptr::null()),
                1
            );
            assert_eq!(
                chacha_poly1305_tls_init(ctx.cast(), aad_dec.as_mut_ptr(), 13),
                16
            );
            let mut outl = 0usize;
            assert_eq!(
                chacha20_poly1305_tls_cipher(
                    ctx.cast(),
                    rec.as_mut_ptr(),
                    &mut outl,
                    rec.as_ptr(),
                    rec.len()
                ),
                0,
                "a flipped tag must be refused"
            );
            assert_eq!(outl, 0);
            assert_eq!(
                &rec[..pt.len()],
                vec![0u8; pt.len()].as_slice(),
                "the staged plaintext must be wiped"
            );
            chacha20_poly1305_freectx(ctx);
        }
    }

    /// The factored big-endian length block writes both counters least-significant byte first, at
    /// the two eight-byte offsets the Poly1305 length block requires.
    #[test]
    fn chacha20_poly1305_len_block_is_the_big_endian_spelling() {
        let l = ChaCha20Poly1305Len {
            aad: 0x0102_0304_0506_0708,
            text: 0x1112_1314_1516_1718,
        };
        let mut out = [0u8; POLY1305_BLOCK_SIZE];
        chacha20_poly1305_len_be(&l, &mut out);
        assert_eq!(out[..8], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(out[8..], [0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
    }
}
