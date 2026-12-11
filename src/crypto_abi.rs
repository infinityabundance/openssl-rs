//! The crypto artifact's exported ABI, as its consumers see it.
//!
//! Both the SSL tree (`src/ssl/`) and the crypto tree allocate, duplicate and
//! cleanse through the C functions `libcrypto` exports (`CRYPTO_malloc`,
//! `CRYPTO_free`, `OPENSSL_cleanse`, …), and the SSL tree raises and inspects
//! errors through the exported `ERR_*` entry points. In the monolithic default
//! build those symbols are defined by the memory and error modules in
//! `runtime`; the declarations here are the same symbols seen from the consumer
//! side. Keeping the reference at the declared ABI rather than at the
//! implementing Rust module is what lets a separate crypto artifact provide
//! them: a consumer then links the definitions instead of naming the module that
//! owns them.
//!
//! The declarations add no implementation and no exported symbol. Their calling
//! convention, argument order and `file`/`line` seam are the definitions' own;
//! `forensics/rt-split/SPLIT-OWNER-DEPS.tsv` records the edges they replace.
//!
//! Only the externally visible entry points are declared. Rust-internal helpers
//! (`raise_with`, `peek_last_lib`, `peek_last_reason`) and the crate-private
//! reason constants have no exported equivalent and deliberately stay on the
//! private module.
//!
//! The test-only `free_probe` instrument and the private allocator helpers that
//! are not part of the shipped artifact's ABI stay on the memory module, and the
//! derivation keeps counting them. `CRYPTO_set_mem_functions` itself is declared
//! here because it is an exported entry point, even though only the test harness
//! installs it.
//!
//! # Artifact contract
//!
//! The `unsafe extern "C"` declarations in this file are compiled in every
//! configuration. The `const _: fn(...) = <definition>;` coercions and the
//! definition-module re-export are the **binding check**: they prove that each
//! declaration has the same signature as the Rust definition that provides it.
//!
//! In the default monolithic build and the crypto artifact
//! (`ossl_rs_artifact_crypto`) that check is compiled. In the SSL artifact
//! (`ossl_rs_artifact_ssl`) the definition-side half is gated out, because the
//! boundary exists precisely so the SSL artifact does not reference the crypto
//! implementation modules. Consequently, **the compiler does not check that the
//! SSL artifact's declarations agree with the crypto artifact's definitions in
//! that configuration**. That is an open obligation, not a discharged one; it
//! is tracked as `SSL-ABI-SIGNATURE-PARITY` and must be established by an
//! external check (symbol/link-time or a cross-artifact signature test) before
//! the split is claimed sound.
//!
//! Coercions whose right-hand side is a leaf/shared item
//! (`crate::evp_leaf`, `crate::asn1_leaf`, `crate::err_shim`) stay ungated:
//! those modules are compiled into both artifacts, so their agreement is
//! checked on both sides.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};

extern "C" {
    /// `void *CRYPTO_malloc(size_t num, const char *file, int line)`
    ///
    /// # Safety
    /// `file` must be NULL or point to a NUL-terminated C string valid for the
    /// call; the failure path reads it as a C string.
    pub(crate) fn CRYPTO_malloc(num: usize, file: *const c_char, line: c_int) -> *mut c_void;

    /// `void *CRYPTO_zalloc(size_t num, const char *file, int line)`
    ///
    /// # Safety
    /// As for [`CRYPTO_malloc`].
    pub(crate) fn CRYPTO_zalloc(num: usize, file: *const c_char, line: c_int) -> *mut c_void;

    /// `void *CRYPTO_calloc(size_t num, size_t size, const char *file, int line)`
    ///
    /// # Safety
    /// As for [`CRYPTO_malloc`].
    pub(crate) fn CRYPTO_calloc(
        num: usize,
        size: usize,
        file: *const c_char,
        line: c_int,
    ) -> *mut c_void;

    /// `void *CRYPTO_malloc_array(size_t num, size_t size, const char *file, int line)`
    ///
    /// # Safety
    /// As for [`CRYPTO_malloc`].
    pub(crate) fn CRYPTO_malloc_array(
        num: usize,
        size: usize,
        file: *const c_char,
        line: c_int,
    ) -> *mut c_void;

    /// `void *CRYPTO_realloc(void *addr, size_t num, const char *file, int line)`
    ///
    /// # Safety
    /// `addr` must be NULL or a live block from this allocator and not yet
    /// freed; `file` must be NULL or a NUL-terminated C string valid for the
    /// call.
    pub(crate) fn CRYPTO_realloc(
        addr: *mut c_void,
        num: usize,
        file: *const c_char,
        line: c_int,
    ) -> *mut c_void;

    /// `void *CRYPTO_clear_realloc(void *addr, size_t old_num, size_t num, const char *file, int line)`
    ///
    /// # Safety
    /// `addr` must be NULL or a block of at least `old_num` bytes from this
    /// allocator and not yet freed; `file` must be NULL or a NUL-terminated C
    /// string valid for the call.
    pub(crate) fn CRYPTO_clear_realloc(
        addr: *mut c_void,
        old_num: usize,
        num: usize,
        file: *const c_char,
        line: c_int,
    ) -> *mut c_void;

    /// `void *CRYPTO_realloc_array(void *addr, size_t num, size_t size, const char *file, int line)`
    ///
    /// # Safety
    /// As for [`CRYPTO_realloc`].
    pub(crate) fn CRYPTO_realloc_array(
        addr: *mut c_void,
        num: usize,
        size: usize,
        file: *const c_char,
        line: c_int,
    ) -> *mut c_void;

    /// `void CRYPTO_free(void *ptr, const char *file, int line)`
    ///
    /// # Safety
    /// `ptr` must be NULL or a live block from this allocator and not yet
    /// freed; `file` must be NULL or a NUL-terminated C string valid for the
    /// call.
    pub(crate) fn CRYPTO_free(ptr: *mut c_void, file: *const c_char, line: c_int);

    /// `BUF_MEM *BUF_MEM_grow(BUF_MEM *str, size_t len)` — returns `len` on
    /// success and 0 on failure.
    ///
    /// # Safety
    /// `m` must be NULL or a live `BUF_MEM` whose `data`/`max` describe its
    /// allocation; growth reallocates that block.
    pub(crate) fn BUF_MEM_grow(m: *mut crate::x509_leaf::BufMem, len: usize) -> usize;

    /// `void CRYPTO_clear_free(void *ptr, size_t num, const char *file, int line)`
    ///
    /// # Safety
    /// `ptr` must be NULL or a block of at least `num` bytes from this allocator
    /// that has not been freed; `file` must be NULL or a NUL-terminated C string
    /// valid for the call.
    pub(crate) fn CRYPTO_clear_free(ptr: *mut c_void, num: usize, file: *const c_char, line: c_int);

    /// `void *CRYPTO_memdup(const void *src, size_t siz, const char *file, int line)`
    ///
    /// # Safety
    /// `src` must be NULL or readable for `siz` bytes; `file` must be NULL or a
    /// NUL-terminated C string valid for the call.
    pub(crate) fn CRYPTO_memdup(
        src: *const c_void,
        siz: usize,
        file: *const c_char,
        line: c_int,
    ) -> *mut c_void;

    /// `char *CRYPTO_strdup(const char *str, const char *file, int line)`
    ///
    /// # Safety
    /// `s` must be NULL or a NUL-terminated C string; `file` must be NULL or a
    /// NUL-terminated C string valid for the call.
    pub(crate) fn CRYPTO_strdup(s: *const c_char, file: *const c_char, line: c_int) -> *mut c_char;

    /// `char *CRYPTO_strndup(const char *str, size_t max, const char *file, int line)`
    ///
    /// # Safety
    /// `s` must be NULL or readable for `max` bytes; `file` must be NULL or a
    /// NUL-terminated C string valid for the call.
    pub(crate) fn CRYPTO_strndup(
        s: *const c_char,
        max: usize,
        file: *const c_char,
        line: c_int,
    ) -> *mut c_char;

    /// `int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len)`
    ///
    /// # Safety
    /// Both pointers must be NULL or readable for `len` bytes.
    pub(crate) fn CRYPTO_memcmp(in_a: *const c_void, in_b: *const c_void, len: usize) -> c_int;

    /// `void OPENSSL_cleanse(void *ptr, size_t len)`
    ///
    /// # Safety
    /// `ptr` must be NULL or writable for `len` bytes.
    pub(crate) fn OPENSSL_cleanse(ptr: *mut c_void, len: usize);

    /// `void *CRYPTO_secure_malloc(size_t num, const char *file, int line)`
    ///
    /// # Safety
    /// `file` must be NULL or a NUL-terminated C string valid for the call; the
    /// failure path reads it as a C string.
    pub(crate) fn CRYPTO_secure_malloc(num: usize, file: *const c_char, line: c_int)
        -> *mut c_void;

    /// `void *CRYPTO_secure_zalloc(size_t num, const char *file, int line)`
    ///
    /// # Safety
    /// As for [`CRYPTO_secure_malloc`].
    pub(crate) fn CRYPTO_secure_zalloc(num: usize, file: *const c_char, line: c_int)
        -> *mut c_void;

    /// `void CRYPTO_secure_clear_free(void *ptr, size_t num, const char *file, int line)`
    ///
    /// # Safety
    /// `ptr` must be NULL or a block of at least `num` bytes that has not been
    /// freed; `file` must be NULL or a NUL-terminated C string valid for the call.
    pub(crate) fn CRYPTO_secure_clear_free(
        ptr: *mut c_void,
        num: usize,
        file: *const c_char,
        line: c_int,
    );
}

// --- Exported error ABI -----------------------------------------------------
//
// The `ERR_*` functions the crypto artifact exports. The SSL tree raises and
// inspects errors through these symbols, so it names this block rather than the
// private error module that implements the state. The definitions live in that
// module; the coercion items below tie each declaration to them.
unsafe extern "C" {
    /// `void ERR_clear_error(void)`
    pub(crate) safe fn ERR_clear_error();

    /// `unsigned long ERR_get_error(void)`
    pub(crate) safe fn ERR_get_error() -> c_ulong;

    /// `unsigned long ERR_peek_error(void)`
    pub(crate) safe fn ERR_peek_error() -> c_ulong;

    /// `unsigned long ERR_peek_last_error(void)`
    pub(crate) safe fn ERR_peek_last_error() -> c_ulong;

    /// `void ERR_new(void)`
    pub(crate) safe fn ERR_new();

    /// `void ERR_set_debug(const char *file, int line, const char *func)`
    ///
    /// # Safety
    /// `file` and `func` must each be NULL or a NUL-terminated C string.
    pub(crate) unsafe fn ERR_set_debug(file: *const c_char, line: c_int, func: *const c_char);

    /// `int ERR_set_mark(void)`
    pub(crate) safe fn ERR_set_mark() -> c_int;

    /// `int ERR_pop_to_mark(void)`
    pub(crate) safe fn ERR_pop_to_mark() -> c_int;

    /// `int ERR_clear_last_mark(void)`
    pub(crate) safe fn ERR_clear_last_mark() -> c_int;
}

// Compile-time agreement between each declaration above and its `#[no_mangle]`
// definition in `crate::runtime::mem`.
//
// Each `const _` coerces *both* the extern declaration and the definition to one
// explicit `unsafe extern "C" fn(...)` type. A drift in arity, argument type,
// return type or calling convention makes either side fail to type-check, so the
// mismatch is a compile error rather than undefined behaviour at a call site.
// This is the strongest check available without a linker trick: it is bound to
// the exact source identity being built.
//
// What this does **not** cover: a symbol whose definition is not in this crate
// (it would have to be resolved by the linker from another artifact) has no
// definition-side coercion to compare against. Every symbol declared here is
// defined by `runtime::mem`, so today the set is complete; a future declaration
// without an in-crate definition must add its own bridge.
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void = CRYPTO_malloc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_malloc;
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void = CRYPTO_zalloc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_zalloc;
const _: unsafe extern "C" fn(usize, usize, *const c_char, c_int) -> *mut c_void = CRYPTO_calloc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(usize, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_calloc;
const _: unsafe extern "C" fn(usize, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_malloc_array;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(usize, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_malloc_array;
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_realloc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_realloc;
const _: unsafe extern "C" fn(*mut c_void, usize, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_clear_realloc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, usize, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_clear_realloc;
const _: unsafe extern "C" fn(*mut c_void, usize, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_realloc_array;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, usize, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_realloc_array;
const _: unsafe extern "C" fn(*mut c_void, *const c_char, c_int) = CRYPTO_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, *const c_char, c_int) = crate::runtime::mem::CRYPTO_free;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::BufMem, usize) -> usize = BUF_MEM_grow;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::BufMem, usize) -> usize =
    crate::runtime::buffer::BUF_MEM_grow;

// --- Thread lock ABI --------------------------------------------------------
//
// The `CRYPTO_RWLOCK *` handle is opaque and shared (`thread_leaf`); the
// functions are exported by the gated `runtime::thread`, so the `ssl` side names
// these declarations instead of the crypto-only module.
unsafe extern "C" {
    /// `CRYPTO_RWLOCK *CRYPTO_THREAD_lock_new(void)`.
    pub(crate) safe fn CRYPTO_THREAD_lock_new() -> *mut crate::thread_leaf::CryptoRwlock;

    /// `int CRYPTO_THREAD_read_lock(CRYPTO_RWLOCK *lock)`.
    ///
    /// # Safety
    /// `lock` must be a live lock from `CRYPTO_THREAD_lock_new`.
    pub(crate) fn CRYPTO_THREAD_read_lock(lock: *mut crate::thread_leaf::CryptoRwlock) -> c_int;

    /// `int CRYPTO_THREAD_write_lock(CRYPTO_RWLOCK *lock)`.
    ///
    /// # Safety
    /// `lock` must be a live lock from `CRYPTO_THREAD_lock_new`.
    pub(crate) fn CRYPTO_THREAD_write_lock(lock: *mut crate::thread_leaf::CryptoRwlock) -> c_int;

    /// `int CRYPTO_THREAD_unlock(CRYPTO_RWLOCK *lock)`.
    ///
    /// # Safety
    /// `lock` must be a live lock currently held by this thread.
    pub(crate) fn CRYPTO_THREAD_unlock(lock: *mut crate::thread_leaf::CryptoRwlock) -> c_int;

    /// `void CRYPTO_THREAD_lock_free(CRYPTO_RWLOCK *lock)`.
    ///
    /// # Safety
    /// `lock` must be NULL or a live lock not held by any thread and not used
    /// again.
    pub(crate) fn CRYPTO_THREAD_lock_free(lock: *mut crate::thread_leaf::CryptoRwlock);
}
const _: extern "C" fn() -> *mut crate::thread_leaf::CryptoRwlock = CRYPTO_THREAD_lock_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *mut crate::thread_leaf::CryptoRwlock =
    crate::runtime::thread::CRYPTO_THREAD_lock_new;
const _: unsafe extern "C" fn(*mut crate::thread_leaf::CryptoRwlock) -> c_int =
    CRYPTO_THREAD_read_lock;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::thread_leaf::CryptoRwlock) -> c_int =
    crate::runtime::thread::CRYPTO_THREAD_read_lock;
const _: unsafe extern "C" fn(*mut crate::thread_leaf::CryptoRwlock) -> c_int =
    CRYPTO_THREAD_write_lock;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::thread_leaf::CryptoRwlock) -> c_int =
    crate::runtime::thread::CRYPTO_THREAD_write_lock;
const _: unsafe extern "C" fn(*mut crate::thread_leaf::CryptoRwlock) -> c_int =
    CRYPTO_THREAD_unlock;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::thread_leaf::CryptoRwlock) -> c_int =
    crate::runtime::thread::CRYPTO_THREAD_unlock;
const _: unsafe extern "C" fn(*mut crate::thread_leaf::CryptoRwlock) = CRYPTO_THREAD_lock_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::thread_leaf::CryptoRwlock) =
    crate::runtime::thread::CRYPTO_THREAD_lock_free;
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) = CRYPTO_clear_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) =
    crate::runtime::mem::CRYPTO_clear_free;
const _: unsafe extern "C" fn(*const c_void, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_memdup;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_void, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_memdup;
const _: unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> *mut c_char = CRYPTO_strdup;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> *mut c_char =
    crate::runtime::mem::CRYPTO_strdup;
const _: unsafe extern "C" fn(*const c_char, usize, *const c_char, c_int) -> *mut c_char =
    CRYPTO_strndup;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char, usize, *const c_char, c_int) -> *mut c_char =
    crate::runtime::mem::CRYPTO_strndup;
const _: unsafe extern "C" fn(*const c_void, *const c_void, usize) -> c_int = CRYPTO_memcmp;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_void, *const c_void, usize) -> c_int =
    crate::runtime::mem::CRYPTO_memcmp;
const _: unsafe extern "C" fn(*mut c_void, usize) = OPENSSL_cleanse;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, usize) = crate::runtime::mem::OPENSSL_cleanse;

// The ex-data accessors the SSL artifact calls. Their definitions live in
// `runtime::ex_data`, so the definition side is coerced there and gated out of
// the SSL artifact, which resolves the symbol from the crypto artifact. The
// object type (`CryptoExData`) is the shared leaf's, so the coercion compares
// against the same pointee type the definition uses.
unsafe extern "C" {
    /// `void *CRYPTO_get_ex_data(const CRYPTO_EX_DATA *ad, int idx)`
    ///
    /// # Safety
    /// `ad` must be NULL or point to a `CRYPTO_EX_DATA` that was zeroed or
    /// initialised by this interface; `idx` is a class index obtained from
    /// `CRYPTO_get_ex_new_index`.
    pub(crate) fn CRYPTO_get_ex_data(
        ad: *const crate::evp_leaf::CryptoExData,
        idx: c_int,
    ) -> *mut c_void;

    /// `int CRYPTO_set_ex_data(CRYPTO_EX_DATA *ad, int idx, void *val)`
    ///
    /// # Safety
    /// `ad` must be NULL or point to a writable, properly aligned `CRYPTO_EX_DATA`
    /// that is zeroed or was initialised by this interface.
    pub(crate) fn CRYPTO_set_ex_data(
        ad: *mut crate::evp_leaf::CryptoExData,
        idx: c_int,
        val: *mut c_void,
    ) -> c_int;
}
const _: unsafe extern "C" fn(*const crate::evp_leaf::CryptoExData, c_int) -> *mut c_void =
    CRYPTO_get_ex_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::CryptoExData, c_int) -> *mut c_void =
    crate::runtime::ex_data::CRYPTO_get_ex_data;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::CryptoExData, c_int, *mut c_void) -> c_int =
    CRYPTO_set_ex_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::CryptoExData, c_int, *mut c_void) -> c_int =
    crate::runtime::ex_data::CRYPTO_set_ex_data;

// The secure-heap entries the owner types reach. Their definitions live in
// `runtime::secure`, so the definition side is coerced there and gated out of
// the SSL artifact, which resolves the symbol from the crypto artifact.
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void = CRYPTO_secure_malloc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::secure::CRYPTO_secure_malloc;
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void = CRYPTO_secure_zalloc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::secure::CRYPTO_secure_zalloc;
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) = CRYPTO_secure_clear_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) =
    crate::runtime::secure::CRYPTO_secure_clear_free;

// The same agreement for the exported error ABI: each declaration above is
// coerced, alongside its `#[no_mangle]` definition in the error module, to
// one explicit `extern "C" fn` type, so a drift in arity, argument type, return
// type or calling convention is a compile error. What is not covered is the
// same as for the memory block: C symbol versioning and visibility, an external
// implementation, and C widths beyond `c_int`/`c_ulong` on this target.
const _: extern "C" fn() = ERR_clear_error;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() = crate::runtime::err::ERR_clear_error;
const _: extern "C" fn() -> c_ulong = ERR_get_error;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> c_ulong = crate::runtime::err::ERR_get_error;
const _: extern "C" fn() -> c_ulong = ERR_peek_error;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> c_ulong = crate::runtime::err::ERR_peek_error;
const _: extern "C" fn() -> c_ulong = ERR_peek_last_error;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> c_ulong = crate::runtime::err::ERR_peek_last_error;
const _: extern "C" fn() = ERR_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() = crate::runtime::err::ERR_new;
const _: unsafe extern "C" fn(*const c_char, c_int, *const c_char) = ERR_set_debug;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char, c_int, *const c_char) =
    crate::runtime::err::ERR_set_debug;
const _: extern "C" fn() -> c_int = ERR_set_mark;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> c_int = crate::runtime::err::ERR_set_mark;
const _: extern "C" fn() -> c_int = ERR_pop_to_mark;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> c_int = crate::runtime::err::ERR_pop_to_mark;
const _: extern "C" fn() -> c_int = ERR_clear_last_mark;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> c_int = crate::runtime::err::ERR_clear_last_mark;

// --- Exported object ABI ----------------------------------------------------
//
// `OBJ_nid2sn` is the short-name lookup the SSL tree uses to compare algorithm
// identities. The definition lives in the private object module; the coercion
// items below tie the declaration to it.
unsafe extern "C" {
    /// `const char *OBJ_nid2sn(int n)` — NULL when there is no such NID.
    pub(crate) safe fn OBJ_nid2sn(n: c_int) -> *const c_char;
}

const _: extern "C" fn(c_int) -> *const c_char = OBJ_nid2sn;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn(c_int) -> *const c_char = crate::runtime::obj::OBJ_nid2sn;

// --- Exported ASN.1 codec ABI -----------------------------------------------
//
// The SSL tree consumes these `libcrypto` entry points directly: the session
// codec (`d2i`/`i2d`), item and string teardown, the integer setter, private-key
// decoding, the name printer and the compiled-in item accessors. Declaring them
// at the exported ABI rather than on the implementing `asn1` module lets a
// separate crypto artifact provide them, as for the memory and error entry
// points above. Types come from the leaf module (`asn1_leaf`), where the same
// wire types the definitions use live.
unsafe extern "C" {
    /// `ASN1_VALUE *ASN1_item_d2i(ASN1_VALUE **pval, const unsigned char **in,
    /// long len, const ASN1_ITEM *it)`
    ///
    /// # Safety
    /// `pval`, `in` and `it` are the caller's live pointers, per the item
    /// decoder's contract.
    pub(crate) unsafe fn ASN1_item_d2i(
        pval: *mut *mut c_void,
        in_: *mut *const c_uchar,
        len: c_long,
        it: *const crate::asn1_leaf::Asn1Item,
    ) -> *mut c_void;

    /// `int ASN1_item_i2d(const ASN1_VALUE *val, unsigned char **out,
    /// const ASN1_ITEM *it)`
    ///
    /// # Safety
    /// `val` and `it` are the caller's live pointers; `out` is a live slot.
    pub(crate) unsafe fn ASN1_item_i2d(
        val: *const c_void,
        out: *mut *mut c_uchar,
        it: *const crate::asn1_leaf::Asn1Item,
    ) -> c_int;

    /// `void ASN1_item_free(ASN1_VALUE *val, const ASN1_ITEM *it)`
    ///
    /// # Safety
    /// `val` is null or a live value of the item's type; `it` is a live item.
    pub(crate) unsafe fn ASN1_item_free(val: *mut c_void, it: *const crate::asn1_leaf::Asn1Item);

    /// `void ASN1_STRING_free(ASN1_STRING *a)`
    ///
    /// # Safety
    /// `a` is null or a live, non-embedded `ASN1_STRING`.
    pub(crate) unsafe fn ASN1_STRING_free(a: *mut crate::asn1_leaf::Asn1String);

    /// `int ASN1_INTEGER_set(ASN1_INTEGER *a, long v)`
    ///
    /// # Safety
    /// `a` is null or a live, uniquely-owned integer.
    pub(crate) unsafe fn ASN1_INTEGER_set(a: *mut crate::asn1_leaf::Asn1String, v: c_long)
        -> c_int;

    /// `EVP_PKEY *d2i_PrivateKey_ex(int keytype, EVP_PKEY **a,
    /// const unsigned char **pp, long length, OSSL_LIB_CTX *libctx,
    /// const char *propq)`
    ///
    /// # Safety
    /// `a` and `pp` are the caller's; `libctx`/`propq` are null or valid for
    /// the decoder's hooks.
    pub(crate) unsafe fn d2i_PrivateKey_ex(
        keytype: c_int,
        a: *mut *mut crate::evp_leaf::EvpPkey,
        pp: *mut *const c_uchar,
        length: c_long,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut crate::evp_leaf::EvpPkey;

    /// `int X509_NAME_print_ex(BIO *out, const X509_NAME *nm, int indent,
    /// unsigned long flags)`
    ///
    /// # Safety
    /// `out` is a live BIO; `nm` is null or a live name.
    pub(crate) unsafe fn X509_NAME_print_ex(
        out: *mut crate::evp_leaf::Bio,
        nm: *const crate::x509_leaf::X509Name,
        indent: c_int,
        flags: c_ulong,
    ) -> c_int;

    /// `X509_NAME *X509_NAME_new(void)`
    pub(crate) safe fn X509_NAME_new() -> *mut crate::x509_leaf::X509Name;

    /// `void X509_NAME_free(X509_NAME *a)`
    ///
    /// # Safety
    /// `a` is null or a value the item layer built.
    pub(crate) unsafe fn X509_NAME_free(a: *mut crate::x509_leaf::X509Name);

    /// `X509_NAME *X509_NAME_dup(const X509_NAME *a)`
    ///
    /// # Safety
    /// `a` is null or a live value.
    pub(crate) unsafe fn X509_NAME_dup(
        a: *const crate::x509_leaf::X509Name,
    ) -> *mut crate::x509_leaf::X509Name;

    /// `X509_NAME *d2i_X509_NAME(X509_NAME **a, const unsigned char **in, long len)`
    ///
    /// # Safety
    /// `a` is null or a writable slot; `in_` points at a readable cursor; `len`
    /// describes the input.
    pub(crate) unsafe fn d2i_X509_NAME(
        a: *mut *mut crate::x509_leaf::X509Name,
        in_: *mut *const c_uchar,
        len: c_long,
    ) -> *mut crate::x509_leaf::X509Name;

    /// `int X509_NAME_cmp(const X509_NAME *a, const X509_NAME *b)`
    ///
    /// # Safety
    /// `a` and `b` are null or live names.
    pub(crate) unsafe fn X509_NAME_cmp(
        a: *const crate::x509_leaf::X509Name,
        b: *const crate::x509_leaf::X509Name,
    ) -> c_int;

    /// `int X509_NAME_add_entry_by_txt(X509_NAME *name, const char *field, int type,
    /// const unsigned char *bytes, int len, int loc, int set)`
    ///
    /// # Safety
    /// `name` is live; `field` is NUL-terminated; `bytes`/`len` describe a
    /// readable range.
    pub(crate) unsafe fn X509_NAME_add_entry_by_txt(
        name: *mut crate::x509_leaf::X509Name,
        field: *const c_char,
        type_: c_int,
        bytes: *const c_uchar,
        len: c_int,
        loc: c_int,
        set: c_int,
    ) -> c_int;

    /// `const ASN1_ITEM *ASN1_OCTET_STRING_it(void)` and the numeric item
    /// accessors. Each answers a pointer to a compile-time static item.
    pub(crate) safe fn ASN1_OCTET_STRING_it() -> *const crate::asn1_leaf::Asn1Item;
    pub(crate) safe fn INT32_it() -> *const crate::asn1_leaf::Asn1Item;
    pub(crate) safe fn UINT32_it() -> *const crate::asn1_leaf::Asn1Item;
    pub(crate) safe fn ZINT32_it() -> *const crate::asn1_leaf::Asn1Item;
    pub(crate) safe fn ZUINT32_it() -> *const crate::asn1_leaf::Asn1Item;
    pub(crate) safe fn ZINT64_it() -> *const crate::asn1_leaf::Asn1Item;
    pub(crate) safe fn ZUINT64_it() -> *const crate::asn1_leaf::Asn1Item;

    // X.509 entry points whose signatures name only leaf handle types, `core::ffi`
    // scalars and raw pointers. A consumer of the split artifact reaches them
    // here instead of through a `crate::x509::*` implementation module.

    /// `void OSSL_STACK_OF_X509_free(STACK_OF(X509) *certs)`
    ///
    /// # Safety
    /// `certs` is NULL or a stack whose elements it may release.
    pub(crate) unsafe fn OSSL_STACK_OF_X509_free(certs: *mut crate::evp_leaf::OpenSslStack);

    /// `int X509_print_ex(BIO *bp, X509 *x, unsigned long nmflag, unsigned long cflag)`
    ///
    /// # Safety
    /// `bp` and `x` are live; `x` is readable for the whole call.
    pub(crate) unsafe fn X509_print_ex(
        bp: *mut crate::evp_leaf::Bio,
        x: *mut crate::x509_leaf::X509,
        nmflags: c_ulong,
        cflag: c_ulong,
    ) -> c_int;

    /// `ASN1_STRING *a2i_IPADDRESS(const char *ipasc)`
    ///
    /// # Safety
    /// `ipasc` is NUL-terminated and readable.
    pub(crate) unsafe fn a2i_IPADDRESS(ipasc: *const c_char) -> *mut crate::asn1_leaf::Asn1String;

    /// `X509_NAME *X509_get_subject_name(const X509 *a)`
    ///
    /// # Safety
    /// `a` is a live certificate.
    pub(crate) unsafe fn X509_get_subject_name(
        a: *const crate::x509_leaf::X509,
    ) -> *mut crate::x509_leaf::X509Name;

    /// `EVP_PKEY *X509_get0_pubkey(const X509 *x)`
    ///
    /// # Safety
    /// `x` is a live certificate.
    pub(crate) unsafe fn X509_get0_pubkey(
        x: *const crate::x509_leaf::X509,
    ) -> *mut crate::evp_leaf::EvpPkey;

    /// `EVP_PKEY *X509_get_pubkey(X509 *x)`
    ///
    /// # Safety
    /// `x` is a live certificate; the result is a new reference the caller frees.
    pub(crate) unsafe fn X509_get_pubkey(
        x: *mut crate::x509_leaf::X509,
    ) -> *mut crate::evp_leaf::EvpPkey;

    /// `int X509_check_private_key(const X509 *cert, const EVP_PKEY *pkey)`
    ///
    /// # Safety
    /// `cert` and `pkey` are live.
    pub(crate) unsafe fn X509_check_private_key(
        cert: *const crate::x509_leaf::X509,
        pkey: *const crate::evp_leaf::EvpPkey,
    ) -> c_int;

    /// `STACK_OF(X509) *X509_chain_up_ref(STACK_OF(X509) *chain)`
    ///
    /// # Safety
    /// `chain` is a live stack whose elements may be up-referenced.
    pub(crate) unsafe fn X509_chain_up_ref(
        chain: *mut crate::evp_leaf::OpenSslStack,
    ) -> *mut crate::evp_leaf::OpenSslStack;

    /// `int X509_up_ref(X509 *x)`
    ///
    /// # Safety
    /// `x` is a live certificate not already being released.
    pub(crate) unsafe fn X509_up_ref(x: *mut crate::x509_leaf::X509) -> c_int;

    /// `const char *X509_verify_cert_error_string(long n)`
    pub(crate) safe fn X509_verify_cert_error_string(n: c_long) -> *const c_char;

    /// `ASN1_TIME *X509_gmtime_adj(ASN1_TIME *s, long adj)`
    ///
    /// # Safety
    /// `s` is NULL or a live ASN.1 time.
    pub(crate) unsafe fn X509_gmtime_adj(
        s: *mut crate::asn1_leaf::Asn1String,
        adj: c_long,
    ) -> *mut crate::asn1_leaf::Asn1String;

    /// `int X509_sign(X509 *x, EVP_PKEY *pkey, const EVP_MD *md)`
    ///
    /// # Safety
    /// `x` and `pkey` are live; `md` is NULL or a live digest.
    pub(crate) unsafe fn X509_sign(
        x: *mut crate::x509_leaf::X509,
        pkey: *mut crate::evp_leaf::EvpPkey,
        md: *const crate::evp_leaf::EvpMd,
    ) -> c_int;

    /// `X509 *d2i_X509_bio(BIO *bp, X509 **x)`
    ///
    /// # Safety
    /// `bp` is live; `x` is NULL or a writable slot.
    pub(crate) unsafe fn d2i_X509_bio(
        bp: *mut crate::evp_leaf::Bio,
        x509: *mut *mut crate::x509_leaf::X509,
    ) -> *mut crate::x509_leaf::X509;

    /// `RSA *d2i_RSAPrivateKey_bio(BIO *bp, RSA **rsa)` — `crypto/x509/x_all.c:370-373`.
    ///
    /// # Safety
    /// `bp` is live; `rsa` is NULL or a writable slot.
    pub(crate) unsafe fn d2i_RSAPrivateKey_bio(
        bp: *mut crate::evp_leaf::Bio,
        rsa: *mut *mut crate::evp_leaf::RsaHandle,
    ) -> *mut crate::evp_leaf::RsaHandle;

    /// `EVP_PKEY *d2i_PrivateKey_ex_bio(BIO *bp, EVP_PKEY **a, OSSL_LIB_CTX *libctx,
    /// const char *propq)`
    ///
    /// # Safety
    /// `bp` is live; `a` is NULL or a writable slot; `libctx`/`propq` follow the
    /// authority's contract.
    pub(crate) unsafe fn d2i_PrivateKey_ex_bio(
        bp: *mut crate::evp_leaf::Bio,
        a: *mut *mut crate::evp_leaf::EvpPkey,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut crate::evp_leaf::EvpPkey;

    /// `EVP_PKEY *d2i_PUBKEY_ex(EVP_PKEY **a, const unsigned char **pp, long length,
    /// OSSL_LIB_CTX *libctx, const char *propq)`
    ///
    /// # Safety
    /// `a`/`pp` describe writable/readable slots; `libctx`/`propq` follow the
    /// authority's contract.
    pub(crate) unsafe fn d2i_PUBKEY_ex(
        a: *mut *mut crate::evp_leaf::EvpPkey,
        pp: *mut *const c_uchar,
        length: c_long,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut crate::evp_leaf::EvpPkey;

    /// `EVP_PKEY *d2i_PUBKEY(EVP_PKEY **a, const unsigned char **pp, long length)`
    ///
    /// # Safety
    /// `a`/`pp` describe writable/readable slots.
    pub(crate) unsafe fn d2i_PUBKEY(
        a: *mut *mut crate::evp_leaf::EvpPkey,
        pp: *mut *const c_uchar,
        length: c_long,
    ) -> *mut crate::evp_leaf::EvpPkey;

    /// `int i2d_PUBKEY(const EVP_PKEY *a, unsigned char **pp)`
    ///
    /// # Safety
    /// `a` is live; `pp` is NULL or a writable slot.
    pub(crate) unsafe fn i2d_PUBKEY(
        a: *const crate::evp_leaf::EvpPkey,
        pp: *mut *mut c_uchar,
    ) -> c_int;

    /// `X509 *X509_new(void)`
    pub(crate) safe fn X509_new() -> *mut crate::x509_leaf::X509;

    /// `X509 *X509_new_ex(OSSL_LIB_CTX *libctx, const char *propq)`
    ///
    /// # Safety
    /// `libctx`/`propq` follow the authority's contract.
    pub(crate) unsafe fn X509_new_ex(
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut crate::x509_leaf::X509;

    /// `void X509_free(X509 *a)`
    ///
    /// # Safety
    /// `a` is NULL or an owned certificate not released elsewhere.
    pub(crate) unsafe fn X509_free(a: *mut crate::x509_leaf::X509);

    /// `X509 *d2i_X509(X509 **a, const unsigned char **in, long len)`
    ///
    /// # Safety
    /// `a`/`in` describe writable/readable slots.
    pub(crate) unsafe fn d2i_X509(
        a: *mut *mut crate::x509_leaf::X509,
        in_: *mut *const c_uchar,
        len: c_long,
    ) -> *mut crate::x509_leaf::X509;

    /// `int i2d_X509(const X509 *a, unsigned char **out)`
    ///
    /// # Safety
    /// `a` is live; `out` is NULL or a writable slot.
    pub(crate) unsafe fn i2d_X509(
        a: *const crate::x509_leaf::X509,
        out: *mut *mut c_uchar,
    ) -> c_int;

    /// `const ASN1_ITEM *X509_it(void)`
    pub(crate) safe fn X509_it() -> *const crate::asn1_leaf::Asn1Item;

    /// `int X509_set_version(X509 *x, long version)`
    ///
    /// # Safety
    /// `x` is a live certificate.
    pub(crate) unsafe fn X509_set_version(x: *mut crate::x509_leaf::X509, version: c_long)
        -> c_int;

    /// `int X509_set_issuer_name(X509 *x, const X509_NAME *name)`
    ///
    /// # Safety
    /// `x` is live; `name` is NULL or live.
    pub(crate) unsafe fn X509_set_issuer_name(
        x: *mut crate::x509_leaf::X509,
        name: *const crate::x509_leaf::X509Name,
    ) -> c_int;

    /// `int X509_set_subject_name(X509 *x, const X509_NAME *name)`
    ///
    /// # Safety
    /// `x` is live; `name` is NULL or live.
    pub(crate) unsafe fn X509_set_subject_name(
        x: *mut crate::x509_leaf::X509,
        name: *const crate::x509_leaf::X509Name,
    ) -> c_int;

    /// `int X509_set_pubkey(X509 *x, EVP_PKEY *pkey)`
    ///
    /// # Safety
    /// `x` is live; `pkey` is NULL or live.
    pub(crate) unsafe fn X509_set_pubkey(
        x: *mut crate::x509_leaf::X509,
        pkey: *mut crate::evp_leaf::EvpPkey,
    ) -> c_int;

    // --- X509_STORE / X509_STORE_CTX / X509_VERIFY_PARAM / X509_LOOKUP ABI ---------------
    // These are the entry points the SSL artifact consumes. Their signatures are leaf-clean:
    // `X509Store`, `X509StoreCtx`, `X509VerifyParam`, `X509Lookup` and `X509LookupMethod` are
    // the leaf layouts, and `X509_OBJECT`/`X509_CRL` appear only inside erased callback typedefs.

    /// `X509_STORE *X509_STORE_new(void)`
    ///
    /// # Safety
    /// No caller precondition. Returns NULL on allocation failure; on success
    /// the store is owned by the caller and released exactly once with
    /// [`X509_STORE_free`].
    pub(crate) unsafe fn X509_STORE_new() -> *mut crate::x509_leaf::X509Store;
    /// `void X509_STORE_free(X509_STORE *xs)`
    ///
    /// # Safety
    /// `xs` is NULL or a live store obtained from [`X509_STORE_new`] or
    /// [`X509_STORE_up_ref`]. The call consumes one reference and may free the
    /// store, so `xs` (and pointers borrowed from it) must not be used
    /// afterwards unless another reference is held.
    pub(crate) unsafe fn X509_STORE_free(xs: *mut crate::x509_leaf::X509Store);
    /// `int X509_STORE_up_ref(X509_STORE *xs)`
    ///
    /// # Safety
    /// `xs` is a live store. A non-zero return adds a reference; on 0 the
    /// caller must not release an extra reference.
    pub(crate) unsafe fn X509_STORE_up_ref(xs: *mut crate::x509_leaf::X509Store) -> c_int;
    /// `X509_LOOKUP *X509_STORE_add_lookup(X509_STORE *xs, X509_LOOKUP_METHOD *m)`
    ///
    /// # Safety
    /// `xs` is a live store and `m` is a live lookup method, normally one of
    /// [`X509_LOOKUP_hash_dir`]/[`X509_LOOKUP_file`]/[`X509_LOOKUP_store`]. The
    /// returned lookup is borrowed from `xs`: the caller must not free it, and
    /// it is invalid once `xs` is freed.
    pub(crate) unsafe fn X509_STORE_add_lookup(
        xs: *mut crate::x509_leaf::X509Store,
        m: *mut crate::x509_leaf::X509LookupMethod,
    ) -> *mut crate::x509_leaf::X509Lookup;
    /// `int X509_STORE_add_cert(X509_STORE *xs, X509 *x)`
    ///
    /// # Safety
    /// `xs` is a live store and `x` is a live certificate. On success the
    /// store takes its own reference, so `x` remains owned by the caller; on 0
    /// no reference is taken and the store is unchanged.
    pub(crate) unsafe fn X509_STORE_add_cert(
        xs: *mut crate::x509_leaf::X509Store,
        x: *mut crate::x509_leaf::X509,
    ) -> c_int;
    /// `int X509_STORE_load_file_ex(X509_STORE *ctx, const char *file, OSSL_LIB_CTX *libctx,
    /// const char *propq)`
    ///
    /// # Safety
    /// `ctx` is a live store; `file` is NULL or a NUL-terminated path; `libctx`
    /// is NULL or a live library context; `propq` is NULL or NUL-terminated.
    pub(crate) unsafe fn X509_STORE_load_file_ex(
        ctx: *mut crate::x509_leaf::X509Store,
        file: *const c_char,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int;
    /// `int X509_STORE_load_path(X509_STORE *ctx, const char *path)`
    ///
    /// # Safety
    /// `ctx` is a live store; `path` is NULL or a NUL-terminated directory
    /// path.
    pub(crate) unsafe fn X509_STORE_load_path(
        ctx: *mut crate::x509_leaf::X509Store,
        path: *const c_char,
    ) -> c_int;
    /// `int X509_STORE_load_store_ex(X509_STORE *ctx, const char *uri, OSSL_LIB_CTX *libctx,
    /// const char *propq)`
    ///
    /// # Safety
    /// `ctx` is a live store; `uri` is NULL or a NUL-terminated URI; `libctx`
    /// is NULL or a live library context; `propq` is NULL or NUL-terminated.
    pub(crate) unsafe fn X509_STORE_load_store_ex(
        ctx: *mut crate::x509_leaf::X509Store,
        uri: *const c_char,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int;
    /// `int X509_STORE_set_default_paths_ex(X509_STORE *ctx, OSSL_LIB_CTX *libctx,
    /// const char *propq)`
    ///
    /// # Safety
    /// `ctx` is a live store; `libctx` is NULL or a live library context;
    /// `propq` is NULL or a NUL-terminated property query.
    pub(crate) unsafe fn X509_STORE_set_default_paths_ex(
        ctx: *mut crate::x509_leaf::X509Store,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int;

    /// `X509_STORE_CTX *X509_STORE_CTX_new_ex(OSSL_LIB_CTX *libctx, const char *propq)`
    ///
    /// # Safety
    /// `libctx` is NULL or a live library context; `propq` is NULL or
    /// NUL-terminated. Returns NULL on allocation failure; on success the
    /// context is owned by the caller and released with
    /// [`X509_STORE_CTX_free`] after [`X509_STORE_CTX_init`].
    pub(crate) unsafe fn X509_STORE_CTX_new_ex(
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut crate::x509_leaf::X509StoreCtx;
    /// `void X509_STORE_CTX_free(X509_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is NULL or a live context owned by the caller. The call releases
    /// the context and every reference it holds; `ctx` and pointers borrowed
    /// from it (chains, parameters) must not be used afterwards.
    pub(crate) unsafe fn X509_STORE_CTX_free(ctx: *mut crate::x509_leaf::X509StoreCtx);
    /// `int X509_STORE_CTX_init(X509_STORE_CTX *ctx, X509_STORE *store, X509 *x509,
    /// STACK_OF(X509) *chain)`
    ///
    /// # Safety
    /// `ctx` is a live context not currently being verified; `store` is a live
    /// store; `x509` is live; `chain` is NULL or a live stack of certificates.
    /// The context takes its own references, so all arguments remain owned by
    /// the caller. Returns 0 on failure.
    pub(crate) unsafe fn X509_STORE_CTX_init(
        ctx: *mut crate::x509_leaf::X509StoreCtx,
        store: *mut crate::x509_leaf::X509Store,
        x509: *mut crate::x509_leaf::X509,
        chain: *mut crate::evp_leaf::OpenSslStack,
    ) -> c_int;
    /// `int X509_STORE_CTX_set_default(X509_STORE_CTX *ctx, const char *name)`
    ///
    /// # Safety
    /// `ctx` is a live context; `name` is NULL or a NUL-terminated
    /// parameter-set name. An unknown name returns 0.
    pub(crate) unsafe fn X509_STORE_CTX_set_default(
        ctx: *mut crate::x509_leaf::X509StoreCtx,
        name: *const c_char,
    ) -> c_int;
    /// `int X509_STORE_CTX_set_ex_data(X509_STORE_CTX *ctx, int idx, void *data)`
    ///
    /// # Safety
    /// `ctx` is a live context; `idx` is an index registered for the
    /// `X509_STORE_CTX` ex-data class. `data` is stored verbatim and may later
    /// be passed to the ex-data free callback, so its pointee must outlive the
    /// context and must not be freed elsewhere.
    pub(crate) unsafe fn X509_STORE_CTX_set_ex_data(
        ctx: *mut crate::x509_leaf::X509StoreCtx,
        idx: c_int,
        data: *mut c_void,
    ) -> c_int;
    /// `int X509_STORE_CTX_get_error(const X509_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is a live context (the pointee is only read).
    pub(crate) unsafe fn X509_STORE_CTX_get_error(
        ctx: *const crate::x509_leaf::X509StoreCtx,
    ) -> c_int;
    /// `void X509_STORE_CTX_set_error(X509_STORE_CTX *ctx, int err)`
    ///
    /// # Safety
    /// `ctx` is a live context; `err` is an `X509_V_ERR_*` value (any `int` is
    /// stored without dereference).
    pub(crate) unsafe fn X509_STORE_CTX_set_error(
        ctx: *mut crate::x509_leaf::X509StoreCtx,
        err: c_int,
    );
    /// `STACK_OF(X509) *X509_STORE_CTX_get0_chain(const X509_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is a live context. The returned stack is borrowed from `ctx`: the
    /// caller must not free it, and it is invalidated by the next verification
    /// or by freeing `ctx`.
    pub(crate) unsafe fn X509_STORE_CTX_get0_chain(
        ctx: *const crate::x509_leaf::X509StoreCtx,
    ) -> *mut crate::evp_leaf::OpenSslStack;
    /// `STACK_OF(X509) *X509_STORE_CTX_get1_chain(const X509_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is a live context. On success the returned stack is a new
    /// reference owned by the caller and must be released with
    /// [`OSSL_STACK_OF_X509_free`]; NULL is returned on failure.
    pub(crate) unsafe fn X509_STORE_CTX_get1_chain(
        ctx: *const crate::x509_leaf::X509StoreCtx,
    ) -> *mut crate::evp_leaf::OpenSslStack;
    /// `void X509_STORE_CTX_set_verify_cb(X509_STORE_CTX *ctx, X509_STORE_CTX_verify_cb cb)`
    ///
    /// # Safety
    /// `ctx` is a live context. `cb` is NULL or a function pointer with the
    /// authority's callback signature; it is invoked during
    /// [`X509_verify_cert`] with `ctx` and must be sound for every argument it
    /// may receive.
    pub(crate) unsafe fn X509_STORE_CTX_set_verify_cb(
        ctx: *mut crate::x509_leaf::X509StoreCtx,
        verify_cb: crate::x509_leaf::X509_STORE_CTX_verify_cb,
    );
    /// `X509_VERIFY_PARAM *X509_STORE_CTX_get0_param(const X509_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is a live context. The returned parameter object is borrowed from
    /// `ctx`: the caller must not free it, and it is invalidated when `ctx` is
    /// freed.
    pub(crate) unsafe fn X509_STORE_CTX_get0_param(
        ctx: *const crate::x509_leaf::X509StoreCtx,
    ) -> *mut crate::x509_leaf::X509VerifyParam;
    /// `int X509_verify_cert(X509_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` was initialized with [`X509_STORE_CTX_init`] against live inputs
    /// and is not used concurrently. The call may invoke the verify callback,
    /// the store's callbacks and ex-data callbacks, which must satisfy their
    /// own contracts. On return `ctx` remains owned by the caller.
    pub(crate) unsafe fn X509_verify_cert(ctx: *mut crate::x509_leaf::X509StoreCtx) -> c_int;

    /// `X509_VERIFY_PARAM *X509_VERIFY_PARAM_new(void)`
    pub(crate) safe fn X509_VERIFY_PARAM_new() -> *mut crate::x509_leaf::X509VerifyParam;
    /// `void X509_VERIFY_PARAM_free(X509_VERIFY_PARAM *param)`
    ///
    /// # Safety
    /// `param` is NULL or a live parameter object owned by the caller. It is
    /// freed here and must not be used afterwards. A parameter borrowed from a
    /// store or context ([`X509_STORE_CTX_get0_param`]) must not be passed.
    pub(crate) unsafe fn X509_VERIFY_PARAM_free(param: *mut crate::x509_leaf::X509VerifyParam);
    /// `int X509_VERIFY_PARAM_inherit(X509_VERIFY_PARAM *dest, const X509_VERIFY_PARAM *src)`
    ///
    /// # Safety
    /// `dest` is a live, exclusively accessed parameter object; `src` is NULL
    /// or a live parameter object that must not alias `dest`. `src` is only
    /// read and is not retained.
    pub(crate) unsafe fn X509_VERIFY_PARAM_inherit(
        dest: *mut crate::x509_leaf::X509VerifyParam,
        src: *const crate::x509_leaf::X509VerifyParam,
    ) -> c_int;
    /// `int X509_VERIFY_PARAM_set1(X509_VERIFY_PARAM *to, const X509_VERIFY_PARAM *from)`
    ///
    /// # Safety
    /// `to` is a live, exclusively accessed parameter object; `from` is NULL
    /// or a live parameter object that must not alias `to` (the copy frees
    /// `to`'s members before reading `from`).
    pub(crate) unsafe fn X509_VERIFY_PARAM_set1(
        to: *mut crate::x509_leaf::X509VerifyParam,
        from: *const crate::x509_leaf::X509VerifyParam,
    ) -> c_int;
    /// `int X509_VERIFY_PARAM_set_purpose(X509_VERIFY_PARAM *param, int purpose)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object; `purpose` is
    /// an `X509_PURPOSE_*` id (an untabled value is rejected, not
    /// dereferenced).
    pub(crate) unsafe fn X509_VERIFY_PARAM_set_purpose(
        param: *mut crate::x509_leaf::X509VerifyParam,
        purpose: c_int,
    ) -> c_int;
    /// `int X509_VERIFY_PARAM_set_trust(X509_VERIFY_PARAM *param, int trust)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object; `trust` is a
    /// trust id (an untabled value is rejected, not dereferenced).
    pub(crate) unsafe fn X509_VERIFY_PARAM_set_trust(
        param: *mut crate::x509_leaf::X509VerifyParam,
        trust: c_int,
    ) -> c_int;
    /// `void X509_VERIFY_PARAM_set_depth(X509_VERIFY_PARAM *param, int depth)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object.
    pub(crate) unsafe fn X509_VERIFY_PARAM_set_depth(
        param: *mut crate::x509_leaf::X509VerifyParam,
        depth: c_int,
    );
    /// `void X509_VERIFY_PARAM_set_auth_level(X509_VERIFY_PARAM *param, int auth_level)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object.
    pub(crate) unsafe fn X509_VERIFY_PARAM_set_auth_level(
        param: *mut crate::x509_leaf::X509VerifyParam,
        auth_level: c_int,
    );
    /// `char *X509_VERIFY_PARAM_get0_host(X509_VERIFY_PARAM *param, int idx)`
    ///
    /// # Safety
    /// `param` is a live parameter object; `idx` is a host-list index. The
    /// returned name is borrowed from `param` (NULL when `idx` is out of
    /// range): the caller must not free it, and it is invalidated by any
    /// mutation of the host list or by freeing `param`.
    pub(crate) unsafe fn X509_VERIFY_PARAM_get0_host(
        param: *mut crate::x509_leaf::X509VerifyParam,
        idx: c_int,
    ) -> *mut c_char;
    /// `int X509_VERIFY_PARAM_set1_host(X509_VERIFY_PARAM *param, const char *name,
    /// size_t namelen)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object; `name` is NULL
    /// (clearing the list) or readable for `namelen` bytes, or NUL-terminated
    /// when `namelen` is 0. The bytes are copied, not retained.
    pub(crate) unsafe fn X509_VERIFY_PARAM_set1_host(
        param: *mut crate::x509_leaf::X509VerifyParam,
        name: *const c_char,
        namelen: usize,
    ) -> c_int;
    /// `int X509_VERIFY_PARAM_add1_host(X509_VERIFY_PARAM *param, const char *name,
    /// size_t namelen)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object; `name` is NULL
    /// or readable for `namelen` bytes, or NUL-terminated when `namelen` is 0.
    /// The bytes are copied, not retained.
    pub(crate) unsafe fn X509_VERIFY_PARAM_add1_host(
        param: *mut crate::x509_leaf::X509VerifyParam,
        name: *const c_char,
        namelen: usize,
    ) -> c_int;
    /// `void X509_VERIFY_PARAM_set_hostflags(X509_VERIFY_PARAM *param, unsigned int flags)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object.
    pub(crate) unsafe fn X509_VERIFY_PARAM_set_hostflags(
        param: *mut crate::x509_leaf::X509VerifyParam,
        flags: c_uint,
    );
    /// `char *X509_VERIFY_PARAM_get0_peername(const X509_VERIFY_PARAM *param)`
    ///
    /// # Safety
    /// `param` is a live parameter object. The returned name is borrowed from
    /// `param`: the caller must not free it, and it is invalidated by
    /// [`X509_VERIFY_PARAM_move_peername`] or by freeing `param`.
    pub(crate) unsafe fn X509_VERIFY_PARAM_get0_peername(
        param: *const crate::x509_leaf::X509VerifyParam,
    ) -> *mut c_char;
    /// `void X509_VERIFY_PARAM_move_peername(X509_VERIFY_PARAM *to, X509_VERIFY_PARAM *from)`
    ///
    /// # Safety
    /// `to` and `from` are live, exclusively accessed parameter objects and
    /// must not alias: the call frees `to`'s current peer name and then steals
    /// `from`'s, leaving `from`'s field NULL.
    pub(crate) unsafe fn X509_VERIFY_PARAM_move_peername(
        to: *mut crate::x509_leaf::X509VerifyParam,
        from: *mut crate::x509_leaf::X509VerifyParam,
    );
    /// `char *X509_VERIFY_PARAM_get1_ip_asc(X509_VERIFY_PARAM *param)`
    ///
    /// # Safety
    /// `param` is a live parameter object. On success the returned string is a
    /// new allocation owned by the caller and freed with `OPENSSL_free`; NULL
    /// is returned when no IP is stored or on allocation failure.
    pub(crate) unsafe fn X509_VERIFY_PARAM_get1_ip_asc(
        param: *mut crate::x509_leaf::X509VerifyParam,
    ) -> *mut c_char;
    /// `int X509_VERIFY_PARAM_set1_ip(X509_VERIFY_PARAM *param, const unsigned char *ip,
    /// size_t iplen)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object. `ip` is NULL
    /// or readable for `iplen` bytes; `iplen` must be 0, 4 or 16 (other
    /// lengths are rejected). The bytes are copied.
    pub(crate) unsafe fn X509_VERIFY_PARAM_set1_ip(
        param: *mut crate::x509_leaf::X509VerifyParam,
        ip: *const c_uchar,
        iplen: usize,
    ) -> c_int;
    /// `int X509_VERIFY_PARAM_set1_ip_asc(X509_VERIFY_PARAM *param, const char *ipasc)`
    ///
    /// # Safety
    /// `param` is a live, exclusively accessed parameter object; `ipasc` is a
    /// NUL-terminated textual address.
    pub(crate) unsafe fn X509_VERIFY_PARAM_set1_ip_asc(
        param: *mut crate::x509_leaf::X509VerifyParam,
        ipasc: *const c_char,
    ) -> c_int;
    /// `int X509_VERIFY_PARAM_get_depth(const X509_VERIFY_PARAM *param)`
    ///
    /// # Safety
    /// `param` is a live parameter object (the pointee is only read).
    pub(crate) unsafe fn X509_VERIFY_PARAM_get_depth(
        param: *const crate::x509_leaf::X509VerifyParam,
    ) -> c_int;

    /// `int X509_LOOKUP_ctrl(X509_LOOKUP *ctx, int cmd, const char *argc, long argl,
    /// char **ret)`
    ///
    /// # Safety
    /// `ctx` is a live lookup owned by a live store. `cmd` selects the argument
    /// convention: `argc` must be NULL or a NUL-terminated string valid for
    /// that command (some commands reinterpret `argl`). `ret` is NULL or
    /// writable for one `char *`; a returned string is borrowed from the lookup
    /// and must not be freed by the caller.
    pub(crate) unsafe fn X509_LOOKUP_ctrl(
        ctx: *mut crate::x509_leaf::X509Lookup,
        cmd: c_int,
        argc: *const c_char,
        argl: c_long,
        ret: *mut *mut c_char,
    ) -> c_int;
    /// `int X509_LOOKUP_ctrl_ex(X509_LOOKUP *ctx, int cmd, const char *argc, long argl,
    /// char **ret, OSSL_LIB_CTX *libctx, const char *propq)`
    ///
    /// # Safety
    /// `ctx` is a live lookup owned by a live store; `libctx` is NULL or a live
    /// library context; `propq` is NULL or NUL-terminated. `cmd` selects the
    /// argument convention: `argc` must be NULL or a NUL-terminated string
    /// valid for that command. `ret` is NULL or writable for one `char *`; a
    /// returned string is borrowed and must not be freed by the caller.
    pub(crate) unsafe fn X509_LOOKUP_ctrl_ex(
        ctx: *mut crate::x509_leaf::X509Lookup,
        cmd: c_int,
        argc: *const c_char,
        argl: c_long,
        ret: *mut *mut c_char,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int;
    /// `X509_LOOKUP_METHOD *X509_LOOKUP_hash_dir(void)`
    ///
    /// # Safety
    /// No pointer precondition. The returned method table is a process-lifetime
    /// static owned by libcrypto; the caller must not free or mutate it.
    pub(crate) unsafe fn X509_LOOKUP_hash_dir() -> *mut crate::x509_leaf::X509LookupMethod;
    /// `X509_LOOKUP_METHOD *X509_LOOKUP_file(void)`
    ///
    /// # Safety
    /// No pointer precondition. The returned method table is a process-lifetime
    /// static owned by libcrypto; the caller must not free or mutate it.
    pub(crate) unsafe fn X509_LOOKUP_file() -> *mut crate::x509_leaf::X509LookupMethod;
    /// `X509_LOOKUP_METHOD *X509_LOOKUP_store(void)`
    ///
    /// # Safety
    /// No pointer precondition. The returned method table is a process-lifetime
    /// static owned by libcrypto; the caller must not free or mutate it.
    pub(crate) unsafe fn X509_LOOKUP_store() -> *mut crate::x509_leaf::X509LookupMethod;
}

const _: unsafe extern "C" fn() -> *mut crate::x509_leaf::X509Store = X509_STORE_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn() -> *mut crate::x509_leaf::X509Store =
    crate::x509::x509_lu::X509_STORE_new;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509Store) = X509_STORE_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509Store) =
    crate::x509::x509_lu::X509_STORE_free;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509Store) -> c_int = X509_STORE_up_ref;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509Store) -> c_int =
    crate::x509::x509_lu::X509_STORE_up_ref;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *mut crate::x509_leaf::X509LookupMethod,
) -> *mut crate::x509_leaf::X509Lookup = X509_STORE_add_lookup;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *mut crate::x509_leaf::X509LookupMethod,
) -> *mut crate::x509_leaf::X509Lookup = crate::x509::x509_lu::X509_STORE_add_lookup;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *mut crate::x509_leaf::X509,
) -> c_int = X509_STORE_add_cert;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *mut crate::x509_leaf::X509,
) -> c_int = crate::x509::x509_lu::X509_STORE_add_cert;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *const c_char,
    *mut c_void,
    *const c_char,
) -> c_int = X509_STORE_load_file_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *const c_char,
    *mut c_void,
    *const c_char,
) -> c_int = crate::x509::x509_d2::X509_STORE_load_file_ex;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509Store, *const c_char) -> c_int =
    X509_STORE_load_path;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509Store, *const c_char) -> c_int =
    crate::x509::x509_d2::X509_STORE_load_path;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *const c_char,
    *mut c_void,
    *const c_char,
) -> c_int = X509_STORE_load_store_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *const c_char,
    *mut c_void,
    *const c_char,
) -> c_int = crate::x509::x509_d2::X509_STORE_load_store_ex;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *mut c_void,
    *const c_char,
) -> c_int = X509_STORE_set_default_paths_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Store,
    *mut c_void,
    *const c_char,
) -> c_int = crate::x509::x509_d2::X509_STORE_set_default_paths_ex;

const _: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut crate::x509_leaf::X509StoreCtx =
    X509_STORE_CTX_new_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut crate::x509_leaf::X509StoreCtx =
    crate::x509::x509_vfy::X509_STORE_CTX_new_ex;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx) = X509_STORE_CTX_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx) =
    crate::x509::x509_vfy::X509_STORE_CTX_free;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509StoreCtx,
    *mut crate::x509_leaf::X509Store,
    *mut crate::x509_leaf::X509,
    *mut crate::evp_leaf::OpenSslStack,
) -> c_int = X509_STORE_CTX_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509StoreCtx,
    *mut crate::x509_leaf::X509Store,
    *mut crate::x509_leaf::X509,
    *mut crate::evp_leaf::OpenSslStack,
) -> c_int = crate::x509::x509_vfy::X509_STORE_CTX_init;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx, *const c_char) -> c_int =
    X509_STORE_CTX_set_default;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx, *const c_char) -> c_int =
    crate::x509::x509_vfy::X509_STORE_CTX_set_default;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx, c_int, *mut c_void) -> c_int =
    X509_STORE_CTX_set_ex_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx, c_int, *mut c_void) -> c_int =
    crate::x509::x509_vfy::X509_STORE_CTX_set_ex_data;
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509StoreCtx) -> c_int =
    X509_STORE_CTX_get_error;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509StoreCtx) -> c_int =
    crate::x509::x509_vfy::X509_STORE_CTX_get_error;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx, c_int) =
    X509_STORE_CTX_set_error;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx, c_int) =
    crate::x509::x509_vfy::X509_STORE_CTX_set_error;
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509StoreCtx,
) -> *mut crate::evp_leaf::OpenSslStack = X509_STORE_CTX_get0_chain;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509StoreCtx,
) -> *mut crate::evp_leaf::OpenSslStack = crate::x509::x509_vfy::X509_STORE_CTX_get0_chain;
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509StoreCtx,
) -> *mut crate::evp_leaf::OpenSslStack = X509_STORE_CTX_get1_chain;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509StoreCtx,
) -> *mut crate::evp_leaf::OpenSslStack = crate::x509::x509_vfy::X509_STORE_CTX_get1_chain;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509StoreCtx,
    crate::x509_leaf::X509_STORE_CTX_verify_cb,
) = X509_STORE_CTX_set_verify_cb;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509StoreCtx,
    crate::x509_leaf::X509_STORE_CTX_verify_cb,
) = crate::x509::x509_vfy::X509_STORE_CTX_set_verify_cb;
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509StoreCtx,
) -> *mut crate::x509_leaf::X509VerifyParam = X509_STORE_CTX_get0_param;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509StoreCtx,
) -> *mut crate::x509_leaf::X509VerifyParam = crate::x509::x509_vfy::X509_STORE_CTX_get0_param;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx) -> c_int = X509_verify_cert;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509StoreCtx) -> c_int =
    crate::x509::x509_vfy::X509_verify_cert;

const _: extern "C" fn() -> *mut crate::x509_leaf::X509VerifyParam = X509_VERIFY_PARAM_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *mut crate::x509_leaf::X509VerifyParam =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_new;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam) = X509_VERIFY_PARAM_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam) =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_free;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const crate::x509_leaf::X509VerifyParam,
) -> c_int = X509_VERIFY_PARAM_inherit;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const crate::x509_leaf::X509VerifyParam,
) -> c_int = crate::x509::x509_vpm::X509_VERIFY_PARAM_inherit;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const crate::x509_leaf::X509VerifyParam,
) -> c_int = X509_VERIFY_PARAM_set1;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const crate::x509_leaf::X509VerifyParam,
) -> c_int = crate::x509::x509_vpm::X509_VERIFY_PARAM_set1;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) -> c_int =
    X509_VERIFY_PARAM_set_purpose;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) -> c_int =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_set_purpose;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) -> c_int =
    X509_VERIFY_PARAM_set_trust;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) -> c_int =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_set_trust;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) =
    X509_VERIFY_PARAM_set_depth;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_set_depth;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) =
    X509_VERIFY_PARAM_set_auth_level;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_set_auth_level;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) -> *mut c_char =
    X509_VERIFY_PARAM_get0_host;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_int) -> *mut c_char =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_get0_host;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const c_char,
    usize,
) -> c_int = X509_VERIFY_PARAM_set1_host;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const c_char,
    usize,
) -> c_int = crate::x509::x509_vpm::X509_VERIFY_PARAM_set1_host;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const c_char,
    usize,
) -> c_int = X509_VERIFY_PARAM_add1_host;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const c_char,
    usize,
) -> c_int = crate::x509::x509_vpm::X509_VERIFY_PARAM_add1_host;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_uint) =
    X509_VERIFY_PARAM_set_hostflags;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, c_uint) =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_set_hostflags;
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509VerifyParam) -> *mut c_char =
    X509_VERIFY_PARAM_get0_peername;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509VerifyParam) -> *mut c_char =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_get0_peername;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *mut crate::x509_leaf::X509VerifyParam,
) = X509_VERIFY_PARAM_move_peername;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *mut crate::x509_leaf::X509VerifyParam,
) = crate::x509::x509_vpm::X509_VERIFY_PARAM_move_peername;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam) -> *mut c_char =
    X509_VERIFY_PARAM_get1_ip_asc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam) -> *mut c_char =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_get1_ip_asc;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const c_uchar,
    usize,
) -> c_int = X509_VERIFY_PARAM_set1_ip;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509VerifyParam,
    *const c_uchar,
    usize,
) -> c_int = crate::x509::x509_vpm::X509_VERIFY_PARAM_set1_ip;
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, *const c_char) -> c_int =
    X509_VERIFY_PARAM_set1_ip_asc;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509VerifyParam, *const c_char) -> c_int =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_set1_ip_asc;
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509VerifyParam) -> c_int =
    X509_VERIFY_PARAM_get_depth;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509VerifyParam) -> c_int =
    crate::x509::x509_vpm::X509_VERIFY_PARAM_get_depth;

const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Lookup,
    c_int,
    *const c_char,
    c_long,
    *mut *mut c_char,
) -> c_int = X509_LOOKUP_ctrl;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Lookup,
    c_int,
    *const c_char,
    c_long,
    *mut *mut c_char,
) -> c_int = crate::x509::x509_lu::X509_LOOKUP_ctrl;
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Lookup,
    c_int,
    *const c_char,
    c_long,
    *mut *mut c_char,
    *mut c_void,
    *const c_char,
) -> c_int = X509_LOOKUP_ctrl_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Lookup,
    c_int,
    *const c_char,
    c_long,
    *mut *mut c_char,
    *mut c_void,
    *const c_char,
) -> c_int = crate::x509::x509_lu::X509_LOOKUP_ctrl_ex;
const _: unsafe extern "C" fn() -> *mut crate::x509_leaf::X509LookupMethod = X509_LOOKUP_hash_dir;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn() -> *mut crate::x509_leaf::X509LookupMethod =
    crate::x509::by_dir::X509_LOOKUP_hash_dir;
const _: unsafe extern "C" fn() -> *mut crate::x509_leaf::X509LookupMethod = X509_LOOKUP_file;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn() -> *mut crate::x509_leaf::X509LookupMethod =
    crate::x509::by_file::X509_LOOKUP_file;
const _: unsafe extern "C" fn() -> *mut crate::x509_leaf::X509LookupMethod = X509_LOOKUP_store;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn() -> *mut crate::x509_leaf::X509LookupMethod =
    crate::x509::by_store::X509_LOOKUP_store;

const _: unsafe extern "C" fn(
    *mut *mut c_void,
    *mut *const c_uchar,
    c_long,
    *const crate::asn1_leaf::Asn1Item,
) -> *mut c_void = ASN1_item_d2i;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut *mut c_void,
    *mut *const c_uchar,
    c_long,
    *const crate::asn1_leaf::Asn1Item,
) -> *mut c_void = crate::asn1::d2i::ASN1_item_d2i;

const _: unsafe extern "C" fn(
    *const c_void,
    *mut *mut c_uchar,
    *const crate::asn1_leaf::Asn1Item,
) -> c_int = ASN1_item_i2d;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const c_void,
    *mut *mut c_uchar,
    *const crate::asn1_leaf::Asn1Item,
) -> c_int = crate::asn1::i2d::ASN1_item_i2d;

const _: unsafe extern "C" fn(*mut c_void, *const crate::asn1_leaf::Asn1Item) = ASN1_item_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, *const crate::asn1_leaf::Asn1Item) =
    crate::asn1::fre::ASN1_item_free;

const _: unsafe extern "C" fn(*mut crate::asn1_leaf::Asn1String) = ASN1_STRING_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::asn1_leaf::Asn1String) =
    crate::asn1::string::ASN1_STRING_free;

const _: unsafe extern "C" fn(*mut crate::asn1_leaf::Asn1String, c_long) -> c_int =
    ASN1_INTEGER_set;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::asn1_leaf::Asn1String, c_long) -> c_int =
    crate::asn1::prim::ASN1_INTEGER_set;

const _: unsafe extern "C" fn(
    c_int,
    *mut *mut crate::evp_leaf::EvpPkey,
    *mut *const c_uchar,
    c_long,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = d2i_PrivateKey_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    c_int,
    *mut *mut crate::evp_leaf::EvpPkey,
    *mut *const c_uchar,
    c_long,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = crate::asn1::d2i_pr::d2i_PrivateKey_ex;

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *const crate::x509_leaf::X509Name,
    c_int,
    c_ulong,
) -> c_int = X509_NAME_print_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *const crate::x509_leaf::X509Name,
    c_int,
    c_ulong,
) -> c_int = crate::asn1::a_strex::X509_NAME_print_ex;

const _: extern "C" fn() -> *mut crate::x509_leaf::X509Name = X509_NAME_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *mut crate::x509_leaf::X509Name = crate::x509::x_name::X509_NAME_new;

const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509Name) = X509_NAME_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509Name) =
    crate::x509::x_name::X509_NAME_free;

const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509Name,
) -> *mut crate::x509_leaf::X509Name = X509_NAME_dup;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509Name,
) -> *mut crate::x509_leaf::X509Name = crate::x509::x_name::X509_NAME_dup;

const _: unsafe extern "C" fn(
    *mut *mut crate::x509_leaf::X509Name,
    *mut *const c_uchar,
    c_long,
) -> *mut crate::x509_leaf::X509Name = d2i_X509_NAME;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut *mut crate::x509_leaf::X509Name,
    *mut *const c_uchar,
    c_long,
) -> *mut crate::x509_leaf::X509Name = crate::x509::x_name::d2i_X509_NAME;

const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509Name,
    *const crate::x509_leaf::X509Name,
) -> c_int = X509_NAME_cmp;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509Name,
    *const crate::x509_leaf::X509Name,
) -> c_int = crate::x509::x509_cmp::X509_NAME_cmp;

const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Name,
    *const c_char,
    c_int,
    *const c_uchar,
    c_int,
    c_int,
    c_int,
) -> c_int = X509_NAME_add_entry_by_txt;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509Name,
    *const c_char,
    c_int,
    *const c_uchar,
    c_int,
    c_int,
    c_int,
) -> c_int = crate::x509::x509name::X509_NAME_add_entry_by_txt;

const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack) = OSSL_STACK_OF_X509_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack) =
    crate::x509::t_x509::OSSL_STACK_OF_X509_free;

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut crate::x509_leaf::X509,
    c_ulong,
    c_ulong,
) -> c_int = X509_print_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut crate::x509_leaf::X509,
    c_ulong,
    c_ulong,
) -> c_int = crate::x509::t_x509::X509_print_ex;

const _: unsafe extern "C" fn(*const c_char) -> *mut crate::asn1_leaf::Asn1String = a2i_IPADDRESS;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char) -> *mut crate::asn1_leaf::Asn1String =
    crate::x509::v3_utl::a2i_IPADDRESS;

const _: unsafe extern "C" fn(*const crate::x509_leaf::X509) -> *mut crate::x509_leaf::X509Name =
    X509_get_subject_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509) -> *mut crate::x509_leaf::X509Name =
    crate::x509::x509_cmp::X509_get_subject_name;

const _: unsafe extern "C" fn(*const crate::x509_leaf::X509) -> *mut crate::evp_leaf::EvpPkey =
    X509_get0_pubkey;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509) -> *mut crate::evp_leaf::EvpPkey =
    crate::x509::x509_cmp::X509_get0_pubkey;

const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509) -> *mut crate::evp_leaf::EvpPkey =
    X509_get_pubkey;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509) -> *mut crate::evp_leaf::EvpPkey =
    crate::x509::x509_cmp::X509_get_pubkey;

const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509,
    *const crate::evp_leaf::EvpPkey,
) -> c_int = X509_check_private_key;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::x509_leaf::X509,
    *const crate::evp_leaf::EvpPkey,
) -> c_int = crate::x509::x509_cmp::X509_check_private_key;

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::OpenSslStack,
) -> *mut crate::evp_leaf::OpenSslStack = X509_chain_up_ref;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::OpenSslStack,
) -> *mut crate::evp_leaf::OpenSslStack = crate::x509::x509_cmp::X509_chain_up_ref;

const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509) -> c_int = X509_up_ref;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509) -> c_int =
    crate::x509::x509_set::X509_up_ref;

const _: extern "C" fn(c_long) -> *const c_char = X509_verify_cert_error_string;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn(c_long) -> *const c_char =
    crate::x509::x509_txt::X509_verify_cert_error_string;

const _: unsafe extern "C" fn(
    *mut crate::asn1_leaf::Asn1String,
    c_long,
) -> *mut crate::asn1_leaf::Asn1String = X509_gmtime_adj;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::asn1_leaf::Asn1String,
    c_long,
) -> *mut crate::asn1_leaf::Asn1String = crate::x509::x509_vfy::X509_gmtime_adj;

const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509,
    *mut crate::evp_leaf::EvpPkey,
    *const crate::evp_leaf::EvpMd,
) -> c_int = X509_sign;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509,
    *mut crate::evp_leaf::EvpPkey,
    *const crate::evp_leaf::EvpMd,
) -> c_int = crate::x509::x_all::X509_sign;

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::x509_leaf::X509,
) -> *mut crate::x509_leaf::X509 = d2i_X509_bio;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::x509_leaf::X509,
) -> *mut crate::x509_leaf::X509 = crate::x509::x_all::d2i_X509_bio;

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::evp_leaf::RsaHandle,
) -> *mut crate::evp_leaf::RsaHandle = d2i_RSAPrivateKey_bio;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::evp_leaf::RsaHandle,
) -> *mut crate::evp_leaf::RsaHandle = crate::rsa_abi::d2i_RSAPrivateKey_bio;

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::evp_leaf::EvpPkey,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = d2i_PrivateKey_ex_bio;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::evp_leaf::EvpPkey,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = crate::x509::x_all::d2i_PrivateKey_ex_bio;

const _: unsafe extern "C" fn(
    *mut *mut crate::evp_leaf::EvpPkey,
    *mut *const c_uchar,
    c_long,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = d2i_PUBKEY_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut *mut crate::evp_leaf::EvpPkey,
    *mut *const c_uchar,
    c_long,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = crate::x509::x_pubkey::d2i_PUBKEY_ex;

const _: unsafe extern "C" fn(
    *mut *mut crate::evp_leaf::EvpPkey,
    *mut *const c_uchar,
    c_long,
) -> *mut crate::evp_leaf::EvpPkey = d2i_PUBKEY;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut *mut crate::evp_leaf::EvpPkey,
    *mut *const c_uchar,
    c_long,
) -> *mut crate::evp_leaf::EvpPkey = crate::x509::x_pubkey::d2i_PUBKEY;

const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey, *mut *mut c_uchar) -> c_int =
    i2d_PUBKEY;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey, *mut *mut c_uchar) -> c_int =
    crate::x509::x_pubkey::i2d_PUBKEY;

const _: extern "C" fn() -> *mut crate::x509_leaf::X509 = X509_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *mut crate::x509_leaf::X509 = crate::x509::x_x509::X509_new;

const _: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut crate::x509_leaf::X509 =
    X509_new_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut crate::x509_leaf::X509 =
    crate::x509::x_x509::X509_new_ex;

const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509) = X509_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509) = crate::x509::x_x509::X509_free;

const _: unsafe extern "C" fn(
    *mut *mut crate::x509_leaf::X509,
    *mut *const c_uchar,
    c_long,
) -> *mut crate::x509_leaf::X509 = d2i_X509;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut *mut crate::x509_leaf::X509,
    *mut *const c_uchar,
    c_long,
) -> *mut crate::x509_leaf::X509 = crate::x509::x_x509::d2i_X509;

const _: unsafe extern "C" fn(*const crate::x509_leaf::X509, *mut *mut c_uchar) -> c_int = i2d_X509;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::x509_leaf::X509, *mut *mut c_uchar) -> c_int =
    crate::x509::x_x509::i2d_X509;

const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = X509_it;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = crate::x509::x_x509::X509_it;

const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509, c_long) -> c_int = X509_set_version;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509, c_long) -> c_int =
    crate::x509::x509_set::X509_set_version;

const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509,
    *const crate::x509_leaf::X509Name,
) -> c_int = X509_set_issuer_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509,
    *const crate::x509_leaf::X509Name,
) -> c_int = crate::x509::x509_set::X509_set_issuer_name;

const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509,
    *const crate::x509_leaf::X509Name,
) -> c_int = X509_set_subject_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::x509_leaf::X509,
    *const crate::x509_leaf::X509Name,
) -> c_int = crate::x509::x509_set::X509_set_subject_name;

const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509, *mut crate::evp_leaf::EvpPkey) -> c_int =
    X509_set_pubkey;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::x509_leaf::X509, *mut crate::evp_leaf::EvpPkey) -> c_int =
    crate::x509::x509_set::X509_set_pubkey;

const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = ASN1_OCTET_STRING_it;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item =
    crate::asn1::items::ASN1_OCTET_STRING_it;
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = INT32_it;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = crate::asn1::x_int64::INT32_it;
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = UINT32_it;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = crate::asn1::x_int64::UINT32_it;
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = ZINT32_it;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = crate::asn1::x_int64::ZINT32_it;
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = ZUINT32_it;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = crate::asn1::x_int64::ZUINT32_it;
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = ZINT64_it;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = crate::asn1::x_int64::ZINT64_it;
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = ZUINT64_it;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::asn1_leaf::Asn1Item = crate::asn1::x_int64::ZUINT64_it;

// --- Exported object-name ABI (continued) -----------------------------------
//
// `OBJ_nid2ln` and `OBJ_txt2nid` are the long-name and text-to-NID lookups the
// SSL tree uses. Their definitions live in the private object module; the
// coercion items below tie each declaration to them.
unsafe extern "C" {
    /// `const char *OBJ_nid2ln(int n)` — NULL when there is no such NID.
    pub(crate) safe fn OBJ_nid2ln(n: c_int) -> *const c_char;

    /// `int OBJ_txt2nid(const char *s)` — `NID_undef` when unrecognised.
    ///
    /// # Safety
    /// `s` must be NULL or a NUL-terminated C string valid for the call.
    pub(crate) unsafe fn OBJ_txt2nid(s: *const c_char) -> c_int;
}

const _: extern "C" fn(c_int) -> *const c_char = OBJ_nid2ln;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn(c_int) -> *const c_char = crate::runtime::obj::OBJ_nid2ln;
const _: unsafe extern "C" fn(*const c_char) -> c_int = OBJ_txt2nid;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char) -> c_int = crate::runtime::obj::OBJ_txt2nid;

// --- Exported BIO ABI -------------------------------------------------------
//
// The SSL tree creates and releases BIOs through the exported constructors and
// destructors. The opaque `Bio`/`BioMethod` types are the definitions' own, so
// the declaration and the coercion carry them unchanged.
unsafe extern "C" {
    /// `BIO *BIO_new(const BIO_METHOD *method)` — NULL on failure.
    ///
    /// # Safety
    /// `method` must be NULL or a valid method pointer valid for the call.
    pub(crate) unsafe fn BIO_new(
        method: *const crate::evp_leaf::BioMethod,
    ) -> *mut crate::evp_leaf::Bio;

    /// `int BIO_free(BIO *a)`
    ///
    /// # Safety
    /// `bio` must be NULL or a live BIO owned by the caller and not yet freed.
    pub(crate) unsafe fn BIO_free(bio: *mut crate::evp_leaf::Bio) -> c_int;
}

const _: unsafe extern "C" fn(*const crate::evp_leaf::BioMethod) -> *mut crate::evp_leaf::Bio =
    BIO_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::BioMethod) -> *mut crate::evp_leaf::Bio =
    crate::runtime::bio::BIO_new;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int = BIO_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int = crate::runtime::bio::BIO_free;

// --- Exported stack function ABI --------------------------------------------
//
// The SSL tree manipulates `STACK_OF(...)` values through the exported
// `OPENSSL_sk_*` entry points. `OpenSslStack` and the comparison/free callback
// shapes are leaf types (`crate::evp_leaf::OpenSslStack` and function pointers
// over `core::ffi` scalars), so a split libssl artifact reaches them here.
unsafe extern "C" {
    /// `_STACK *OPENSSL_sk_new_null(void)`
    pub(crate) safe fn OPENSSL_sk_new_null() -> *mut crate::evp_leaf::OpenSslStack;

    /// `_STACK *OPENSSL_sk_new_reserve(OPENSSL_sk_compfunc cmp, int n)`
    ///
    /// # Safety
    /// `cmp`, when present, must be a valid comparison callback for the elements.
    pub(crate) safe fn OPENSSL_sk_new_reserve(
        cmp: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
        n: c_int,
    ) -> *mut crate::evp_leaf::OpenSslStack;

    /// `int OPENSSL_sk_num(const _STACK *st)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack.
    pub(crate) unsafe fn OPENSSL_sk_num(st: *const crate::evp_leaf::OpenSslStack) -> c_int;

    /// `int OPENSSL_sk_push(_STACK *st, const void *data)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack; `data` is stored without ownership transfer.
    pub(crate) unsafe fn OPENSSL_sk_push(
        st: *mut crate::evp_leaf::OpenSslStack,
        data: *const c_void,
    ) -> c_int;

    /// `void *OPENSSL_sk_value(const _STACK *st, int i)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack; `i` is an index the caller accepts.
    pub(crate) unsafe fn OPENSSL_sk_value(
        st: *const crate::evp_leaf::OpenSslStack,
        i: c_int,
    ) -> *mut c_void;

    /// `void OPENSSL_sk_free(_STACK *st)`
    ///
    /// # Safety
    /// `st` is NULL or a stack the caller owns and does not use again.
    pub(crate) unsafe fn OPENSSL_sk_free(st: *mut crate::evp_leaf::OpenSslStack);

    /// `void OPENSSL_sk_pop_free(_STACK *st, OPENSSL_sk_freefunc func)`
    ///
    /// # Safety
    /// `st` is NULL or owned; `func` releases each element exactly once.
    pub(crate) unsafe fn OPENSSL_sk_pop_free(
        st: *mut crate::evp_leaf::OpenSslStack,
        func: Option<unsafe extern "C" fn(*mut c_void)>,
    );

    /// `_STACK *OPENSSL_sk_dup(const _STACK *st)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack.
    pub(crate) unsafe fn OPENSSL_sk_dup(
        st: *const crate::evp_leaf::OpenSslStack,
    ) -> *mut crate::evp_leaf::OpenSslStack;

    /// `int OPENSSL_sk_find(_STACK *st, const void *data)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack; `data` is readable for the comparison.
    pub(crate) unsafe fn OPENSSL_sk_find(
        st: *mut crate::evp_leaf::OpenSslStack,
        data: *const c_void,
    ) -> c_int;

    /// `int OPENSSL_sk_insert(_STACK *st, const void *data, int where)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack; `data` is stored without ownership transfer.
    pub(crate) unsafe fn OPENSSL_sk_insert(
        st: *mut crate::evp_leaf::OpenSslStack,
        data: *const c_void,
        where_: c_int,
    ) -> c_int;

    /// `void *OPENSSL_sk_delete(_STACK *st, int loc)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack.
    pub(crate) unsafe fn OPENSSL_sk_delete(
        st: *mut crate::evp_leaf::OpenSslStack,
        loc: c_int,
    ) -> *mut c_void;

    /// `OPENSSL_sk_compfunc OPENSSL_sk_set_cmp_func(_STACK *st,
    /// OPENSSL_sk_compfunc cmp)`
    ///
    /// # Safety
    /// `st` is NULL or live; `cmp` is a valid comparison callback when present.
    pub(crate) unsafe fn OPENSSL_sk_set_cmp_func(
        st: *mut crate::evp_leaf::OpenSslStack,
        cmp: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
    ) -> Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>;

    /// `void OPENSSL_sk_sort(_STACK *st)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack whose comparison callback is valid.
    pub(crate) unsafe fn OPENSSL_sk_sort(st: *mut crate::evp_leaf::OpenSslStack);

    /// `int OPENSSL_sk_unshift(_STACK *st, const void *data)`
    ///
    /// # Safety
    /// `st` is NULL or a live stack; `data` is stored without transfer.
    pub(crate) unsafe fn OPENSSL_sk_unshift(
        st: *mut crate::evp_leaf::OpenSslStack,
        data: *const c_void,
    ) -> c_int;
}

const _: extern "C" fn() -> *mut crate::evp_leaf::OpenSslStack = OPENSSL_sk_new_null;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *mut crate::evp_leaf::OpenSslStack =
    crate::runtime::stack::OPENSSL_sk_new_null;
const _: extern "C" fn(
    Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
    c_int,
) -> *mut crate::evp_leaf::OpenSslStack = OPENSSL_sk_new_reserve;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn(
    Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
    c_int,
) -> *mut crate::evp_leaf::OpenSslStack = crate::runtime::stack::OPENSSL_sk_new_reserve;
const _: unsafe extern "C" fn(*const crate::evp_leaf::OpenSslStack) -> c_int = OPENSSL_sk_num;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::OpenSslStack) -> c_int =
    crate::runtime::stack::OPENSSL_sk_num;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, *const c_void) -> c_int =
    OPENSSL_sk_push;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, *const c_void) -> c_int =
    crate::runtime::stack::OPENSSL_sk_push;
const _: unsafe extern "C" fn(*const crate::evp_leaf::OpenSslStack, c_int) -> *mut c_void =
    OPENSSL_sk_value;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::OpenSslStack, c_int) -> *mut c_void =
    crate::runtime::stack::OPENSSL_sk_value;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack) = OPENSSL_sk_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack) =
    crate::runtime::stack::OPENSSL_sk_free;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::OpenSslStack,
    Option<unsafe extern "C" fn(*mut c_void)>,
) = OPENSSL_sk_pop_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::OpenSslStack,
    Option<unsafe extern "C" fn(*mut c_void)>,
) = crate::runtime::stack::OPENSSL_sk_pop_free;
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::OpenSslStack,
) -> *mut crate::evp_leaf::OpenSslStack = OPENSSL_sk_dup;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::OpenSslStack,
) -> *mut crate::evp_leaf::OpenSslStack = crate::runtime::stack::OPENSSL_sk_dup;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, *const c_void) -> c_int =
    OPENSSL_sk_find;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, *const c_void) -> c_int =
    crate::runtime::stack::OPENSSL_sk_find;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, *const c_void, c_int) -> c_int =
    OPENSSL_sk_insert;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, *const c_void, c_int) -> c_int =
    crate::runtime::stack::OPENSSL_sk_insert;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, c_int) -> *mut c_void =
    OPENSSL_sk_delete;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, c_int) -> *mut c_void =
    crate::runtime::stack::OPENSSL_sk_delete;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::OpenSslStack,
    Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) -> Option<
    unsafe extern "C" fn(*const c_void, *const c_void) -> c_int,
> = OPENSSL_sk_set_cmp_func;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::OpenSslStack,
    Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) -> Option<
    unsafe extern "C" fn(*const c_void, *const c_void) -> c_int,
> = crate::runtime::stack::OPENSSL_sk_set_cmp_func;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack) = OPENSSL_sk_sort;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack) =
    crate::runtime::stack::OPENSSL_sk_sort;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, *const c_void) -> c_int =
    OPENSSL_sk_unshift;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OpenSslStack, *const c_void) -> c_int =
    crate::runtime::stack::OPENSSL_sk_unshift;

// --- Exported bignum ABI -----------------------------------------------------
//
// The SSL tree names the `BIGNUM` handle and the `BN_*` entry points used for
// SRP and key-parameter marshalling. `BigNum` is the leaf definition from
// `crate::evp_leaf`; it is re-exported here so a consumer names the ABI rather
// than the `bn` tree. Every function below operates only on its arguments and
// holds no process or thread state of its own, so moving the reference to this
// boundary does not move any state.
pub(crate) use crate::evp_leaf::BigNum;

// `BigNum`'s magnitude is a Rust `Vec`, so `improper_ctypes` treats the pointee
// as non-FFI-safe even though the C ABI only ever sees an opaque `BIGNUM *`.
// Same limitation documented on `EVP_PKEY_get_bn_param` below.
#[allow(improper_ctypes)]
unsafe extern "C" {
    /// `void BN_free(BIGNUM *a)`
    ///
    /// # Safety
    /// `a` must be NULL or a live `BIGNUM` this library allocated and has not
    /// freed.
    pub(crate) unsafe fn BN_free(a: *mut BigNum);

    /// `void BN_clear_free(BIGNUM *a)`
    ///
    /// # Safety
    /// As for [`BN_free`]; a secure bignum's storage is cleansed as the
    /// authority's `BN_clear_free` does.
    pub(crate) unsafe fn BN_clear_free(a: *mut BigNum);

    /// `BIGNUM *BN_dup(const BIGNUM *a)`
    ///
    /// # Safety
    /// `a` must be NULL or point to a live `BIGNUM`.
    pub(crate) unsafe fn BN_dup(a: *const BigNum) -> *mut BigNum;

    /// `BIGNUM *BN_copy(BIGNUM *a, const BIGNUM *b)`
    ///
    /// # Safety
    /// `a` and `b` must each be NULL or live.
    pub(crate) unsafe fn BN_copy(a: *mut BigNum, b: *const BigNum) -> *mut BigNum;

    /// `int BN_num_bits(const BIGNUM *a)`
    ///
    /// # Safety
    /// `a` must be NULL or point to a live `BIGNUM`.
    pub(crate) unsafe fn BN_num_bits(a: *const BigNum) -> c_int;

    /// `BIGNUM *BN_bin2bn(const unsigned char *s, int len, BIGNUM *ret)`
    ///
    /// # Safety
    /// `s` must point to at least `len` readable bytes when `len` is positive;
    /// `ret` must be NULL or a live, uniquely-owned `BIGNUM`.
    pub(crate) unsafe fn BN_bin2bn(s: *const u8, len: c_int, ret: *mut BigNum) -> *mut BigNum;

    /// `int BN_bn2bin(const BIGNUM *a, unsigned char *to)`
    ///
    /// # Safety
    /// `a` must be NULL or live; `to` must point to at least
    /// `(BN_num_bits(a) + 7) / 8` writable bytes when that count is non-zero,
    /// and may be NULL when it is zero.
    pub(crate) unsafe fn BN_bn2bin(a: *const BigNum, to: *mut u8) -> c_int;

    // The SRP group computations and the parameter-builder BIGNUM push take
    // `BIGNUM`s, so they share this block's documented `improper_ctypes`
    // exemption (the C ABI sees only an opaque `BIGNUM *`).

    /// `BIGNUM *SRP_Calc_A(const BIGNUM *a, const BIGNUM *N, const BIGNUM *g)`
    ///
    /// # Safety
    /// `a`, `N` and `g` are NULL or live `BIGNUM`s.
    pub(crate) unsafe fn SRP_Calc_A(
        a: *const BigNum,
        N: *const BigNum,
        g: *const BigNum,
    ) -> *mut BigNum;

    /// `BIGNUM *SRP_Calc_B_ex(const BIGNUM *b, const BIGNUM *N, const BIGNUM *g,
    /// const BIGNUM *v, OSSL_LIB_CTX *libctx, const char *propq)`
    ///
    /// # Safety
    /// `b`, `N`, `g` and `v` are NULL or live `BIGNUM`s; `libctx` is NULL or a live
    /// library context; `propq` is NULL or NUL-terminated.
    pub(crate) unsafe fn SRP_Calc_B_ex(
        b: *const BigNum,
        N: *const BigNum,
        g: *const BigNum,
        v: *const BigNum,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut BigNum;

    /// `SRP_gN *SRP_get_default_gN(const char *id)`
    ///
    /// # Safety
    /// `id` is NULL or NUL-terminated.
    pub(crate) unsafe fn SRP_get_default_gN(id: *const c_char) -> *mut crate::srp_leaf::SrpGN;

    /// `int OSSL_PARAM_BLD_push_BN(OSSL_PARAM_BLD *bld, const char *key,
    /// const BIGNUM *bn)`
    ///
    /// # Safety
    /// `bld` is live; `key` is NUL-terminated; `bn` is live.
    pub(crate) unsafe fn OSSL_PARAM_BLD_push_BN(
        bld: *mut crate::params_leaf::ParamBldHandle,
        key: *const c_char,
        bn: *const BigNum,
    ) -> c_int;
}

const _: unsafe extern "C" fn(*mut BigNum) = BN_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut BigNum) = crate::bn::bignum::BN_free;
const _: unsafe extern "C" fn(*mut BigNum) = BN_clear_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut BigNum) = crate::bn::bignum::BN_clear_free;
const _: unsafe extern "C" fn(*const BigNum) -> *mut BigNum = BN_dup;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const BigNum) -> *mut BigNum = crate::bn::bignum::BN_dup;
const _: unsafe extern "C" fn(*mut BigNum, *const BigNum) -> *mut BigNum = BN_copy;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut BigNum, *const BigNum) -> *mut BigNum =
    crate::bn::bignum::BN_copy;
const _: unsafe extern "C" fn(*const BigNum) -> c_int = BN_num_bits;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const BigNum) -> c_int = crate::bn::bignum::BN_num_bits;
const _: unsafe extern "C" fn(*const u8, c_int, *mut BigNum) -> *mut BigNum = BN_bin2bn;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const u8, c_int, *mut BigNum) -> *mut BigNum =
    crate::bn::bignum::BN_bin2bn;
const _: unsafe extern "C" fn(*const BigNum, *mut u8) -> c_int = BN_bn2bin;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const BigNum, *mut u8) -> c_int = crate::bn::bignum::BN_bn2bin;

// --- Exported legacy-RSA ABI ------------------------------------------------
//
// The legacy-`RSA` entry points the SSL tree calls directly: the `RSA` lifecycle,
// the reference count, the PKCS#1/PSS control setters and the RPK decoder. Each
// operates only on the object handed to it — the reference count and the key
// components are fields of that object, not process or thread state — so naming
// the export here moves no state.
//
// `Rsa` is the stateful key object defined in `crate::rsa`; the C ABI only ever
// passes an opaque `RSA *`, so the declarations name the zero-sized
// `crate::evp_leaf::RsaHandle` and the exported symbols are defined by handle-typed
// wrappers in `crate::rsa_abi` (crypto-only, gated out of the SSL artifact) that
// cast pointer-to-pointer to `crate::rsa::Rsa`. The declaration therefore no longer
// names the gated `rsa` tree; `Rsa` stays private to its owner module.
unsafe extern "C" {
    /// `void RSA_free(RSA *r)`
    ///
    /// # Safety
    /// `r` must be NULL or a live `RSA` this library allocated and has not freed.
    pub(crate) unsafe fn RSA_free(r: *mut crate::evp_leaf::RsaHandle);

    /// `int RSA_up_ref(RSA *r)` — `rsa_lib.c:193-203`.
    ///
    /// # Safety
    /// `r` must be a live `RSA` object.
    pub(crate) unsafe fn RSA_up_ref(r: *mut crate::evp_leaf::RsaHandle) -> c_int;

    /// `int EVP_PKEY_CTX_set_rsa_padding(EVP_PKEY_CTX *ctx, int pad_mode)` —
    /// `rsa_lib.c:1042-1046`.
    ///
    /// # Safety
    /// `ctx` must be NULL or a live `EVP_PKEY_CTX`.
    // `EvpPkeyCtx` carries a Rust `Vec`, so `improper_ctypes` treats the pointee as
    // non-FFI-safe even though the C ABI only ever sees an opaque `EVP_PKEY_CTX *`.
    // Same limitation documented on `EVP_PKEY_get_bn_param` below.
    #[allow(improper_ctypes)]
    pub(crate) unsafe fn EVP_PKEY_CTX_set_rsa_padding(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        pad_mode: c_int,
    ) -> c_int;

    /// `int EVP_PKEY_CTX_set_rsa_mgf1_md(EVP_PKEY_CTX *ctx, const EVP_MD *md)` —
    /// `rsa_lib.c:1074-1078`.
    ///
    /// # Safety
    /// `ctx` must be NULL or a live `EVP_PKEY_CTX`; `md` NULL or a live digest method.
    #[allow(improper_ctypes)]
    pub(crate) unsafe fn EVP_PKEY_CTX_set_rsa_mgf1_md(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        md: *const crate::evp_leaf::EvpMd,
    ) -> c_int;

    /// `int EVP_PKEY_CTX_set_rsa_pss_saltlen(EVP_PKEY_CTX *ctx, int saltlen)` —
    /// `rsa_lib.c:1082-1086`.
    ///
    /// # Safety
    /// `ctx` must be NULL or a live `EVP_PKEY_CTX`.
    #[allow(improper_ctypes)]
    pub(crate) unsafe fn EVP_PKEY_CTX_set_rsa_pss_saltlen(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        saltlen: c_int,
    ) -> c_int;

    /// `RSA *d2i_RSAPrivateKey(RSA **a, const unsigned char **in, long len)` —
    /// `rsa_asn1.c` (`PKCS1_PRINTABLE` decoder).
    ///
    /// # Safety
    /// `a` must be NULL or a writable slot holding NULL or a live `RSA`; `in_` must
    /// point to a readable pointer to at least `len` bytes when `len` is positive.
    pub(crate) unsafe fn d2i_RSAPrivateKey(
        a: *mut *mut crate::evp_leaf::RsaHandle,
        in_: *mut *const c_uchar,
        len: c_long,
    ) -> *mut crate::evp_leaf::RsaHandle;
}

const _: unsafe extern "C" fn(*mut crate::evp_leaf::RsaHandle) = RSA_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::RsaHandle) = crate::rsa_abi::RSA_free;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::RsaHandle) -> c_int = RSA_up_ref;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::RsaHandle) -> c_int =
    crate::rsa_abi::RSA_up_ref;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx, c_int) -> c_int =
    EVP_PKEY_CTX_set_rsa_padding;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx, c_int) -> c_int =
    crate::rsa::ctrl::EVP_PKEY_CTX_set_rsa_padding;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::EvpMd,
) -> c_int = EVP_PKEY_CTX_set_rsa_mgf1_md;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::EvpMd,
) -> c_int = crate::rsa::ctrl::EVP_PKEY_CTX_set_rsa_mgf1_md;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx, c_int) -> c_int =
    EVP_PKEY_CTX_set_rsa_pss_saltlen;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx, c_int) -> c_int =
    crate::rsa::ctrl::EVP_PKEY_CTX_set_rsa_pss_saltlen;
const _: unsafe extern "C" fn(
    *mut *mut crate::evp_leaf::RsaHandle,
    *mut *const c_uchar,
    c_long,
) -> *mut crate::evp_leaf::RsaHandle = d2i_RSAPrivateKey;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut *mut crate::evp_leaf::RsaHandle,
    *mut *const c_uchar,
    c_long,
) -> *mut crate::evp_leaf::RsaHandle = crate::rsa_abi::d2i_RSAPrivateKey;

// --- Exported PEM ABI -------------------------------------------------------
//
// The `PEM_*` entry points the SSL tree calls directly. Each operates only on the
// `BIO`/stream, the output slot and the caller's callback passed to it; the file
// and cipher types reach only the object handed in. None reads a registry,
// initialiser, global table or RNG, so naming the export here moves no state.
//
// `D2iOfVoid`/`I2dOfVoid` are the leaf callback signatures from
// `asn1_leaf`'s vocabulary; they are pure function-pointer types with no state.
pub(crate) type D2iOfVoid =
    unsafe extern "C" fn(*mut *mut c_void, *mut *const c_uchar, c_long) -> *mut c_void;
pub(crate) type I2dOfVoid = unsafe extern "C" fn(*const c_void, *mut *mut c_uchar) -> c_int;

unsafe extern "C" {
    /// `X509 *PEM_read_bio_X509(BIO *bp, X509 **x, pem_password_cb *cb, void *u)`.
    ///
    /// # Safety
    /// `bp` must be a live readable `BIO`; `x` NULL or a writable slot; `cb`/`u`
    /// follow the authority's callback contract.
    pub(crate) unsafe fn PEM_read_bio_X509(
        bp: *mut crate::evp_leaf::Bio,
        x: *mut *mut crate::x509_leaf::X509,
        cb: Option<crate::evp_leaf::PemPasswordCb>,
        u: *mut c_void,
    ) -> *mut crate::x509_leaf::X509;

    /// `int PEM_write_bio_X509(BIO *out, const X509 *x)`.
    ///
    /// # Safety
    /// `out` must be a live writable `BIO`; `x` must be a live certificate.
    pub(crate) unsafe fn PEM_write_bio_X509(
        out: *mut crate::evp_leaf::Bio,
        x: *const crate::x509_leaf::X509,
    ) -> c_int;

    /// `X509 *PEM_read_bio_X509_AUX(BIO *bp, X509 **x, pem_password_cb *cb, void *u)`.
    ///
    /// # Safety
    /// As for [`PEM_read_bio_X509`].
    pub(crate) unsafe fn PEM_read_bio_X509_AUX(
        bp: *mut crate::evp_leaf::Bio,
        x: *mut *mut crate::x509_leaf::X509,
        cb: Option<crate::evp_leaf::PemPasswordCb>,
        u: *mut c_void,
    ) -> *mut crate::x509_leaf::X509;

    /// `EVP_PKEY *PEM_read_bio_PrivateKey_ex(BIO *bp, EVP_PKEY **x,
    /// pem_password_cb *cb, void *u, OSSL_LIB_CTX *libctx, const char *propq)`.
    ///
    /// # Safety
    /// `bp` is live; `x` NULL or a writable slot; `libctx`/`propq` follow the
    /// authority's contract.
    pub(crate) unsafe fn PEM_read_bio_PrivateKey_ex(
        bp: *mut crate::evp_leaf::Bio,
        x: *mut *mut crate::evp_leaf::EvpPkey,
        cb: Option<crate::evp_leaf::PemPasswordCb>,
        u: *mut c_void,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut crate::evp_leaf::EvpPkey;

    /// `RSA *PEM_read_bio_RSAPrivateKey(BIO *bp, RSA **rsa, pem_password_cb *cb, void *u)`.
    ///
    /// # Safety
    /// `bp` is live; `rsa` NULL or a writable slot.
    pub(crate) unsafe fn PEM_read_bio_RSAPrivateKey(
        bp: *mut crate::evp_leaf::Bio,
        rsa: *mut *mut crate::evp_leaf::RsaHandle,
        cb: Option<crate::evp_leaf::PemPasswordCb>,
        u: *mut c_void,
    ) -> *mut crate::evp_leaf::RsaHandle;

    /// `void *PEM_ASN1_read_bio(d2i_of_void *d2i, const char *name, BIO *bp,
    /// void **x, pem_password_cb *cb, void *u)`.
    ///
    /// # Safety
    /// `d2i` follows the decoder callback contract; `name` is NUL-terminated;
    /// `bp` is live; `x` is NULL or writable.
    pub(crate) unsafe fn PEM_ASN1_read_bio(
        d2i: D2iOfVoid,
        name: *const c_char,
        bp: *mut crate::evp_leaf::Bio,
        x: *mut *mut c_void,
        cb: Option<crate::evp_leaf::PemPasswordCb>,
        u: *mut c_void,
    ) -> *mut c_void;

    /// `int PEM_ASN1_write_bio(i2d_of_void *i2d, const char *name, BIO *bp,
    /// const void *x, const EVP_CIPHER *enc, const unsigned char *kstr, int klen,
    /// pem_password_cb *callback, void *u)`.
    ///
    /// # Safety
    /// `i2d` follows the encoder callback contract; `name` is NUL-terminated;
    /// `bp` is live and writable; `x` is live; `enc` NULL or live; `kstr` is
    /// readable for `klen` bytes when non-zero.
    #[allow(clippy::too_many_arguments)]
    pub(crate) unsafe fn PEM_ASN1_write_bio(
        i2d: Option<I2dOfVoid>,
        name: *const c_char,
        bp: *mut crate::evp_leaf::Bio,
        x: *const c_void,
        enc: *const crate::evp_leaf::EvpCipher,
        kstr: *const c_uchar,
        klen: c_int,
        callback: Option<crate::evp_leaf::PemPasswordCb>,
        u: *mut c_void,
    ) -> c_int;

    /// `void *PEM_ASN1_read(d2i_of_void *d2i, const char *name, FILE *fp,
    /// void **x, pem_password_cb *cb, void *u)`.
    ///
    /// # Safety
    /// As for [`PEM_ASN1_read_bio`], with a live `FILE *` in `fp`.
    pub(crate) unsafe fn PEM_ASN1_read(
        d2i: D2iOfVoid,
        name: *const c_char,
        fp: *mut c_void,
        x: *mut *mut c_void,
        cb: Option<crate::evp_leaf::PemPasswordCb>,
        u: *mut c_void,
    ) -> *mut c_void;

    /// `int PEM_ASN1_write(i2d_of_void *i2d, const char *name, FILE *fp,
    /// const void *x, const EVP_CIPHER *enc, const unsigned char *kstr, int klen,
    /// pem_password_cb *callback, void *u)`.
    ///
    /// # Safety
    /// As for [`PEM_ASN1_write_bio`], with a live `FILE *` in `fp`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) unsafe fn PEM_ASN1_write(
        i2d: Option<I2dOfVoid>,
        name: *const c_char,
        fp: *mut c_void,
        x: *const c_void,
        enc: *const crate::evp_leaf::EvpCipher,
        kstr: *const c_uchar,
        klen: c_int,
        callback: Option<crate::evp_leaf::PemPasswordCb>,
        u: *mut c_void,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::x509_leaf::X509,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut crate::x509_leaf::X509 = PEM_read_bio_X509;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::x509_leaf::X509,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut crate::x509_leaf::X509 = crate::pem::pem_x509::PEM_read_bio_X509;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const crate::x509_leaf::X509) -> c_int =
    PEM_write_bio_X509;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const crate::x509_leaf::X509) -> c_int =
    crate::pem::pem_x509::PEM_write_bio_X509;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::x509_leaf::X509,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut crate::x509_leaf::X509 = PEM_read_bio_X509_AUX;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::x509_leaf::X509,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut crate::x509_leaf::X509 = crate::pem::pem_xaux::PEM_read_bio_X509_AUX;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::evp_leaf::EvpPkey,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = PEM_read_bio_PrivateKey_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::evp_leaf::EvpPkey,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = crate::pem::pem_pkey::PEM_read_bio_PrivateKey_ex;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::evp_leaf::RsaHandle,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut crate::evp_leaf::RsaHandle = PEM_read_bio_RSAPrivateKey;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut *mut crate::evp_leaf::RsaHandle,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut crate::evp_leaf::RsaHandle = crate::rsa_abi::PEM_read_bio_RSAPrivateKey;
const _: unsafe extern "C" fn(
    D2iOfVoid,
    *const c_char,
    *mut crate::evp_leaf::Bio,
    *mut *mut c_void,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut c_void = PEM_ASN1_read_bio;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    D2iOfVoid,
    *const c_char,
    *mut crate::evp_leaf::Bio,
    *mut *mut c_void,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut c_void = crate::pem::pem_oth::PEM_ASN1_read_bio;
const _: unsafe extern "C" fn(
    Option<I2dOfVoid>,
    *const c_char,
    *mut crate::evp_leaf::Bio,
    *const c_void,
    *const crate::evp_leaf::EvpCipher,
    *const c_uchar,
    c_int,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> c_int = PEM_ASN1_write_bio;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    Option<I2dOfVoid>,
    *const c_char,
    *mut crate::evp_leaf::Bio,
    *const c_void,
    *const crate::evp_leaf::EvpCipher,
    *const c_uchar,
    c_int,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> c_int = crate::pem::pem_lib::PEM_ASN1_write_bio;
const _: unsafe extern "C" fn(
    D2iOfVoid,
    *const c_char,
    *mut c_void,
    *mut *mut c_void,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut c_void = PEM_ASN1_read;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    D2iOfVoid,
    *const c_char,
    *mut c_void,
    *mut *mut c_void,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> *mut c_void = crate::pem::pem_lib::PEM_ASN1_read;
const _: unsafe extern "C" fn(
    Option<I2dOfVoid>,
    *const c_char,
    *mut c_void,
    *const c_void,
    *const crate::evp_leaf::EvpCipher,
    *const c_uchar,
    c_int,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> c_int = PEM_ASN1_write;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    Option<I2dOfVoid>,
    *const c_char,
    *mut c_void,
    *const c_void,
    *const crate::evp_leaf::EvpCipher,
    *const c_uchar,
    c_int,
    Option<crate::evp_leaf::PemPasswordCb>,
    *mut c_void,
) -> c_int = crate::pem::pem_lib::PEM_ASN1_write;

// --- Exported BIO function ABI ----------------------------------------------
//
// The remaining `BIO_*` functions the SSL tree calls. Every signature names only
// `crate::evp_leaf::{Bio, BioMethod}` (and their leaf callback types), `core::ffi`
// scalars or raw pointers.
unsafe extern "C" {
    /// `int BIO_read(BIO *b, void *data, int dlen)`
    ///
    /// # Safety
    /// `bio` is NULL or live; `data`/`dlen` describe a writable range.
    pub(crate) unsafe fn BIO_read(
        bio: *mut crate::evp_leaf::Bio,
        data: *mut c_void,
        dlen: c_int,
    ) -> c_int;

    /// `int BIO_write(BIO *b, const void *data, int dlen)`
    ///
    /// # Safety
    /// `bio` is NULL or live; `data`/`dlen` describe a readable range.
    pub(crate) unsafe fn BIO_write(
        bio: *mut crate::evp_leaf::Bio,
        data: *const c_void,
        dlen: c_int,
    ) -> c_int;

    /// `int BIO_puts(BIO *b, const char *buf)`
    ///
    /// # Safety
    /// `bio` is NULL or live; `buf` is NUL-terminated.
    pub(crate) unsafe fn BIO_puts(bio: *mut crate::evp_leaf::Bio, buf: *const c_char) -> c_int;

    /// `int BIO_indent(BIO *b, int indent, int max)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_indent(
        bio: *mut crate::evp_leaf::Bio,
        indent: c_int,
        max: c_int,
    ) -> c_int;

    /// `long BIO_ctrl(BIO *b, int cmd, long larg, void *parg)`
    ///
    /// # Safety
    /// `bio` is NULL or live; `parg` follows the selected control's contract.
    pub(crate) unsafe fn BIO_ctrl(
        bio: *mut crate::evp_leaf::Bio,
        cmd: c_int,
        larg: c_long,
        parg: *mut c_void,
    ) -> c_long;

    /// `long BIO_int_ctrl(BIO *b, int cmd, long larg, int iarg)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_int_ctrl(
        bio: *mut crate::evp_leaf::Bio,
        cmd: c_int,
        larg: c_long,
        iarg: c_int,
    ) -> c_long;

    /// `long BIO_callback_ctrl(BIO *b, int cmd, BIO_info_cb *fp)`
    ///
    /// # Safety
    /// `bio` is NULL or live; `fp` follows the selected control's contract.
    pub(crate) unsafe fn BIO_callback_ctrl(
        bio: *mut crate::evp_leaf::Bio,
        cmd: c_int,
        fp: Option<crate::evp_leaf::BioInfoCb>,
    ) -> c_long;

    /// `size_t BIO_ctrl_pending(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_ctrl_pending(bio: *mut crate::evp_leaf::Bio) -> usize;

    /// `int BIO_up_ref(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live and not being released concurrently.
    pub(crate) unsafe fn BIO_up_ref(bio: *mut crate::evp_leaf::Bio) -> c_int;

    /// `void BIO_free_all(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or a chain the caller owns and does not use again.
    pub(crate) unsafe fn BIO_free_all(bio: *mut crate::evp_leaf::Bio);

    /// `void BIO_set_data(BIO *b, void *ptr)`
    ///
    /// # Safety
    /// `bio` is NULL or live; ownership of `ptr` follows the BIO's contract.
    pub(crate) unsafe fn BIO_set_data(bio: *mut crate::evp_leaf::Bio, val: *mut c_void);

    /// `void *BIO_get_data(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_get_data(bio: *mut crate::evp_leaf::Bio) -> *mut c_void;

    /// `void BIO_set_init(BIO *b, int init)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_set_init(bio: *mut crate::evp_leaf::Bio, init: c_int);

    /// `int BIO_get_init(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_get_init(bio: *mut crate::evp_leaf::Bio) -> c_int;

    /// `void BIO_set_shutdown(BIO *b, int shut)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_set_shutdown(bio: *mut crate::evp_leaf::Bio, shut: c_int);

    /// `int BIO_get_shutdown(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_get_shutdown(bio: *mut crate::evp_leaf::Bio) -> c_int;

    /// `void BIO_set_flags(BIO *b, int flags)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_set_flags(bio: *mut crate::evp_leaf::Bio, flags: c_int);

    /// `int BIO_test_flags(const BIO *b, int flags)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_test_flags(bio: *const crate::evp_leaf::Bio, flags: c_int) -> c_int;

    /// `void BIO_clear_flags(BIO *b, int flags)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_clear_flags(bio: *mut crate::evp_leaf::Bio, flags: c_int);

    /// `int BIO_get_retry_reason(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_get_retry_reason(bio: *mut crate::evp_leaf::Bio) -> c_int;

    /// `void BIO_set_retry_reason(BIO *b, int reason)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_set_retry_reason(bio: *mut crate::evp_leaf::Bio, reason: c_int);

    /// `void BIO_copy_next_retry(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live and part of a chain.
    pub(crate) unsafe fn BIO_copy_next_retry(bio: *mut crate::evp_leaf::Bio);

    /// `BIO *BIO_push(BIO *b, BIO *append)`
    ///
    /// # Safety
    /// `bio` and `append` are live and `append` is not already chained.
    pub(crate) unsafe fn BIO_push(
        bio: *mut crate::evp_leaf::Bio,
        append: *mut crate::evp_leaf::Bio,
    ) -> *mut crate::evp_leaf::Bio;

    /// `BIO *BIO_pop(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_pop(bio: *mut crate::evp_leaf::Bio) -> *mut crate::evp_leaf::Bio;

    /// `BIO *BIO_next(BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_next(bio: *mut crate::evp_leaf::Bio) -> *mut crate::evp_leaf::Bio;

    /// `void BIO_set_next(BIO *b, BIO *next)`
    ///
    /// # Safety
    /// `bio` and `next` are live and `next` is not already chained.
    pub(crate) unsafe fn BIO_set_next(
        bio: *mut crate::evp_leaf::Bio,
        next: *mut crate::evp_leaf::Bio,
    );

    /// `BIO *BIO_find_type(BIO *b, int bio_type)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_find_type(
        bio: *mut crate::evp_leaf::Bio,
        bio_type: c_int,
    ) -> *mut crate::evp_leaf::Bio;

    /// `int BIO_method_type(const BIO *b)`
    ///
    /// # Safety
    /// `bio` is NULL or live.
    pub(crate) unsafe fn BIO_method_type(bio: *const crate::evp_leaf::Bio) -> c_int;

    /// `int BIO_dump_indent(BIO *bp, const void *s, int len, int indent)`
    ///
    /// # Safety
    /// `bp` is live; `s`/`len` describe a readable range.
    pub(crate) unsafe fn BIO_dump_indent(
        bp: *mut crate::evp_leaf::Bio,
        s: *const c_void,
        len: c_int,
        indent: c_int,
    ) -> c_int;

    /// `const BIO_METHOD *BIO_f_buffer(void)`
    pub(crate) safe fn BIO_f_buffer() -> *const crate::evp_leaf::BioMethod;

    /// `const BIO_METHOD *BIO_s_connect(void)`
    pub(crate) safe fn BIO_s_connect() -> *const crate::evp_leaf::BioMethod;

    /// `const BIO_METHOD *BIO_s_mem(void)`
    pub(crate) safe fn BIO_s_mem() -> *const crate::evp_leaf::BioMethod;

    /// `const BIO_METHOD *BIO_s_file(void)`
    pub(crate) safe fn BIO_s_file() -> *const crate::evp_leaf::BioMethod;

    /// `const BIO_METHOD *BIO_s_socket(void)`
    pub(crate) safe fn BIO_s_socket() -> *const crate::evp_leaf::BioMethod;

    /// `const BIO_METHOD *BIO_f_zlib(void)`
    pub(crate) safe fn BIO_f_zlib() -> *const crate::evp_leaf::BioMethod;

    /// `const BIO_METHOD *BIO_f_zstd(void)`
    pub(crate) safe fn BIO_f_zstd() -> *const crate::evp_leaf::BioMethod;

    /// `const BIO_METHOD *BIO_f_brotli(void)`
    pub(crate) safe fn BIO_f_brotli() -> *const crate::evp_leaf::BioMethod;

    /// `BIO_METHOD *BIO_meth_new(int type, const char *name)`
    ///
    /// # Safety
    /// `name` is NULL or NUL-terminated.
    pub(crate) unsafe fn BIO_meth_new(
        type_: c_int,
        name: *const c_char,
    ) -> *mut crate::evp_leaf::BioMethod;

    /// `void BIO_meth_free(BIO_METHOD *biom)`
    ///
    /// # Safety
    /// `biom` is NULL or a method the caller owns.
    pub(crate) unsafe fn BIO_meth_free(biom: *mut crate::evp_leaf::BioMethod);

    /// `int BIO_meth_set_write(BIO_METHOD *biom, int (*f)(BIO *, const char *, int))`
    ///
    /// # Safety
    /// `biom` is live; `f` is a valid write callback when present.
    pub(crate) unsafe fn BIO_meth_set_write(
        biom: *mut crate::evp_leaf::BioMethod,
        f: Option<crate::evp_leaf::BioWriteFn>,
    ) -> c_int;

    /// `int BIO_new_bio_pair(BIO **bio1, size_t writebuf1, BIO **bio2,
    /// size_t writebuf2)`
    ///
    /// # Safety
    /// `bio1_p`/`bio2_p` are writable slots the pair may fill.
    pub(crate) unsafe fn BIO_new_bio_pair(
        bio1_p: *mut *mut crate::evp_leaf::Bio,
        writebuf1: usize,
        bio2_p: *mut *mut crate::evp_leaf::Bio,
        writebuf2: usize,
    ) -> c_int;
}

const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *mut c_void, c_int) -> c_int = BIO_read;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *mut c_void, c_int) -> c_int =
    crate::runtime::bio::BIO_read;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const c_void, c_int) -> c_int = BIO_write;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const c_void, c_int) -> c_int =
    crate::runtime::bio::BIO_write;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const c_char) -> c_int = BIO_puts;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const c_char) -> c_int =
    crate::runtime::bio::BIO_puts;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int, c_int) -> c_int = BIO_indent;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int, c_int) -> c_int =
    crate::runtime::bio::BIO_indent;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int, c_long, *mut c_void) -> c_long =
    BIO_ctrl;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int, c_long, *mut c_void) -> c_long =
    crate::runtime::bio::BIO_ctrl;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int, c_long, c_int) -> c_long =
    BIO_int_ctrl;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int, c_long, c_int) -> c_long =
    crate::runtime::bio::BIO_int_ctrl;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    c_int,
    Option<crate::evp_leaf::BioInfoCb>,
) -> c_long = BIO_callback_ctrl;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    c_int,
    Option<crate::evp_leaf::BioInfoCb>,
) -> c_long = crate::runtime::bio::BIO_callback_ctrl;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> usize = BIO_ctrl_pending;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> usize =
    crate::runtime::bio::BIO_ctrl_pending;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int = BIO_up_ref;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int = crate::runtime::bio::BIO_up_ref;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) = BIO_free_all;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) = crate::runtime::bio::BIO_free_all;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *mut c_void) = BIO_set_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *mut c_void) =
    crate::runtime::bio::BIO_set_data;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> *mut c_void = BIO_get_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> *mut c_void =
    crate::runtime::bio::BIO_get_data;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) = BIO_set_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) = crate::runtime::bio::BIO_set_init;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int = BIO_get_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int =
    crate::runtime::bio::BIO_get_init;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) = BIO_set_shutdown;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) =
    crate::runtime::bio::BIO_set_shutdown;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int = BIO_get_shutdown;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int =
    crate::runtime::bio::BIO_get_shutdown;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) = BIO_set_flags;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) =
    crate::runtime::bio::BIO_set_flags;
const _: unsafe extern "C" fn(*const crate::evp_leaf::Bio, c_int) -> c_int = BIO_test_flags;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::Bio, c_int) -> c_int =
    crate::runtime::bio::BIO_test_flags;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) = BIO_clear_flags;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) =
    crate::runtime::bio::BIO_clear_flags;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int = BIO_get_retry_reason;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> c_int =
    crate::runtime::bio::BIO_get_retry_reason;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) = BIO_set_retry_reason;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) =
    crate::runtime::bio::BIO_set_retry_reason;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) = BIO_copy_next_retry;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) = crate::runtime::bio::BIO_copy_next_retry;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut crate::evp_leaf::Bio,
) -> *mut crate::evp_leaf::Bio = BIO_push;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut crate::evp_leaf::Bio,
) -> *mut crate::evp_leaf::Bio = crate::runtime::bio::BIO_push;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> *mut crate::evp_leaf::Bio = BIO_pop;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> *mut crate::evp_leaf::Bio =
    crate::runtime::bio::BIO_pop;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> *mut crate::evp_leaf::Bio = BIO_next;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio) -> *mut crate::evp_leaf::Bio =
    crate::runtime::bio::BIO_next;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *mut crate::evp_leaf::Bio) = BIO_set_next;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *mut crate::evp_leaf::Bio) =
    crate::runtime::bio::BIO_set_next;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) -> *mut crate::evp_leaf::Bio =
    BIO_find_type;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, c_int) -> *mut crate::evp_leaf::Bio =
    crate::runtime::bio::BIO_find_type;
const _: unsafe extern "C" fn(*const crate::evp_leaf::Bio) -> c_int = BIO_method_type;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::Bio) -> c_int =
    crate::runtime::bio::BIO_method_type;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const c_void, c_int, c_int) -> c_int =
    BIO_dump_indent;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const c_void, c_int, c_int) -> c_int =
    crate::runtime::bio::BIO_dump_indent;
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = BIO_f_buffer;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = crate::runtime::bio::BIO_f_buffer;
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = BIO_s_connect;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = crate::runtime::bio::BIO_s_connect;
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = BIO_s_mem;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod =
    crate::runtime::bio::bss_mem::BIO_s_mem;
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = BIO_s_file;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = crate::runtime::bio::BIO_s_file;
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = BIO_s_socket;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod =
    crate::runtime::bio::bss_sock::BIO_s_socket;
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = BIO_f_zlib;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = crate::runtime::bio::BIO_f_zlib;
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = BIO_f_zstd;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = crate::runtime::bio::BIO_f_zstd;
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = BIO_f_brotli;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::BioMethod = crate::runtime::bio::BIO_f_brotli;
const _: unsafe extern "C" fn(c_int, *const c_char) -> *mut crate::evp_leaf::BioMethod =
    BIO_meth_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(c_int, *const c_char) -> *mut crate::evp_leaf::BioMethod =
    crate::runtime::bio::BIO_meth_new;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::BioMethod) = BIO_meth_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::BioMethod) = crate::runtime::bio::BIO_meth_free;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::BioMethod,
    Option<crate::evp_leaf::BioWriteFn>,
) -> c_int = BIO_meth_set_write;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::BioMethod,
    Option<crate::evp_leaf::BioWriteFn>,
) -> c_int = crate::runtime::bio::BIO_meth_set_write;
const _: unsafe extern "C" fn(
    *mut *mut crate::evp_leaf::Bio,
    usize,
    *mut *mut crate::evp_leaf::Bio,
    usize,
) -> c_int = BIO_new_bio_pair;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut *mut crate::evp_leaf::Bio,
    usize,
    *mut *mut crate::evp_leaf::Bio,
    usize,
) -> c_int = crate::runtime::bio::BIO_new_bio_pair;

// --- Exported ex-data ABI ---------------------------------------------------
//
// Ex-data registration, allocation and duplication cross the SSL tree's object
// lifetime boundaries. `CryptoExData` and the three callback shapes are the
// definitions' own; the coercion items below require an exact match.
type ExNewFn = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut crate::evp_leaf::CryptoExData,
    c_int,
    c_long,
    *mut c_void,
);
type ExDupFn = unsafe extern "C" fn(
    *mut crate::evp_leaf::CryptoExData,
    *const crate::evp_leaf::CryptoExData,
    *mut *mut c_void,
    c_int,
    c_long,
    *mut c_void,
) -> c_int;

unsafe extern "C" {
    /// `int CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
    ///     CRYPTO_EX_new *new_func, CRYPTO_EX_dup *dup_func, CRYPTO_EX_free *free_func)`
    pub(crate) safe fn CRYPTO_get_ex_new_index(
        class_index: c_int,
        argl: c_long,
        argp: *mut c_void,
        new_func: Option<ExNewFn>,
        dup_func: Option<ExDupFn>,
        free_func: Option<ExNewFn>,
    ) -> c_int;

    /// `int CRYPTO_new_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad)`
    ///
    /// # Safety
    /// `ad` must be NULL or a live, initialised ex-data block owned by the caller.
    pub(crate) unsafe fn CRYPTO_new_ex_data(
        class_index: c_int,
        obj: *mut c_void,
        ad: *mut crate::evp_leaf::CryptoExData,
    ) -> c_int;

    /// `void CRYPTO_free_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad)`
    ///
    /// # Safety
    /// `ad` must be NULL or a live ex-data block owned by the caller and not yet freed.
    pub(crate) unsafe fn CRYPTO_free_ex_data(
        class_index: c_int,
        obj: *mut c_void,
        ad: *mut crate::evp_leaf::CryptoExData,
    );

    /// `int CRYPTO_dup_ex_data(int class_index, CRYPTO_EX_DATA *to, const CRYPTO_EX_DATA *from)`
    ///
    /// # Safety
    /// `to` must be NULL or a writable ex-data block; `from` must be NULL or a live
    /// readable ex-data block.
    pub(crate) unsafe fn CRYPTO_dup_ex_data(
        class_index: c_int,
        to: *mut crate::evp_leaf::CryptoExData,
        from: *const crate::evp_leaf::CryptoExData,
    ) -> c_int;
}

const _: extern "C" fn(
    c_int,
    c_long,
    *mut c_void,
    Option<ExNewFn>,
    Option<ExDupFn>,
    Option<ExNewFn>,
) -> c_int = CRYPTO_get_ex_new_index;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn(
    c_int,
    c_long,
    *mut c_void,
    Option<ExNewFn>,
    Option<ExDupFn>,
    Option<ExNewFn>,
) -> c_int = crate::runtime::ex_data::CRYPTO_get_ex_new_index;
const _: unsafe extern "C" fn(c_int, *mut c_void, *mut crate::evp_leaf::CryptoExData) -> c_int =
    CRYPTO_new_ex_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(c_int, *mut c_void, *mut crate::evp_leaf::CryptoExData) -> c_int =
    crate::runtime::ex_data::CRYPTO_new_ex_data;
const _: unsafe extern "C" fn(c_int, *mut c_void, *mut crate::evp_leaf::CryptoExData) =
    CRYPTO_free_ex_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(c_int, *mut c_void, *mut crate::evp_leaf::CryptoExData) =
    crate::runtime::ex_data::CRYPTO_free_ex_data;
const _: unsafe extern "C" fn(
    c_int,
    *mut crate::evp_leaf::CryptoExData,
    *const crate::evp_leaf::CryptoExData,
) -> c_int = CRYPTO_dup_ex_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    c_int,
    *mut crate::evp_leaf::CryptoExData,
    *const crate::evp_leaf::CryptoExData,
) -> c_int = crate::runtime::ex_data::CRYPTO_dup_ex_data;

// --- Exported CONF ABI ------------------------------------------------------
//
// `CONF_parse_list` parses a caller-supplied option string; the SSL tree passes
// its own element callback and argument through it.
type ConfListCb = unsafe extern "C" fn(*const c_char, c_int, *mut c_void) -> c_int;

unsafe extern "C" {
    /// `int CONF_parse_list(const char *list, int sep, int nospc,
    ///     int (*list_cb)(const char *, int, void *), void *arg)`
    ///
    /// # Safety
    /// `list` must be NULL or a NUL-terminated C string; `list_cb` is invoked with
    /// pointers valid for the callback's contract.
    pub(crate) unsafe fn CONF_parse_list(
        list: *const c_char,
        sep: c_int,
        nospc: c_int,
        list_cb: Option<ConfListCb>,
        arg: *mut c_void,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *const c_char,
    c_int,
    c_int,
    Option<ConfListCb>,
    *mut c_void,
) -> c_int = CONF_parse_list;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const c_char,
    c_int,
    c_int,
    Option<ConfListCb>,
    *mut c_void,
) -> c_int = crate::runtime::conf::modparse::CONF_parse_list;

// --- Exported allocator-installation ABI ------------------------------------
//
// `CRYPTO_set_mem_functions` is the exported hook installer the test harness
// uses; the three callback shapes are the definitions' own.
type MemMallocFn = unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void;
type MemReallocFn = unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void;
type MemFreeFn = unsafe extern "C" fn(*mut c_void, *const c_char, c_int);

unsafe extern "C" {
    /// `int CRYPTO_set_mem_functions(void *(*m)(size_t, const char *, int),
    ///     void *(*r)(void *, size_t, const char *, int),
    ///     void (*f)(void *, const char *, int))`
    ///
    /// # Safety
    /// Each non-NULL callback must obey the allocator contract the memory module
    /// documents; the hook is process-global.
    pub(crate) unsafe fn CRYPTO_set_mem_functions(
        malloc_fn: Option<MemMallocFn>,
        realloc_fn: Option<MemReallocFn>,
        free_fn: Option<MemFreeFn>,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    Option<MemMallocFn>,
    Option<MemReallocFn>,
    Option<MemFreeFn>,
) -> c_int = CRYPTO_set_mem_functions;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    Option<MemMallocFn>,
    Option<MemReallocFn>,
    Option<MemFreeFn>,
) -> c_int = crate::runtime::mem::CRYPTO_set_mem_functions;

// --- Exported error setter --------------------------------------------------
//
// `openssl_rs_err_set_error` is the crate's exported error-raising entry point;
// the SSL tree raises through it.
unsafe extern "C" {
    /// `void openssl_rs_err_set_error(int lib, int reason, const char *msg)`
    ///
    /// # Safety
    /// `msg` must be NULL or a NUL-terminated C string valid for the call.
    pub(crate) unsafe fn openssl_rs_err_set_error(lib: c_int, reason: c_int, msg: *const c_char);
}

const _: unsafe extern "C" fn(c_int, c_int, *const c_char) = openssl_rs_err_set_error;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(c_int, c_int, *const c_char) =
    crate::runtime::err::openssl_rs_err_set_error;

// --- Exported FFI panic-boundary bump ---------------------------------------
//
// `openssl_rs_ffi_panic_recorded` is the process-global panic counter, owned by
// the crypto artifact's `ffi` module. The stateless `ffi_guard` leaf (compiled
// into both artifacts) calls it on the panic path, so libssl records a caught
// panic in libcrypto's single counter without compiling `ffi`'s state. The
// increment point, ordering and observable value are those of the original
// in-module bump.
unsafe extern "C" {
    /// `void openssl_rs_ffi_panic_recorded(void)`
    pub(crate) safe fn openssl_rs_ffi_panic_recorded();
}

const _: extern "C" fn() = openssl_rs_ffi_panic_recorded;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() = crate::ffi::openssl_rs_ffi_panic_recorded;

// --- Exported crypto-init ABI -----------------------------------------------
//
// `OPENSSL_init_crypto` is the exported initialisation entry point. The opaque
// settings type comes from the definitions' module.
unsafe extern "C" {
    /// `int OPENSSL_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings)`
    ///
    /// # Safety
    /// `settings` must be NULL or a live settings pointer valid for the call.
    pub(crate) unsafe fn OPENSSL_init_crypto(
        opts: u64,
        settings: *const crate::init_leaf::OpenSslInitSettings,
    ) -> c_int;
}

const _: unsafe extern "C" fn(u64, *const crate::init_leaf::OpenSslInitSettings) -> c_int =
    OPENSSL_init_crypto;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(u64, *const crate::init_leaf::OpenSslInitSettings) -> c_int =
    crate::runtime::init::OPENSSL_init_crypto;

// --- Exported HMAC ABI ------------------------------------------------------
//
// The legacy HMAC entry points the SSL tree calls. `HmacCtx` is a leaf definition
// (`mac_leaf`): it reaches no `static`/`thread_local!`/`OnceLock`, so a declaration
// here does not pull in `mac::hmac`'s `static mut STATIC_MD` or its other exports.
// The implementations stay in the gated `mac::hmac`.
unsafe extern "C" {
    /// `HMAC_CTX *HMAC_CTX_new(void)`
    pub(crate) safe fn HMAC_CTX_new() -> *mut crate::mac_leaf::HmacCtx;

    /// `void HMAC_CTX_free(HMAC_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is NULL or a live context this library allocated.
    pub(crate) unsafe fn HMAC_CTX_free(ctx: *mut crate::mac_leaf::HmacCtx);

    /// `int HMAC_Update(HMAC_CTX *ctx, const unsigned char *data, size_t len)`
    ///
    /// # Safety
    /// `ctx` is live; `data` is readable for `len` bytes.
    pub(crate) unsafe fn HMAC_Update(
        ctx: *mut crate::mac_leaf::HmacCtx,
        data: *const c_uchar,
        len: usize,
    ) -> c_int;

    /// `int HMAC_Final(HMAC_CTX *ctx, unsigned char *md, unsigned int *len)`
    ///
    /// # Safety
    /// `ctx` is live; `md` is writable for the method's size; `len` is NULL or writable.
    pub(crate) unsafe fn HMAC_Final(
        ctx: *mut crate::mac_leaf::HmacCtx,
        md: *mut c_uchar,
        len: *mut c_uint,
    ) -> c_int;

    /// `size_t HMAC_size(const HMAC_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is live.
    pub(crate) unsafe fn HMAC_size(ctx: *const crate::mac_leaf::HmacCtx) -> usize;
}

const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMdCtx) -> c_int = EVP_MD_CTX_reset;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMdCtx) -> c_int =
    crate::evp::digest::EVP_MD_CTX_reset;
const _: unsafe extern "C" fn(*mut crate::mac_leaf::HmacCtx) = HMAC_CTX_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::mac_leaf::HmacCtx) = crate::mac::hmac::HMAC_CTX_free;
const _: extern "C" fn() -> *mut crate::mac_leaf::HmacCtx = HMAC_CTX_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *mut crate::mac_leaf::HmacCtx = crate::mac::hmac::HMAC_CTX_new;
const _: unsafe extern "C" fn(*mut crate::mac_leaf::HmacCtx, *const c_uchar, usize) -> c_int =
    HMAC_Update;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::mac_leaf::HmacCtx, *const c_uchar, usize) -> c_int =
    crate::mac::hmac::HMAC_Update;
const _: unsafe extern "C" fn(*mut crate::mac_leaf::HmacCtx, *mut c_uchar, *mut c_uint) -> c_int =
    HMAC_Final;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::mac_leaf::HmacCtx, *mut c_uchar, *mut c_uint) -> c_int =
    crate::mac::hmac::HMAC_Final;
const _: unsafe extern "C" fn(*const crate::mac_leaf::HmacCtx) -> usize = HMAC_size;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::mac_leaf::HmacCtx) -> usize =
    crate::mac::hmac::HMAC_size;

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut *mut crate::evp_leaf::EvpPkey,
) -> c_int = EVP_PKEY_generate;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut *mut crate::evp_leaf::EvpPkey,
) -> c_int = crate::evp::pmeth_gn::EVP_PKEY_generate;

// --- Exported directory-walk ABI --------------------------------------------
//
// The two `OPENSSL_DIR_*` entry points the SSL certificate-directory walk calls.
// `OpenSslDirCtx` is a leaf definition (`dir_leaf`) so the declaration does not
// name the crypto-only `runtime::dir` module, which owns the allocation and the
// `errno` handling.
unsafe extern "C" {
    /// `const char *OPENSSL_DIR_read(OPENSSL_DIR_CTX **ctx, const char *directory)`
    ///
    /// # Safety
    /// `ctx` is NULL or points to a NULL-or-live context slot; `directory` is NULL
    /// or a NUL-terminated path.
    pub(crate) unsafe fn OPENSSL_DIR_read(
        ctx: *mut *mut crate::dir_leaf::OpenSslDirCtx,
        directory: *const c_char,
    ) -> *const c_char;

    /// `int OPENSSL_DIR_end(OPENSSL_DIR_CTX **ctx)`
    ///
    /// # Safety
    /// `ctx` is NULL or points to a NULL-or-live context slot.
    pub(crate) unsafe fn OPENSSL_DIR_end(ctx: *mut *mut crate::dir_leaf::OpenSslDirCtx) -> c_int;
}

const _: unsafe extern "C" fn(
    *mut *mut crate::dir_leaf::OpenSslDirCtx,
    *const c_char,
) -> *const c_char = OPENSSL_DIR_read;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut *mut crate::dir_leaf::OpenSslDirCtx,
    *const c_char,
) -> *const c_char = crate::runtime::dir::OPENSSL_DIR_read;
const _: unsafe extern "C" fn(*mut *mut crate::dir_leaf::OpenSslDirCtx) -> c_int = OPENSSL_DIR_end;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut *mut crate::dir_leaf::OpenSslDirCtx) -> c_int =
    crate::runtime::dir::OPENSSL_DIR_end;

// --- Exported OSSL_PARAM_BLD ABI --------------------------------------------
//
// The four builder entry points the SSL tree calls. The builder is an opaque
// `params_leaf` handle: the SSL artifact never inspects it, and the concrete
// layout stays in the gated `params::build` tree, which `params_bld_abi` wraps.
unsafe extern "C" {
    /// `OSSL_PARAM_BLD *OSSL_PARAM_BLD_new(void)`
    pub(crate) safe fn OSSL_PARAM_BLD_new() -> *mut crate::params_leaf::ParamBldHandle;

    /// `void OSSL_PARAM_BLD_free(OSSL_PARAM_BLD *bld)`
    ///
    /// # Safety
    /// `bld` is NULL or a live builder this library allocated.
    pub(crate) unsafe fn OSSL_PARAM_BLD_free(bld: *mut crate::params_leaf::ParamBldHandle);

    /// `OSSL_PARAM *OSSL_PARAM_BLD_to_param(OSSL_PARAM_BLD *bld)`
    ///
    /// # Safety
    /// `bld` is live.
    pub(crate) unsafe fn OSSL_PARAM_BLD_to_param(
        bld: *mut crate::params_leaf::ParamBldHandle,
    ) -> *mut crate::evp_leaf::OsslParam;
}

const _: extern "C" fn() -> *mut crate::params_leaf::ParamBldHandle = OSSL_PARAM_BLD_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *mut crate::params_leaf::ParamBldHandle =
    crate::params_bld_abi::OSSL_PARAM_BLD_new;
const _: unsafe extern "C" fn(*mut crate::params_leaf::ParamBldHandle) = OSSL_PARAM_BLD_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::params_leaf::ParamBldHandle) =
    crate::params_bld_abi::OSSL_PARAM_BLD_free;
const _: unsafe extern "C" fn(
    *mut crate::params_leaf::ParamBldHandle,
    *const c_char,
    *const crate::evp_leaf::BigNum,
) -> c_int = OSSL_PARAM_BLD_push_BN;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::params_leaf::ParamBldHandle,
    *const c_char,
    *const crate::evp_leaf::BigNum,
) -> c_int = crate::params_bld_abi::OSSL_PARAM_BLD_push_BN;
const _: unsafe extern "C" fn(
    *mut crate::params_leaf::ParamBldHandle,
) -> *mut crate::evp_leaf::OsslParam = OSSL_PARAM_BLD_to_param;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::params_leaf::ParamBldHandle,
) -> *mut crate::evp_leaf::OsslParam = crate::params_bld_abi::OSSL_PARAM_BLD_to_param;

// --- Exported SRP group accessor --------------------------------------------
//
// `SRP_get_default_gN` reads the crypto-only RFC 5054 table but answers a
// `*mut SrpGN`; the row layout is a leaf definition (`srp_leaf`), so the
// declaration does not name the gated `srp` tree.

const _: unsafe extern "C" fn(*const c_char) -> *mut crate::srp_leaf::SrpGN = SRP_get_default_gN;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char) -> *mut crate::srp_leaf::SrpGN =
    crate::srp::srp_lib::SRP_get_default_gN;
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
) -> *mut crate::evp_leaf::BigNum = SRP_Calc_A;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
) -> *mut crate::evp_leaf::BigNum = crate::srp::srp_lib::SRP_Calc_A;
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::BigNum = SRP_Calc_B_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *mut c_void,
    *const c_char,
) -> *mut crate::evp_leaf::BigNum = crate::srp::srp_lib::SRP_Calc_B_ex;

// --- Exported allocator-refusal record --------------------------------------
//
// The stateless `owned_leaf::secret` heap owner lives in both artifacts and
// allocates through Rust's allocator. Its refusal is reported by libcrypto,
// which owns the quiet-refusal scope and the error queue. See
// `forensics/tools/internal_exports.py`.
unsafe extern "C" {
    /// `void openssl_rs_alloc_report_refused(void)`
    pub(crate) safe fn openssl_rs_alloc_report_refused();
}

const _: extern "C" fn() = openssl_rs_alloc_report_refused;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() = crate::runtime::alloc::openssl_rs_alloc_report_refused;

// --- Exported provider group-name accessor ----------------------------------
//
// `tls_group_tls_name` is a safe lookup over the provider's static capability
// rows. The rows stay in the crypto artifact; this internal-ABI accessor answers
// the same `'static` name. See `forensics/tools/internal_exports.py`.
unsafe extern "C" {
    /// `const char *openssl_rs_tls_group_tls_name(uint16_t group_id)`
    pub(crate) safe fn openssl_rs_tls_group_tls_name(group_id: u16) -> *const c_char;
}

const _: extern "C" fn(u16) -> *const c_char = openssl_rs_tls_group_tls_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn(u16) -> *const c_char =
    crate::provider::capabilities::openssl_rs_tls_group_tls_name;

// --- Exported dso_shared accessors ------------------------------------------
//
// `runtime::dso_shared` owns the sibling-libcrypto handle and reaches the gated
// `conf`/`err` trees, so it stays in libcrypto. These stateless accessors are its
// internal ABI to the SSL artifact; the stored-command answer is the opaque
// `dso_leaf` handle the SSL tree never dereferences. See
// `forensics/tools/internal_exports.py`.
unsafe extern "C" {
    /// `int openssl_rs_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings)`
    ///
    /// # Safety
    /// `settings` is NULL or a live settings object valid for the call, and a
    /// non-NULL call precedes any other thread's use of the library.
    pub(crate) unsafe fn openssl_rs_init_crypto(
        opts: u64,
        settings: *const crate::init_leaf::OpenSslInitSettings,
    ) -> c_int;

    /// `int openssl_rs_init_crypto_default(uint64_t opts)`
    pub(crate) safe fn openssl_rs_init_crypto_default(opts: u64) -> c_int;

    /// `int openssl_rs_conf_ssl_name_find(const char *name, size_t *idx)`
    ///
    /// # Safety
    /// `name` is NULL or NUL-terminated; `idx` is writable when a match is possible.
    pub(crate) unsafe fn openssl_rs_conf_ssl_name_find(
        name: *const c_char,
        idx: *mut usize,
    ) -> c_int;

    /// `const openssl_rs_ssl_conf_cmd *openssl_rs_conf_ssl_get(size_t idx,
    /// const char **name, size_t *cnt)`
    ///
    /// # Safety
    /// `idx` is in range for the live store; both out-parameters are writable.
    pub(crate) unsafe fn openssl_rs_conf_ssl_get(
        idx: usize,
        name: *mut *const c_char,
        cnt: *mut usize,
    ) -> *const crate::dso_leaf::SslConfCmdHandle;

    /// `void openssl_rs_conf_ssl_get_cmd(const openssl_rs_ssl_conf_cmd *cmd,
    /// size_t idx, char **cmdstr, char **arg)`
    ///
    /// # Safety
    /// `cmd` points at a set whose count exceeds `idx`; both out-parameters are writable.
    pub(crate) unsafe fn openssl_rs_conf_ssl_get_cmd(
        cmd: *const crate::dso_leaf::SslConfCmdHandle,
        idx: usize,
        cmdstr: *mut *mut c_char,
        arg: *mut *mut c_char,
    );
}

const _: unsafe extern "C" fn(u64, *const crate::init_leaf::OpenSslInitSettings) -> c_int =
    openssl_rs_init_crypto;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(u64, *const crate::init_leaf::OpenSslInitSettings) -> c_int =
    crate::runtime::dso_shared::openssl_rs_init_crypto;
const _: extern "C" fn(u64) -> c_int = openssl_rs_init_crypto_default;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn(u64) -> c_int = crate::runtime::dso_shared::openssl_rs_init_crypto_default;
const _: unsafe extern "C" fn(*const c_char, *mut usize) -> c_int = openssl_rs_conf_ssl_name_find;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char, *mut usize) -> c_int =
    crate::runtime::dso_shared::openssl_rs_conf_ssl_name_find;
const _: unsafe extern "C" fn(
    usize,
    *mut *const c_char,
    *mut usize,
) -> *const crate::dso_leaf::SslConfCmdHandle = openssl_rs_conf_ssl_get;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    usize,
    *mut *const c_char,
    *mut usize,
) -> *const crate::dso_leaf::SslConfCmdHandle = crate::runtime::dso_shared::openssl_rs_conf_ssl_get;
const _: unsafe extern "C" fn(
    *const crate::dso_leaf::SslConfCmdHandle,
    usize,
    *mut *mut c_char,
    *mut *mut c_char,
) = openssl_rs_conf_ssl_get_cmd;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::dso_leaf::SslConfCmdHandle,
    usize,
    *mut *mut c_char,
    *mut *mut c_char,
) = crate::runtime::dso_shared::openssl_rs_conf_ssl_get_cmd;

// --- Exported ASYNC_WAIT_CTX ABI --------------------------------------------
//
// The three wait-context accessors the SSL tree calls. `ASYNC_WAIT_CTX` is an
// opaque `async_leaf` handle and `OSSL_ASYNC_FD` is `int`; the concrete state
// stays in the gated `async::async_wait` tree, which `async_abi` wraps.
unsafe extern "C" {
    /// `int ASYNC_WAIT_CTX_get_all_fds(ASYNC_WAIT_CTX *ctx, OSSL_ASYNC_FD *fd,
    /// size_t *numfds)`
    ///
    /// # Safety
    /// `ctx` is live; `numfds` is writable; `fd` is NULL or a buffer with room
    /// for every live entry.
    pub(crate) unsafe fn ASYNC_WAIT_CTX_get_all_fds(
        ctx: *mut crate::async_leaf::AsyncWaitCtx,
        fd: *mut crate::async_leaf::OsslAsyncFd,
        numfds: *mut usize,
    ) -> c_int;

    /// `int ASYNC_WAIT_CTX_get_changed_fds(ASYNC_WAIT_CTX *ctx, OSSL_ASYNC_FD *addfd,
    /// size_t *numaddfds, OSSL_ASYNC_FD *delfd, size_t *numdelfds)`
    ///
    /// # Safety
    /// `ctx` is live; both counts are writable; both buffers are NULL or have
    /// room for every changed entry.
    pub(crate) unsafe fn ASYNC_WAIT_CTX_get_changed_fds(
        ctx: *mut crate::async_leaf::AsyncWaitCtx,
        addfd: *mut crate::async_leaf::OsslAsyncFd,
        numaddfds: *mut usize,
        delfd: *mut crate::async_leaf::OsslAsyncFd,
        numdelfds: *mut usize,
    ) -> c_int;

    /// `int ASYNC_WAIT_CTX_get_status(ASYNC_WAIT_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is live.
    pub(crate) unsafe fn ASYNC_WAIT_CTX_get_status(
        ctx: *mut crate::async_leaf::AsyncWaitCtx,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *mut crate::async_leaf::AsyncWaitCtx,
    *mut crate::async_leaf::OsslAsyncFd,
    *mut usize,
) -> c_int = ASYNC_WAIT_CTX_get_all_fds;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::async_leaf::AsyncWaitCtx,
    *mut crate::async_leaf::OsslAsyncFd,
    *mut usize,
) -> c_int = crate::async_abi::ASYNC_WAIT_CTX_get_all_fds;
const _: unsafe extern "C" fn(
    *mut crate::async_leaf::AsyncWaitCtx,
    *mut crate::async_leaf::OsslAsyncFd,
    *mut usize,
    *mut crate::async_leaf::OsslAsyncFd,
    *mut usize,
) -> c_int = ASYNC_WAIT_CTX_get_changed_fds;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::async_leaf::AsyncWaitCtx,
    *mut crate::async_leaf::OsslAsyncFd,
    *mut usize,
    *mut crate::async_leaf::OsslAsyncFd,
    *mut usize,
) -> c_int = crate::async_abi::ASYNC_WAIT_CTX_get_changed_fds;
const _: unsafe extern "C" fn(*mut crate::async_leaf::AsyncWaitCtx) -> c_int =
    ASYNC_WAIT_CTX_get_status;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::async_leaf::AsyncWaitCtx) -> c_int =
    crate::async_abi::ASYNC_WAIT_CTX_get_status;

// --- Exported CTLOG_STORE ABI -----------------------------------------------
//
// The four log-store entry points the SSL tree calls. `CTLOG_STORE` is an opaque
// `ct_leaf` handle; the concrete state stays in the gated `ct::ct_log` tree,
// which `ct_abi` wraps.
unsafe extern "C" {
    /// `CTLOG_STORE *CTLOG_STORE_new_ex(OSSL_LIB_CTX *libctx, const char *propq)`
    ///
    /// # Safety
    /// `libctx` is NULL or a live library context; `propq` is NULL or
    /// NUL-terminated.
    pub(crate) unsafe fn CTLOG_STORE_new_ex(
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut crate::ct_leaf::CtlogStoreHandle;

    /// `void CTLOG_STORE_free(CTLOG_STORE *store)`
    ///
    /// # Safety
    /// `store` is NULL or a live store this library allocated.
    pub(crate) unsafe fn CTLOG_STORE_free(store: *mut crate::ct_leaf::CtlogStoreHandle);

    /// `int CTLOG_STORE_load_file(CTLOG_STORE *store, const char *file)`
    ///
    /// # Safety
    /// `store` is live; `file` is NUL-terminated.
    pub(crate) unsafe fn CTLOG_STORE_load_file(
        store: *mut crate::ct_leaf::CtlogStoreHandle,
        file: *const c_char,
    ) -> c_int;

    /// `int CTLOG_STORE_load_default_file(CTLOG_STORE *store)`
    ///
    /// # Safety
    /// `store` is live.
    pub(crate) unsafe fn CTLOG_STORE_load_default_file(
        store: *mut crate::ct_leaf::CtlogStoreHandle,
    ) -> c_int;
}

const _: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut crate::ct_leaf::CtlogStoreHandle =
    CTLOG_STORE_new_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut crate::ct_leaf::CtlogStoreHandle =
    crate::ct_abi::CTLOG_STORE_new_ex;
const _: unsafe extern "C" fn(*mut crate::ct_leaf::CtlogStoreHandle) = CTLOG_STORE_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::ct_leaf::CtlogStoreHandle) =
    crate::ct_abi::CTLOG_STORE_free;
const _: unsafe extern "C" fn(*mut crate::ct_leaf::CtlogStoreHandle, *const c_char) -> c_int =
    CTLOG_STORE_load_file;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::ct_leaf::CtlogStoreHandle, *const c_char) -> c_int =
    crate::ct_abi::CTLOG_STORE_load_file;
const _: unsafe extern "C" fn(*mut crate::ct_leaf::CtlogStoreHandle) -> c_int =
    CTLOG_STORE_load_default_file;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::ct_leaf::CtlogStoreHandle) -> c_int =
    crate::ct_abi::CTLOG_STORE_load_default_file;

// --- Exported OSSL_STORE ABI ------------------------------------------------
//
// The nine store entry points the SSL directory/URI loaders call. Both context
// and record are opaque `store_leaf` handles and `UI_METHOD` is too; the
// concrete layouts stay in the gated `store` tree, which `store_abi` wraps.
unsafe extern "C" {
    /// `OSSL_STORE_CTX *OSSL_STORE_open(const char *uri, const UI_METHOD *ui_method,
    /// void *ui_data, OSSL_STORE_post_process_info_fn post_process,
    /// void *post_process_data)`
    ///
    /// # Safety
    /// `uri` is NUL-terminated; `ui_method` is NULL or a live UI method;
    /// `post_process` is NULL (`None`) or obeys the authority's contract.
    pub(crate) unsafe fn OSSL_STORE_open(
        uri: *const c_char,
        ui_method: *const crate::store_leaf::UiMethodHandle,
        ui_data: *mut c_void,
        post_process: Option<crate::store_leaf::StorePostProcessInfoFn>,
        post_process_data: *mut c_void,
    ) -> *mut crate::store_leaf::OsslStoreCtx;

    /// `OSSL_STORE_INFO *OSSL_STORE_load(OSSL_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is live.
    pub(crate) unsafe fn OSSL_STORE_load(
        ctx: *mut crate::store_leaf::OsslStoreCtx,
    ) -> *mut crate::store_leaf::OsslStoreInfo;

    /// `int OSSL_STORE_eof(OSSL_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is live.
    pub(crate) unsafe fn OSSL_STORE_eof(ctx: *mut crate::store_leaf::OsslStoreCtx) -> c_int;

    /// `int OSSL_STORE_error(OSSL_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is live.
    pub(crate) unsafe fn OSSL_STORE_error(ctx: *mut crate::store_leaf::OsslStoreCtx) -> c_int;

    /// `int OSSL_STORE_close(OSSL_STORE_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is NULL or a live store this library allocated.
    pub(crate) unsafe fn OSSL_STORE_close(ctx: *mut crate::store_leaf::OsslStoreCtx) -> c_int;

    /// `void OSSL_STORE_INFO_free(OSSL_STORE_INFO *info)`
    ///
    /// # Safety
    /// `info` is NULL or a live record this library allocated.
    pub(crate) unsafe fn OSSL_STORE_INFO_free(info: *mut crate::store_leaf::OsslStoreInfo);

    /// `X509 *OSSL_STORE_INFO_get0_CERT(const OSSL_STORE_INFO *info)`
    ///
    /// # Safety
    /// `info` is live and of type `OSSL_STORE_INFO_CERT`.
    pub(crate) unsafe fn OSSL_STORE_INFO_get0_CERT(
        info: *const crate::store_leaf::OsslStoreInfo,
    ) -> *mut c_void;

    /// `char *OSSL_STORE_INFO_get0_NAME(const OSSL_STORE_INFO *info)`
    ///
    /// # Safety
    /// `info` is live and of type `OSSL_STORE_INFO_NAME`.
    pub(crate) unsafe fn OSSL_STORE_INFO_get0_NAME(
        info: *const crate::store_leaf::OsslStoreInfo,
    ) -> *const c_char;

    /// `int OSSL_STORE_INFO_get_type(const OSSL_STORE_INFO *info)`
    ///
    /// # Safety
    /// `info` is live.
    pub(crate) unsafe fn OSSL_STORE_INFO_get_type(
        info: *const crate::store_leaf::OsslStoreInfo,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *const c_char,
    *const crate::store_leaf::UiMethodHandle,
    *mut c_void,
    Option<crate::store_leaf::StorePostProcessInfoFn>,
    *mut c_void,
) -> *mut crate::store_leaf::OsslStoreCtx = OSSL_STORE_open;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const c_char,
    *const crate::store_leaf::UiMethodHandle,
    *mut c_void,
    Option<crate::store_leaf::StorePostProcessInfoFn>,
    *mut c_void,
) -> *mut crate::store_leaf::OsslStoreCtx = crate::store_abi::OSSL_STORE_open;
const _: unsafe extern "C" fn(
    *mut crate::store_leaf::OsslStoreCtx,
) -> *mut crate::store_leaf::OsslStoreInfo = OSSL_STORE_load;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::store_leaf::OsslStoreCtx,
) -> *mut crate::store_leaf::OsslStoreInfo = crate::store_abi::OSSL_STORE_load;
const _: unsafe extern "C" fn(*mut crate::store_leaf::OsslStoreCtx) -> c_int = OSSL_STORE_eof;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::store_leaf::OsslStoreCtx) -> c_int =
    crate::store_abi::OSSL_STORE_eof;
const _: unsafe extern "C" fn(*mut crate::store_leaf::OsslStoreCtx) -> c_int = OSSL_STORE_error;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::store_leaf::OsslStoreCtx) -> c_int =
    crate::store_abi::OSSL_STORE_error;
const _: unsafe extern "C" fn(*mut crate::store_leaf::OsslStoreCtx) -> c_int = OSSL_STORE_close;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::store_leaf::OsslStoreCtx) -> c_int =
    crate::store_abi::OSSL_STORE_close;
const _: unsafe extern "C" fn(*mut crate::store_leaf::OsslStoreInfo) = OSSL_STORE_INFO_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::store_leaf::OsslStoreInfo) =
    crate::store_abi::OSSL_STORE_INFO_free;
const _: unsafe extern "C" fn(*const crate::store_leaf::OsslStoreInfo) -> *mut c_void =
    OSSL_STORE_INFO_get0_CERT;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::store_leaf::OsslStoreInfo) -> *mut c_void =
    crate::store_abi::OSSL_STORE_INFO_get0_CERT;
const _: unsafe extern "C" fn(*const crate::store_leaf::OsslStoreInfo) -> *const c_char =
    OSSL_STORE_INFO_get0_NAME;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::store_leaf::OsslStoreInfo) -> *const c_char =
    crate::store_abi::OSSL_STORE_INFO_get0_NAME;
const _: unsafe extern "C" fn(*const crate::store_leaf::OsslStoreInfo) -> c_int =
    OSSL_STORE_INFO_get_type;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::store_leaf::OsslStoreInfo) -> c_int =
    crate::store_abi::OSSL_STORE_INFO_get_type;

// --- Exported cipher ABI ----------------------------------------------------
//
// The `EVP_CIPHER_*` and `EVP_CIPHER_CTX_*` entry points the cipher family
// exports. The SSL tree names this block instead of the implementing
// `evp::cipher` and `evp::cipher_ctx` modules. The handle types come from the
// dependency-free `evp_leaf` module, so a declaration here does not recreate the
// `ssl -> evp` edge the call-site repointing removes.
unsafe extern "C" {
    /// `EVP_CIPHER *EVP_CIPHER_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live library context; `algorithm` and
    /// `properties` must each be NULL or a NUL-terminated C string.
    pub(crate) unsafe fn EVP_CIPHER_fetch(
        ctx: *mut c_void,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut crate::evp_leaf::EvpCipher;

    /// `void EVP_CIPHER_free(EVP_CIPHER *cipher)`
    ///
    /// # Safety
    /// `cipher` must be NULL or a live handle whose ownership is released here.
    pub(crate) unsafe fn EVP_CIPHER_free(cipher: *mut crate::evp_leaf::EvpCipher);

    /// `int EVP_CIPHER_get_key_length(const EVP_CIPHER *cipher)`
    ///
    /// # Safety
    /// `cipher` must be NULL or a live handle.
    pub(crate) unsafe fn EVP_CIPHER_get_key_length(
        cipher: *const crate::evp_leaf::EvpCipher,
    ) -> c_int;

    /// `int EVP_CIPHER_get_iv_length(const EVP_CIPHER *cipher)`
    ///
    /// # Safety
    /// `cipher` must be NULL or a live handle.
    pub(crate) unsafe fn EVP_CIPHER_get_iv_length(
        cipher: *const crate::evp_leaf::EvpCipher,
    ) -> c_int;

    /// `EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void)`
    ///
    /// # Safety
    /// No caller precondition. Returns NULL on allocation failure; on success
    /// the context is owned by the caller and released with
    /// [`EVP_CIPHER_CTX_free`].
    pub(crate) unsafe fn EVP_CIPHER_CTX_new() -> *mut crate::evp_leaf::EvpCipherCtx;

    /// `void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live context whose ownership is released here.
    pub(crate) unsafe fn EVP_CIPHER_CTX_free(ctx: *mut crate::evp_leaf::EvpCipherCtx);

    /// `int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr)`
    ///
    /// # Safety
    /// `ctx` must be live; `ptr` must satisfy the control's own argument contract.
    pub(crate) unsafe fn EVP_CIPHER_CTX_ctrl(
        ctx: *mut crate::evp_leaf::EvpCipherCtx,
        type_: c_int,
        arg: c_int,
        ptr_: *mut c_void,
    ) -> c_int;

    /// `int EVP_CIPHER_CTX_get_iv_length(const EVP_CIPHER_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live context.
    pub(crate) unsafe fn EVP_CIPHER_CTX_get_iv_length(
        ctx: *const crate::evp_leaf::EvpCipherCtx,
    ) -> c_int;

    /// `int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl, const unsigned char *key, const unsigned char *iv)`
    ///
    /// # Safety
    /// `ctx` must be live; `cipher`, `impl`, `key` and `iv` follow the
    /// function's own NULL-or-valid argument contract.
    pub(crate) unsafe fn EVP_EncryptInit_ex(
        ctx: *mut crate::evp_leaf::EvpCipherCtx,
        cipher: *const crate::evp_leaf::EvpCipher,
        impl_: *mut c_void,
        key: *const c_uchar,
        iv: *const c_uchar,
    ) -> c_int;

    /// `int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl, const unsigned char *key, const unsigned char *iv)`
    ///
    /// # Safety
    /// `ctx` must be live; `cipher`, `impl`, `key` and `iv` follow the
    /// function's own NULL-or-valid argument contract.
    pub(crate) unsafe fn EVP_DecryptInit_ex(
        ctx: *mut crate::evp_leaf::EvpCipherCtx,
        cipher: *const crate::evp_leaf::EvpCipher,
        impl_: *mut c_void,
        key: *const c_uchar,
        iv: *const c_uchar,
    ) -> c_int;

    /// `int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl)`
    ///
    /// # Safety
    /// `ctx` must be live; `out` must be writable for the produced ciphertext and
    /// `in` readable for `inl` bytes; `outl` must be writable.
    pub(crate) unsafe fn EVP_EncryptUpdate(
        ctx: *mut crate::evp_leaf::EvpCipherCtx,
        out: *mut c_uchar,
        outl: *mut c_int,
        in_: *const c_uchar,
        inl: c_int,
    ) -> c_int;

    /// `int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl)`
    ///
    /// # Safety
    /// `ctx` must be live; `out` must be writable for a block and `outl` writable.
    pub(crate) unsafe fn EVP_EncryptFinal_ex(
        ctx: *mut crate::evp_leaf::EvpCipherCtx,
        out: *mut c_uchar,
        outl: *mut c_int,
    ) -> c_int;

    /// `int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl)`
    ///
    /// # Safety
    /// `ctx` must be live; `out` must be writable for the produced plaintext and
    /// `in` readable for `inl` bytes; `outl` must be writable.
    pub(crate) unsafe fn EVP_DecryptUpdate(
        ctx: *mut crate::evp_leaf::EvpCipherCtx,
        out: *mut c_uchar,
        outl: *mut c_int,
        in_: *const c_uchar,
        inl: c_int,
    ) -> c_int;

    /// `int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl)`
    ///
    /// # Safety
    /// `ctx` must be live; `out` must be writable for a block and `outl` writable.
    pub(crate) unsafe fn EVP_DecryptFinal_ex(
        ctx: *mut crate::evp_leaf::EvpCipherCtx,
        out: *mut c_uchar,
        outl: *mut c_int,
    ) -> c_int;
}

// Compile-time agreement between each declaration above and its `#[no_mangle]`
// definition in `crate::evp::cipher` and `crate::evp::cipher_ctx`. A drift in
// arity, argument type, return type or calling convention makes either side fail
// to type-check. `EVP_CIPHER_CTX_new` is a safe `extern "C" fn`; a safe function
// item coerces to the `unsafe extern "C" fn` type the declaration names.
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpCipher = EVP_CIPHER_fetch;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpCipher = crate::evp::cipher::EVP_CIPHER_fetch;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpCipher) = EVP_CIPHER_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpCipher) =
    crate::evp::cipher::EVP_CIPHER_free;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpCipher) -> c_int =
    EVP_CIPHER_get_key_length;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpCipher) -> c_int =
    crate::evp::cipher::EVP_CIPHER_get_key_length;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpCipher) -> c_int =
    EVP_CIPHER_get_iv_length;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpCipher) -> c_int =
    crate::evp::cipher::EVP_CIPHER_get_iv_length;
const _: unsafe extern "C" fn() -> *mut crate::evp_leaf::EvpCipherCtx = EVP_CIPHER_CTX_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn() -> *mut crate::evp_leaf::EvpCipherCtx =
    crate::evp::cipher_ctx::EVP_CIPHER_CTX_new;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpCipherCtx) = EVP_CIPHER_CTX_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpCipherCtx) =
    crate::evp::cipher_ctx::EVP_CIPHER_CTX_free;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    c_int,
    c_int,
    *mut c_void,
) -> c_int = EVP_CIPHER_CTX_ctrl;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    c_int,
    c_int,
    *mut c_void,
) -> c_int = crate::evp::cipher_ctx::EVP_CIPHER_CTX_ctrl;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpCipherCtx) -> c_int =
    EVP_CIPHER_CTX_get_iv_length;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpCipherCtx) -> c_int =
    crate::evp::cipher_ctx::EVP_CIPHER_CTX_get_iv_length;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *const crate::evp_leaf::EvpCipher,
    *mut c_void,
    *const c_uchar,
    *const c_uchar,
) -> c_int = EVP_EncryptInit_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *const crate::evp_leaf::EvpCipher,
    *mut c_void,
    *const c_uchar,
    *const c_uchar,
) -> c_int = crate::evp::cipher_ctx::EVP_EncryptInit_ex;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *const crate::evp_leaf::EvpCipher,
    *mut c_void,
    *const c_uchar,
    *const c_uchar,
) -> c_int = EVP_DecryptInit_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *const crate::evp_leaf::EvpCipher,
    *mut c_void,
    *const c_uchar,
    *const c_uchar,
) -> c_int = crate::evp::cipher_ctx::EVP_DecryptInit_ex;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *mut c_uchar,
    *mut c_int,
    *const c_uchar,
    c_int,
) -> c_int = EVP_EncryptUpdate;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *mut c_uchar,
    *mut c_int,
    *const c_uchar,
    c_int,
) -> c_int = crate::evp::cipher_ctx::EVP_EncryptUpdate;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *mut c_uchar,
    *mut c_int,
) -> c_int = EVP_EncryptFinal_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *mut c_uchar,
    *mut c_int,
) -> c_int = crate::evp::cipher_ctx::EVP_EncryptFinal_ex;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *mut c_uchar,
    *mut c_int,
    *const c_uchar,
    c_int,
) -> c_int = EVP_DecryptUpdate;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *mut c_uchar,
    *mut c_int,
    *const c_uchar,
    c_int,
) -> c_int = crate::evp::cipher_ctx::EVP_DecryptUpdate;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *mut c_uchar,
    *mut c_int,
) -> c_int = EVP_DecryptFinal_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpCipherCtx,
    *mut c_uchar,
    *mut c_int,
) -> c_int = crate::evp::cipher_ctx::EVP_DecryptFinal_ex;

// ---------------------------------------------------------------------------------------------
// Digest (`EVP_MD`, `EVP_MD_CTX`)
//
// The leaf-clean digest entry points the SSL tree calls. `EVP_MD`, `EVP_MD_CTX`,
// `EVP_PKEY`, `EVP_PKEY_CTX` and `Engine` are all leaf types, so `EVP_DigestSignInit`
// and `EVP_DigestVerifyInit` are declared here too.
// ---------------------------------------------------------------------------------------------

#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *mut *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::EvpMd,
    *mut crate::evp_leaf::Engine,
    *mut crate::evp_leaf::EvpPkey,
) -> c_int = crate::evp::digest::EVP_DigestSignInit;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *mut *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::EvpMd,
    *mut crate::evp_leaf::Engine,
    *mut crate::evp_leaf::EvpPkey,
) -> c_int = crate::evp::digest::EVP_DigestVerifyInit;

// `EvpMdCtx` transitively names `BigNum` through `EvpPkeyCtx::rsa_pubexp`; `BigNum`'s magnitude
// is a Rust `Vec`, so `improper_ctypes` treats the pointee as non-FFI-safe even though the C ABI
// only ever sees opaque pointers. This is the same limitation documented on
// `EVP_PKEY_get_bn_param` below.
#[allow(improper_ctypes)]
unsafe extern "C" {
    /// `int EVP_DigestSignInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *type,
    /// ENGINE *e, EVP_PKEY *pkey)`
    ///
    /// # Safety
    /// `ctx` and `pkey` are live; `pctx` is NULL or writable; `type_` is NULL or a live method;
    /// `e` is NULL or a live engine.
    pub(crate) unsafe fn EVP_DigestSignInit(
        ctx: *mut crate::evp_leaf::EvpMdCtx,
        pctx: *mut *mut crate::evp_leaf::EvpPkeyCtx,
        type_: *const crate::evp_leaf::EvpMd,
        e: *mut crate::evp_leaf::Engine,
        pkey: *mut crate::evp_leaf::EvpPkey,
    ) -> c_int;

    /// `int EVP_DigestVerifyInit(...)` — same shape as the signing initialiser.
    ///
    /// # Safety
    /// As for [`EVP_DigestSignInit`].
    pub(crate) unsafe fn EVP_DigestVerifyInit(
        ctx: *mut crate::evp_leaf::EvpMdCtx,
        pctx: *mut *mut crate::evp_leaf::EvpPkeyCtx,
        type_: *const crate::evp_leaf::EvpMd,
        e: *mut crate::evp_leaf::Engine,
        pkey: *mut crate::evp_leaf::EvpPkey,
    ) -> c_int;

    /// `EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties)`
    ///
    /// # Safety
    /// `algorithm` and `properties` are NULL or NUL-terminated; `ctx` is the caller's lib context.
    pub(crate) unsafe fn EVP_MD_fetch(
        ctx: *mut c_void,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut crate::evp_leaf::EvpMd;

    /// `void EVP_MD_free(EVP_MD *md)`
    ///
    /// # Safety
    /// `md` is NULL or a live method reference this crate owns.
    pub(crate) unsafe fn EVP_MD_free(md: *mut crate::evp_leaf::EvpMd);

    /// `int EVP_MD_get_size(const EVP_MD *md)`
    ///
    /// # Safety
    /// `md` is NULL or a live method.
    pub(crate) unsafe fn EVP_MD_get_size(md: *const crate::evp_leaf::EvpMd) -> c_int;

    /// `EVP_MD_CTX *EVP_MD_CTX_new(void)`
    ///
    /// # Safety
    /// No caller precondition. Returns NULL on allocation failure; on success
    /// the context is owned by the caller and released with
    /// [`EVP_MD_CTX_free`].
    pub(crate) unsafe fn EVP_MD_CTX_new() -> *mut crate::evp_leaf::EvpMdCtx;

    /// `void EVP_MD_CTX_free(EVP_MD_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is NULL or a live context this crate allocated.
    pub(crate) unsafe fn EVP_MD_CTX_free(ctx: *mut crate::evp_leaf::EvpMdCtx);

    /// `int EVP_MD_CTX_reset(EVP_MD_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` is NULL or a live context.
    pub(crate) unsafe fn EVP_MD_CTX_reset(ctx: *mut crate::evp_leaf::EvpMdCtx) -> c_int;

    /// `int EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in)`
    ///
    /// # Safety
    /// `out` is live and distinct from `in`; `in` is live.
    pub(crate) unsafe fn EVP_MD_CTX_copy_ex(
        out: *mut crate::evp_leaf::EvpMdCtx,
        in_: *const crate::evp_leaf::EvpMdCtx,
    ) -> c_int;

    /// `int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl)`
    ///
    /// # Safety
    /// `ctx` is live; `type` is NULL or live; `impl` is the caller's engine or NULL.
    pub(crate) unsafe fn EVP_DigestInit_ex(
        ctx: *mut crate::evp_leaf::EvpMdCtx,
        type_: *const crate::evp_leaf::EvpMd,
        impl_: *mut c_void,
    ) -> c_int;

    /// `int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t count)`
    ///
    /// # Safety
    /// `ctx` is live; `data` is readable for `count` bytes.
    pub(crate) unsafe fn EVP_DigestUpdate(
        ctx: *mut crate::evp_leaf::EvpMdCtx,
        data: *const c_void,
        count: usize,
    ) -> c_int;

    /// `int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *isize)`
    ///
    /// # Safety
    /// `ctx` is live; `md` is writable for the method's size; `isize` is NULL or writable.
    pub(crate) unsafe fn EVP_DigestFinal_ex(
        ctx: *mut crate::evp_leaf::EvpMdCtx,
        md: *mut c_uchar,
        isize: *mut c_uint,
    ) -> c_int;

    /// `int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen,
    /// const unsigned char *tbs, size_t tbslen)`
    ///
    /// # Safety
    /// `ctx` is live; `sigret`/`siglen` follow the two-pass signing contract; `tbs` is readable.
    pub(crate) unsafe fn EVP_DigestSign(
        ctx: *mut crate::evp_leaf::EvpMdCtx,
        sigret: *mut u8,
        siglen: *mut usize,
        tbs: *const u8,
        tbslen: usize,
    ) -> c_int;

    /// `int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sigret, size_t siglen,
    /// const unsigned char *tbs, size_t tbslen)`
    ///
    /// # Safety
    /// `ctx` is live; `sigret` and `tbs` are readable for their lengths.
    pub(crate) unsafe fn EVP_DigestVerify(
        ctx: *mut crate::evp_leaf::EvpMdCtx,
        sigret: *const u8,
        siglen: usize,
        tbs: *const u8,
        tbslen: usize,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpMd = EVP_MD_fetch;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpMd = crate::evp::digest::EVP_MD_fetch;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMd) = EVP_MD_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMd) = crate::evp::digest::EVP_MD_free;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpMd) -> c_int = EVP_MD_get_size;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpMd) -> c_int =
    crate::evp::digest::EVP_MD_get_size;
const _: unsafe extern "C" fn() -> *mut crate::evp_leaf::EvpMdCtx = EVP_MD_CTX_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn() -> *mut crate::evp_leaf::EvpMdCtx =
    crate::evp::digest::EVP_MD_CTX_new;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMdCtx) = EVP_MD_CTX_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMdCtx) = crate::evp::digest::EVP_MD_CTX_free;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *const crate::evp_leaf::EvpMdCtx,
) -> c_int = EVP_MD_CTX_copy_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *const crate::evp_leaf::EvpMdCtx,
) -> c_int = crate::evp::digest::EVP_MD_CTX_copy_ex;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *const crate::evp_leaf::EvpMd,
    *mut c_void,
) -> c_int = EVP_DigestInit_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *const crate::evp_leaf::EvpMd,
    *mut c_void,
) -> c_int = crate::evp::digest::EVP_DigestInit_ex;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMdCtx, *const c_void, usize) -> c_int =
    EVP_DigestUpdate;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMdCtx, *const c_void, usize) -> c_int =
    crate::evp::digest::EVP_DigestUpdate;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMdCtx, *mut c_uchar, *mut c_uint) -> c_int =
    EVP_DigestFinal_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMdCtx, *mut c_uchar, *mut c_uint) -> c_int =
    crate::evp::digest::EVP_DigestFinal_ex;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
) -> c_int = EVP_DigestSign;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
) -> c_int = crate::evp::digest::EVP_DigestSign;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *const u8,
    usize,
    *const u8,
    usize,
) -> c_int = EVP_DigestVerify;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMdCtx,
    *const u8,
    usize,
    *const u8,
    usize,
) -> c_int = crate::evp::digest::EVP_DigestVerify;

// --- Exported EVP_PKEY ABI -------------------------------------------------
//
// The leaf-clean `EVP_PKEY` / `EVP_PKEY_CTX` entry points the SSL tree calls. The
// handle types and `BigNum`/`OsslParam` are leaf definitions; the implementing
// definitions stay in `crate::evp::{pkey,pkey_ctx}`.
// `EVP_PKEY_set1_DH` and `EVP_PKEY_print_public` are declared below: `Dh`, `Asn1Pctx`
// and `Bio` are now leaf definitions in `crate::evp_leaf`, so their signatures are
// leaf-clean. `evp_pkey_keygen` is a crate-internal Rust-ABI helper, re-exported below.
pub(crate) use crate::keygen_leaf::evp_pkey_keygen;

#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::OsslParam,
) -> c_int = crate::evp::pkey_ctx::EVP_PKEY_CTX_set_params;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EvpPkey,
    *const c_char,
    *mut *mut crate::evp_leaf::BigNum,
) -> c_int = crate::evp::pkey::EVP_PKEY_get_bn_param;

#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey, *mut crate::evp_leaf::Dh) -> c_int =
    crate::evp::pkey::EVP_PKEY_set1_DH;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *const crate::evp_leaf::EvpPkey,
    c_int,
    *mut crate::evp_leaf::Asn1Pctx,
) -> c_int = crate::evp::pkey::EVP_PKEY_print_public;

// `EvpPkeyCtx::rsa_pubexp` names `BigNum`, whose magnitude is a Rust `Vec`; `improper_ctypes`
// treats the pointee as non-FFI-safe even though the C ABI only sees opaque pointers. Same
// rationale as `EVP_PKEY_get_bn_param` below.
#[allow(improper_ctypes)]
unsafe extern "C" {
    ///
    /// # Safety
    /// `ctx` is live or NULL; `params` is NULL or a terminated array of live descriptors.
    pub(crate) unsafe fn EVP_PKEY_CTX_set_params(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        params: *const crate::evp_leaf::OsslParam,
    ) -> c_int;

    /// `int EVP_PKEY_get_bn_param(const EVP_PKEY *pkey, const char *key_name, BIGNUM **bn)`
    ///
    /// # Safety
    /// `pkey` is live; `key_name` is NUL-terminated; `bn` is writable.
    ///
    /// `BigNum` is a leaf handle whose magnitude is a Rust `Vec`, so the pointee is not
    /// FFI-safe even though the C ABI only ever sees an opaque `BIGNUM **`; the definition
    /// has carried that shape since before this declaration existed.
    #[allow(dead_code, improper_ctypes)]
    pub(crate) unsafe fn EVP_PKEY_get_bn_param(
        pkey: *const crate::evp_leaf::EvpPkey,
        key_name: *const c_char,
        bn: *mut *mut crate::evp_leaf::BigNum,
    ) -> c_int;

    /// `void EVP_PKEY_free(EVP_PKEY *pkey)`
    /// # Safety
    /// `pkey` is NULL or a live key whose reference is released here.
    pub(crate) unsafe fn EVP_PKEY_free(pkey: *mut crate::evp_leaf::EvpPkey);
    /// `int EVP_PKEY_up_ref(EVP_PKEY *pkey)`
    /// # Safety
    /// `pkey` is NULL or a live key.
    pub(crate) unsafe fn EVP_PKEY_up_ref(pkey: *mut crate::evp_leaf::EvpPkey) -> c_int;
    /// `EVP_PKEY *EVP_PKEY_new(void)`
    ///
    /// # Safety
    /// No caller precondition. Returns NULL on allocation failure; on success
    /// the key is owned by the caller and released with [`EVP_PKEY_free`]. It
    /// holds no key material until a type/assignment succeeds, so it must not
    /// be used as a key before then.
    pub(crate) unsafe fn EVP_PKEY_new() -> *mut crate::evp_leaf::EvpPkey;
    /// `int EVP_PKEY_set1_DH(EVP_PKEY *pkey, DH *dhkey)`
    /// # Safety
    /// `pkey` is live; `dhkey` is live and the key takes a reference on success.
    #[allow(improper_ctypes)]
    pub(crate) unsafe fn EVP_PKEY_set1_DH(
        pkey: *mut crate::evp_leaf::EvpPkey,
        dhkey: *mut crate::evp_leaf::Dh,
    ) -> c_int;
    /// `int EVP_PKEY_print_public(BIO *out, const EVP_PKEY *pkey, int indent, ASN1_PCTX *pctx)`
    /// # Safety
    /// `out` and `pkey` are live; `pctx` is NULL or live.
    #[allow(dead_code)]
    pub(crate) unsafe fn EVP_PKEY_print_public(
        out: *mut crate::evp_leaf::Bio,
        pkey: *const crate::evp_leaf::EvpPkey,
        indent: c_int,
        pctx: *mut crate::evp_leaf::Asn1Pctx,
    ) -> c_int;
    /// `int EVP_PKEY_get_id(const EVP_PKEY *pkey)`
    /// # Safety
    /// `pkey` is NULL or a live key.
    pub(crate) unsafe fn EVP_PKEY_get_id(pkey: *const crate::evp_leaf::EvpPkey) -> c_int;
    /// `int EVP_PKEY_get_base_id(const EVP_PKEY *pkey)`
    /// # Safety
    /// `pkey` is NULL or a live key.
    pub(crate) unsafe fn EVP_PKEY_get_base_id(pkey: *const crate::evp_leaf::EvpPkey) -> c_int;
    /// `int EVP_PKEY_is_a(const EVP_PKEY *pkey, const char *name)`
    /// # Safety
    /// `pkey` is live or NULL; `name` is NUL-terminated.
    pub(crate) unsafe fn EVP_PKEY_is_a(
        pkey: *const crate::evp_leaf::EvpPkey,
        name: *const c_char,
    ) -> c_int;
    /// `int EVP_PKEY_get_security_bits(const EVP_PKEY *pkey)`
    /// # Safety
    /// `pkey` is NULL or a live key.
    pub(crate) unsafe fn EVP_PKEY_get_security_bits(pkey: *const crate::evp_leaf::EvpPkey)
        -> c_int;
    /// `int EVP_PKEY_get_size(const EVP_PKEY *pkey)`
    /// # Safety
    /// `pkey` is NULL or a live key.
    pub(crate) unsafe fn EVP_PKEY_get_size(pkey: *const crate::evp_leaf::EvpPkey) -> c_int;
    /// `int EVP_PKEY_get1_encoded_public_key(EVP_PKEY *pkey, unsigned char **ppub)`
    /// # Safety
    /// `pkey` is live; `ppub` is writable and the caller frees the result.
    pub(crate) unsafe fn EVP_PKEY_get1_encoded_public_key(
        pkey: *mut crate::evp_leaf::EvpPkey,
        ppub: *mut *mut u8,
    ) -> usize;
    /// `int EVP_PKEY_get_group_name(const EVP_PKEY *pkey, char *gname, size_t gname_sz,
    /// size_t *gname_len)`
    /// # Safety
    /// `pkey` is live; `gname` is writable for `gname_sz`; `gname_len` is NULL or writable.
    pub(crate) unsafe fn EVP_PKEY_get_group_name(
        pkey: *const crate::evp_leaf::EvpPkey,
        gname: *mut c_char,
        gname_sz: usize,
        gname_len: *mut usize,
    ) -> c_int;
    /// `int EVP_PKEY_assign(EVP_PKEY *pkey, int type, void *key)`
    /// # Safety
    /// `pkey` is live and takes ownership of `key` on success.
    pub(crate) unsafe fn EVP_PKEY_assign(
        pkey: *mut crate::evp_leaf::EvpPkey,
        type_: c_int,
        key: *mut c_void,
    ) -> c_int;
    /// `int EVP_PKEY_set_type(EVP_PKEY *pkey, int type)`
    /// # Safety
    /// `pkey` is live.
    pub(crate) unsafe fn EVP_PKEY_set_type(
        pkey: *mut crate::evp_leaf::EvpPkey,
        type_: c_int,
    ) -> c_int;
    /// `EVP_PKEY *EVP_PKEY_new_raw_public_key_ex(OSSL_LIB_CTX *libctx, const char *keytype,
    /// const char *propq, const unsigned char *pub, size_t len)`
    /// # Safety
    /// `keytype` is NUL-terminated; `pub_` is readable for `len` bytes.
    pub(crate) unsafe fn EVP_PKEY_new_raw_public_key_ex(
        libctx: *mut c_void,
        keytype: *const c_char,
        propq: *const c_char,
        pub_: *const u8,
        len: usize,
    ) -> *mut crate::evp_leaf::EvpPkey;
    /// `EVP_PKEY *openssl_rs_evp_pkey_q_keygen(OSSL_LIB_CTX *, const char *, const char *,
    /// int kind, size_t bits, const char *name)`
    /// # Safety
    /// `type_` is NUL-terminated; `name` is NULL or NUL-terminated.
    pub(crate) unsafe fn openssl_rs_evp_pkey_q_keygen(
        libctx: *mut c_void,
        propq: *const c_char,
        type_: *const c_char,
        kind: c_int,
        bits: usize,
        name: *const c_char,
    ) -> *mut crate::evp_leaf::EvpPkey;
    /// `int EVP_PKEY_eq(const EVP_PKEY *a, const EVP_PKEY *b)`
    /// # Safety
    /// `a` and `b` are live keys or NULL.
    pub(crate) unsafe fn EVP_PKEY_eq(
        a: *const crate::evp_leaf::EvpPkey,
        b: *const crate::evp_leaf::EvpPkey,
    ) -> c_int;
    /// `int EVP_PKEY_copy_parameters(EVP_PKEY *to, const EVP_PKEY *from)`
    /// # Safety
    /// `to` is live; `from` is live.
    pub(crate) unsafe fn EVP_PKEY_copy_parameters(
        to: *mut crate::evp_leaf::EvpPkey,
        from: *const crate::evp_leaf::EvpPkey,
    ) -> c_int;
    /// `int EVP_PKEY_missing_parameters(const EVP_PKEY *pkey)`
    /// # Safety
    /// `pkey` is NULL or a live key.
    pub(crate) unsafe fn EVP_PKEY_missing_parameters(
        pkey: *const crate::evp_leaf::EvpPkey,
    ) -> c_int;
    /// `int EVP_PKEY_can_sign(const EVP_PKEY *pkey)`
    /// # Safety
    /// `pkey` is NULL or a live key.
    pub(crate) unsafe fn EVP_PKEY_can_sign(pkey: *const crate::evp_leaf::EvpPkey) -> c_int;
    /// `EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *, const char *, const char *)`
    /// # Safety
    /// `name` is NUL-terminated; `propquery` is NULL or NUL-terminated.
    pub(crate) unsafe fn EVP_PKEY_CTX_new_from_name(
        libctx: *mut c_void,
        name: *const c_char,
        propquery: *const c_char,
    ) -> *mut crate::evp_leaf::EvpPkeyCtx;
    /// `EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *, EVP_PKEY *, const char *)`
    /// # Safety
    /// `pkey` is NULL or live; `propquery` is NULL or NUL-terminated.
    pub(crate) unsafe fn EVP_PKEY_CTX_new_from_pkey(
        libctx: *mut c_void,
        pkey: *mut crate::evp_leaf::EvpPkey,
        propquery: *const c_char,
    ) -> *mut crate::evp_leaf::EvpPkeyCtx;
    /// `void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx)`
    /// # Safety
    /// `ctx` is NULL or a live context whose ownership is released here.
    pub(crate) unsafe fn EVP_PKEY_CTX_free(ctx: *mut crate::evp_leaf::EvpPkeyCtx);
    /// `int EVP_PKEY_CTX_set_signature_md(EVP_PKEY_CTX *ctx, const EVP_MD *md)`
    /// # Safety
    /// `ctx` is NULL or live; `md` is live.
    pub(crate) unsafe fn EVP_PKEY_CTX_set_signature_md(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        md: *const crate::evp_leaf::EvpMd,
    ) -> c_int;
    /// `int EVP_PKEY_CTX_set_group_name(EVP_PKEY_CTX *ctx, const char *name)`
    /// # Safety
    /// `ctx` is NULL or live; `name` is NUL-terminated.
    pub(crate) unsafe fn EVP_PKEY_CTX_set_group_name(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        name: *const c_char,
    ) -> c_int;
}

const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey) = EVP_PKEY_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey) = crate::evp::pkey::EVP_PKEY_free;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey) -> c_int = EVP_PKEY_up_ref;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey) -> c_int =
    crate::evp::pkey::EVP_PKEY_up_ref;
const _: unsafe extern "C" fn() -> *mut crate::evp_leaf::EvpPkey = EVP_PKEY_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn() -> *mut crate::evp_leaf::EvpPkey = crate::evp::pkey::EVP_PKEY_new;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int = EVP_PKEY_get_id;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int =
    crate::evp::pkey::EVP_PKEY_get_id;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int = EVP_PKEY_get_base_id;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int =
    crate::evp::pkey::EVP_PKEY_get_base_id;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey, *const c_char) -> c_int =
    EVP_PKEY_is_a;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey, *const c_char) -> c_int =
    crate::evp::pkey::EVP_PKEY_is_a;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int =
    EVP_PKEY_get_security_bits;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int =
    crate::evp::pkey::EVP_PKEY_get_security_bits;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int = EVP_PKEY_get_size;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int =
    crate::evp::pkey::EVP_PKEY_get_size;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey, *mut *mut u8) -> usize =
    EVP_PKEY_get1_encoded_public_key;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey, *mut *mut u8) -> usize =
    crate::evp::pkey::EVP_PKEY_get1_encoded_public_key;
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EvpPkey,
    *mut c_char,
    usize,
    *mut usize,
) -> c_int = EVP_PKEY_get_group_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EvpPkey,
    *mut c_char,
    usize,
    *mut usize,
) -> c_int = crate::evp::pkey::EVP_PKEY_get_group_name;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey, c_int, *mut c_void) -> c_int =
    EVP_PKEY_assign;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey, c_int, *mut c_void) -> c_int =
    crate::evp::pkey::EVP_PKEY_assign;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey, c_int) -> c_int = EVP_PKEY_set_type;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkey, c_int) -> c_int =
    crate::evp::pkey::EVP_PKEY_set_type;
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *const u8,
    usize,
) -> *mut crate::evp_leaf::EvpPkey = EVP_PKEY_new_raw_public_key_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *const u8,
    usize,
) -> *mut crate::evp_leaf::EvpPkey = crate::evp::pkey::EVP_PKEY_new_raw_public_key_ex;
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    c_int,
    usize,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = openssl_rs_evp_pkey_q_keygen;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    c_int,
    usize,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkey = crate::evp::pkey::openssl_rs_evp_pkey_q_keygen;
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EvpPkey,
    *const crate::evp_leaf::EvpPkey,
) -> c_int = EVP_PKEY_eq;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EvpPkey,
    *const crate::evp_leaf::EvpPkey,
) -> c_int = crate::evp::pkey::EVP_PKEY_eq;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkey,
    *const crate::evp_leaf::EvpPkey,
) -> c_int = EVP_PKEY_copy_parameters;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkey,
    *const crate::evp_leaf::EvpPkey,
) -> c_int = crate::evp::pkey::EVP_PKEY_copy_parameters;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int =
    EVP_PKEY_missing_parameters;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int =
    crate::evp::pkey::EVP_PKEY_missing_parameters;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int = EVP_PKEY_can_sign;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EvpPkey) -> c_int =
    crate::evp::pkey::EVP_PKEY_can_sign;
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkeyCtx = EVP_PKEY_CTX_new_from_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkeyCtx = crate::evp::pkey_ctx::EVP_PKEY_CTX_new_from_name;
const _: unsafe extern "C" fn(
    *mut c_void,
    *mut crate::evp_leaf::EvpPkey,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkeyCtx = EVP_PKEY_CTX_new_from_pkey;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *mut crate::evp_leaf::EvpPkey,
    *const c_char,
) -> *mut crate::evp_leaf::EvpPkeyCtx = crate::evp::pkey_ctx::EVP_PKEY_CTX_new_from_pkey;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) = EVP_PKEY_CTX_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) =
    crate::evp::pkey_ctx::EVP_PKEY_CTX_free;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::EvpMd,
) -> c_int = EVP_PKEY_CTX_set_signature_md;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::EvpMd,
) -> c_int = crate::evp::pkey_ctx::EVP_PKEY_CTX_set_signature_md;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx, *const c_char) -> c_int =
    EVP_PKEY_CTX_set_group_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx, *const c_char) -> c_int =
    crate::evp::pkey_ctx::EVP_PKEY_CTX_set_group_name;

/// Typed facade over the exported [`OPENSSL_cleanse`] for `u8`-typed callers.
///
/// This replaces the private `crate::crypto_abi::cleanse` at its call sites. The two
/// are behaviourally the same for every valid call: both zero `len` bytes through
/// volatile writes and then issue a `SeqCst` compiler fence, both treat
/// `len == 0` as an empty (nothing-written) loop, and neither requires any
/// alignment because both write one byte at a time. The only difference is that
/// `OPENSSL_cleanse` tolerates a null pointer (returning without touching it)
/// where the private function's contract simply excluded one, so routing a
/// caller that would violate the old contract fails closed instead of being
/// undefined behaviour.
///
/// # Safety
/// `p` must be valid for writes of `len` bytes.
#[inline]
pub(crate) unsafe fn cleanse(p: *mut u8, len: usize) {
    // SAFETY: `p` is writable for `len` bytes per this function's contract;
    // `OPENSSL_cleanse` performs the same volatile write loop and fence, and
    // additionally tolerates a null pointer (which the contract excludes for
    // `len > 0`).
    unsafe { OPENSSL_cleanse(p.cast(), len) }
}

// --- Exported digest and cipher factories -----------------------------------
//
// The SSL tree names these algorithm factories directly. Their definitions live
// in `evp::legacy_sha`, `evp::legacy_evp` and `evp::e_aes`, but the signatures
// mention only leaf handle types, so consumers are pointed at the exported ABI.
unsafe extern "C" {
    /// `const EVP_MD *EVP_sha256(void)`.
    pub(crate) safe fn EVP_sha256() -> *const crate::evp_leaf::EvpMd;
    /// `const EVP_MD *EVP_sha384(void)`.
    pub(crate) safe fn EVP_sha384() -> *const crate::evp_leaf::EvpMd;
    /// `const EVP_MD *EVP_sha512(void)`.
    pub(crate) safe fn EVP_sha512() -> *const crate::evp_leaf::EvpMd;

    /// `const EVP_MD *EVP_get_digestbyname(const char *name)`.
    ///
    /// # Safety
    /// `name` must be NULL or a NUL-terminated C string.
    pub(crate) unsafe fn EVP_get_digestbyname(name: *const c_char)
        -> *const crate::evp_leaf::EvpMd;

    /// `const EVP_CIPHER *EVP_aes_128_gcm(void)`.
    pub(crate) safe fn EVP_aes_128_gcm() -> *const crate::evp_leaf::EvpCipher;
}

const _: extern "C" fn() -> *const crate::evp_leaf::EvpMd = EVP_sha256;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::EvpMd = crate::evp::legacy_sha::EVP_sha256;
const _: extern "C" fn() -> *const crate::evp_leaf::EvpMd = EVP_sha384;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::EvpMd = crate::evp::legacy_sha::EVP_sha384;
const _: extern "C" fn() -> *const crate::evp_leaf::EvpMd = EVP_sha512;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::EvpMd = crate::evp::legacy_sha::EVP_sha512;
const _: unsafe extern "C" fn(*const c_char) -> *const crate::evp_leaf::EvpMd =
    EVP_get_digestbyname;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char) -> *const crate::evp_leaf::EvpMd =
    crate::evp::legacy_evp::EVP_get_digestbyname;
const _: extern "C" fn() -> *const crate::evp_leaf::EvpCipher = EVP_aes_128_gcm;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: extern "C" fn() -> *const crate::evp_leaf::EvpCipher = crate::evp::e_aes::EVP_aes_128_gcm;

// --- Exported fetched-method ABI --------------------------------------------
//
// `EVP_KEYEXCH_fetch`/`free`, `EVP_SIGNATURE_fetch`/`free` and
// `EVP_PKEY_get0_EC_KEY` are the last `evp` names the SSL tree reached. The two
// method types live in `evp_leaf`, so these signatures name only leaf handles
// (and `crate::ec::EcKey`, the low-level key the accessor returns).
unsafe extern "C" {
    /// `EVP_KEYEXCH *EVP_KEYEXCH_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties)`
    ///
    /// # Safety
    /// `ctx` NULL or live; `algorithm` and `properties` NULL or NUL-terminated.
    pub(crate) unsafe fn EVP_KEYEXCH_fetch(
        ctx: *mut c_void,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut crate::evp_leaf::EvpKeyExch;

    /// `void EVP_KEYEXCH_free(EVP_KEYEXCH *exchange)`
    ///
    /// # Safety
    /// `exchange` NULL or a live handle whose reference is released here.
    pub(crate) unsafe fn EVP_KEYEXCH_free(exchange: *mut crate::evp_leaf::EvpKeyExch);

    /// `EVP_SIGNATURE *EVP_SIGNATURE_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties)`
    ///
    /// # Safety
    /// `ctx` NULL or live; `algorithm` and `properties` NULL or NUL-terminated.
    pub(crate) unsafe fn EVP_SIGNATURE_fetch(
        ctx: *mut c_void,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut crate::evp_leaf::EvpSignature;

    /// `void EVP_SIGNATURE_free(EVP_SIGNATURE *signature)`
    ///
    /// # Safety
    /// `signature` NULL or a live handle whose reference is released here.
    pub(crate) unsafe fn EVP_SIGNATURE_free(signature: *mut crate::evp_leaf::EvpSignature);

    /// `EC_KEY *EVP_PKEY_get0_EC_KEY(EVP_PKEY *pkey)`
    ///
    /// # Safety
    /// `pkey` must be NULL or a live `EVP_PKEY`; the result is the key it owns or NULL.
    /// The return names the opaque `EcKeyHandle` rather than `*const EcKey`: the concrete
    /// key type is not FFI-safe (it reaches the non-`repr(C)` `MontCtx` via `EcGroup`),
    /// while the zero-sized handle is. The exported definition in `ec_abi` names the same handle.
    pub(crate) unsafe fn EVP_PKEY_get0_EC_KEY(
        pkey: *const crate::evp_leaf::EvpPkey,
    ) -> *const crate::evp_leaf::EcKeyHandle;
}

const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpKeyExch = EVP_KEYEXCH_fetch;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpKeyExch = crate::evp::exchange::EVP_KEYEXCH_fetch;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpKeyExch) = EVP_KEYEXCH_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpKeyExch) =
    crate::evp::exchange::EVP_KEYEXCH_free;
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpSignature = EVP_SIGNATURE_fetch;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpSignature = crate::evp::signature::EVP_SIGNATURE_fetch;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpSignature) = EVP_SIGNATURE_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpSignature) =
    crate::evp::signature::EVP_SIGNATURE_free;
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EvpPkey,
) -> *const crate::evp_leaf::EcKeyHandle = EVP_PKEY_get0_EC_KEY;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EvpPkey,
) -> *const crate::evp_leaf::EcKeyHandle = crate::ec_abi::EVP_PKEY_get0_EC_KEY;

// --- Exported EVP key-operation ABI -----------------------------------------
//
// Key agreement, asymmetric ciphers, KEM and key generation. Every signature
// names only `evp_leaf` handles plus `core::ffi` scalars.
// `EvpPkeyCtx::rsa_pubexp` names `BigNum`, whose magnitude is a Rust `Vec`; `improper_ctypes`
// treats the pointee as non-FFI-safe even though the C ABI only sees opaque pointers. Same
// rationale as `EVP_PKEY_get_bn_param` above.
#[allow(improper_ctypes)]
unsafe extern "C" {
    /// `int EVP_PKEY_derive_init(EVP_PKEY_CTX *ctx)`.
    ///
    /// # Safety
    /// `ctx` must be live.
    pub(crate) unsafe fn EVP_PKEY_derive_init(ctx: *mut crate::evp_leaf::EvpPkeyCtx) -> c_int;

    /// `int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX *ctx, EVP_PKEY *peer)`.
    ///
    /// # Safety
    /// `ctx` NULL or live; `peer` NULL or live.
    pub(crate) unsafe fn EVP_PKEY_derive_set_peer(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        peer: *mut crate::evp_leaf::EvpPkey,
    ) -> c_int;

    /// `int EVP_PKEY_derive(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *pkeylen)`.
    ///
    /// # Safety
    /// `ctx` NULL or live; `key` NULL or `*pkeylen` writable; `pkeylen` NULL or live.
    pub(crate) unsafe fn EVP_PKEY_derive(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        key: *mut u8,
        pkeylen: *mut usize,
    ) -> c_int;

    /// `int EVP_PKEY_encrypt_init(EVP_PKEY_CTX *ctx)`.
    ///
    /// # Safety
    /// `ctx` must be live.
    pub(crate) unsafe fn EVP_PKEY_encrypt_init(ctx: *mut crate::evp_leaf::EvpPkeyCtx) -> c_int;

    /// `int EVP_PKEY_encrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
    /// const unsigned char *in, size_t inlen)`.
    ///
    /// # Safety
    /// `ctx` NULL or live; `out` NULL or `*outlen` writable bytes; `in` `inlen` readable bytes.
    pub(crate) unsafe fn EVP_PKEY_encrypt(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        out: *mut u8,
        outlen: *mut usize,
        input: *const u8,
        inlen: usize,
    ) -> c_int;

    /// `int EVP_PKEY_decrypt_init(EVP_PKEY_CTX *ctx)`.
    ///
    /// # Safety
    /// `ctx` must be live.
    pub(crate) unsafe fn EVP_PKEY_decrypt_init(ctx: *mut crate::evp_leaf::EvpPkeyCtx) -> c_int;

    /// `int EVP_PKEY_decrypt(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
    /// const unsigned char *in, size_t inlen)`.
    ///
    /// # Safety
    /// `ctx` NULL or live; `out` NULL or `*outlen` writable bytes; `in` `inlen` readable bytes.
    pub(crate) unsafe fn EVP_PKEY_decrypt(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        out: *mut u8,
        outlen: *mut usize,
        input: *const u8,
        inlen: usize,
    ) -> c_int;

    /// `int EVP_PKEY_public_check(EVP_PKEY_CTX *ctx)`.
    ///
    /// # Safety
    /// `ctx` must be live.
    pub(crate) unsafe fn EVP_PKEY_public_check(ctx: *mut crate::evp_leaf::EvpPkeyCtx) -> c_int;

    /// `int EVP_PKEY_param_check_quick(EVP_PKEY_CTX *ctx)`.
    ///
    /// # Safety
    /// `ctx` must be live.
    pub(crate) unsafe fn EVP_PKEY_param_check_quick(ctx: *mut crate::evp_leaf::EvpPkeyCtx)
        -> c_int;

    /// `int EVP_PKEY_keygen_init(EVP_PKEY_CTX *ctx)`.
    ///
    /// # Safety
    /// `ctx` must be live.
    pub(crate) unsafe fn EVP_PKEY_keygen_init(ctx: *mut crate::evp_leaf::EvpPkeyCtx) -> c_int;

    /// `int EVP_PKEY_generate(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey)` — the
    /// provider-aware generation the crate's `evp_pkey_keygen` helper calls.
    ///
    /// # Safety
    /// `ctx` is NULL or live; `ppkey` is NULL or writable.
    pub(crate) unsafe fn EVP_PKEY_generate(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        ppkey: *mut *mut crate::evp_leaf::EvpPkey,
    ) -> c_int;

    /// `int EVP_PKEY_keygen(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey)`.
    ///
    /// # Safety
    /// `ctx` must be live; `ppkey` NULL or writable.
    pub(crate) unsafe fn EVP_PKEY_keygen(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        ppkey: *mut *mut crate::evp_leaf::EvpPkey,
    ) -> c_int;

    /// `int EVP_PKEY_fromdata_init(EVP_PKEY_CTX *ctx)`.
    ///
    /// # Safety
    /// `ctx` NULL or live.
    pub(crate) unsafe fn EVP_PKEY_fromdata_init(ctx: *mut crate::evp_leaf::EvpPkeyCtx) -> c_int;

    /// `int EVP_PKEY_fromdata(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey, int selection,
    /// OSSL_PARAM params[])`.
    ///
    /// # Safety
    /// `ctx` NULL or live; `ppkey` NULL or writable; `params` NULL or a terminated array.
    pub(crate) unsafe fn EVP_PKEY_fromdata(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        ppkey: *mut *mut crate::evp_leaf::EvpPkey,
        selection: c_int,
        params: *mut crate::evp_leaf::OsslParam,
    ) -> c_int;

    /// `int EVP_PKEY_encapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[])`.
    ///
    /// # Safety
    /// `ctx` must be live; `params` NULL or a terminated array.
    pub(crate) unsafe fn EVP_PKEY_encapsulate_init(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        params: *const crate::evp_leaf::OsslParam,
    ) -> c_int;

    /// `int EVP_PKEY_encapsulate(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
    /// unsigned char *secret, size_t *secretlen)`.
    ///
    /// # Safety
    /// `ctx` NULL or live; `out` NULL or `*outlen` writable; `secret` NULL or `*secretlen` writable.
    pub(crate) unsafe fn EVP_PKEY_encapsulate(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        out: *mut u8,
        outlen: *mut usize,
        secret: *mut u8,
        secretlen: *mut usize,
    ) -> c_int;

    /// `int EVP_PKEY_decapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[])`.
    ///
    /// # Safety
    /// `ctx` must be live; `params` NULL or a terminated array.
    pub(crate) unsafe fn EVP_PKEY_decapsulate_init(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        params: *const crate::evp_leaf::OsslParam,
    ) -> c_int;

    /// `int EVP_PKEY_decapsulate(EVP_PKEY_CTX *ctx, unsigned char *secret, size_t *secretlen,
    /// const unsigned char *in, size_t inlen)`.
    ///
    /// # Safety
    /// `ctx` NULL or live; `secret` NULL or `*secretlen` writable; `in` `inlen` readable.
    pub(crate) unsafe fn EVP_PKEY_decapsulate(
        ctx: *mut crate::evp_leaf::EvpPkeyCtx,
        secret: *mut u8,
        secretlen: *mut usize,
        input: *const u8,
        inlen: usize,
    ) -> c_int;
}

const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int = EVP_PKEY_derive_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int =
    crate::evp::exchange::EVP_PKEY_derive_init;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut crate::evp_leaf::EvpPkey,
) -> c_int = EVP_PKEY_derive_set_peer;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut crate::evp_leaf::EvpPkey,
) -> c_int = crate::evp::exchange::EVP_PKEY_derive_set_peer;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx, *mut u8, *mut usize) -> c_int =
    EVP_PKEY_derive;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx, *mut u8, *mut usize) -> c_int =
    crate::evp::exchange::EVP_PKEY_derive;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int = EVP_PKEY_encrypt_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int =
    crate::evp::asymcipher::EVP_PKEY_encrypt_init;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
) -> c_int = EVP_PKEY_encrypt;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
) -> c_int = crate::evp::asymcipher::EVP_PKEY_encrypt;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int = EVP_PKEY_decrypt_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int =
    crate::evp::asymcipher::EVP_PKEY_decrypt_init;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
) -> c_int = EVP_PKEY_decrypt;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
) -> c_int = crate::evp::asymcipher::EVP_PKEY_decrypt;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int = EVP_PKEY_public_check;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int =
    crate::evp::pmeth_check::EVP_PKEY_public_check;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int =
    EVP_PKEY_param_check_quick;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int =
    crate::evp::pmeth_check::EVP_PKEY_param_check_quick;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int = EVP_PKEY_keygen_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int =
    crate::evp::pmeth_gn::EVP_PKEY_keygen_init;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut *mut crate::evp_leaf::EvpPkey,
) -> c_int = EVP_PKEY_keygen;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut *mut crate::evp_leaf::EvpPkey,
) -> c_int = crate::evp::pmeth_gn::EVP_PKEY_keygen;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int = EVP_PKEY_fromdata_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpPkeyCtx) -> c_int =
    crate::evp::pmeth_gn::EVP_PKEY_fromdata_init;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut *mut crate::evp_leaf::EvpPkey,
    c_int,
    *mut crate::evp_leaf::OsslParam,
) -> c_int = EVP_PKEY_fromdata;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut *mut crate::evp_leaf::EvpPkey,
    c_int,
    *mut crate::evp_leaf::OsslParam,
) -> c_int = crate::evp::pmeth_gn::EVP_PKEY_fromdata;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::OsslParam,
) -> c_int = EVP_PKEY_encapsulate_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::OsslParam,
) -> c_int = crate::evp::kem::EVP_PKEY_encapsulate_init;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut u8,
    *mut usize,
    *mut u8,
    *mut usize,
) -> c_int = EVP_PKEY_encapsulate;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut u8,
    *mut usize,
    *mut u8,
    *mut usize,
) -> c_int = crate::evp::kem::EVP_PKEY_encapsulate;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::OsslParam,
) -> c_int = EVP_PKEY_decapsulate_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *const crate::evp_leaf::OsslParam,
) -> c_int = crate::evp::kem::EVP_PKEY_decapsulate_init;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
) -> c_int = EVP_PKEY_decapsulate;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpPkeyCtx,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
) -> c_int = crate::evp::kem::EVP_PKEY_decapsulate;

// --- Exported one-shot digest ABI -------------------------------------------
//
// The TLS1.3 client derives a session's resume id as `SHA256(ticket)`. The
// authority computes that in `libcrypto` (the client's `NewSessionTicket`
// handler calls `EVP_Digest` over the ticket bytes), so the computation is routed
// through the exported one-shot entry point and the legacy `EVP_sha256()` method
// instead of a copy of the digest implementation compiled into the SSL tree. The
// legacy method is deliberate: it needs no provider activation, so the handshake
// does not acquire a new dependency on the default provider (`COMPUTE-ROUTING-PLAN.md`
// §6 B1). `EVP_sha256` itself is declared with the other exported digest
// factories above; the handle type `EvpMd` comes from `evp_leaf`.
unsafe extern "C" {
    /// `int EVP_Digest(const void *data, size_t count, unsigned char *md,
    ///                 unsigned int *size, const EVP_MD *type, ENGINE *impl)`
    ///
    /// # Safety
    /// `data` must be readable for `count` bytes; `md` must be writable for the
    /// digest's size; `size` must be NULL or writable; `type` must be NULL or a
    /// live `EVP_MD`; `impl` must be NULL.
    pub(crate) unsafe fn EVP_Digest(
        data: *const c_void,
        count: usize,
        md: *mut c_uchar,
        size: *mut c_uint,
        type_: *const crate::evp_leaf::EvpMd,
        impl_: *mut c_void,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *const c_void,
    usize,
    *mut c_uchar,
    *mut c_uint,
    *const crate::evp_leaf::EvpMd,
    *mut c_void,
) -> c_int = EVP_Digest;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const c_void,
    usize,
    *mut c_uchar,
    *mut c_uint,
    *const crate::evp_leaf::EvpMd,
    *mut c_void,
) -> c_int = crate::evp::digest::EVP_Digest;

// --- Exported KDF/MAC ABI ---------------------------------------------------
//
// The TLS 1.2 PRF and Finished/binder path can name these entry points through
// the declared ABI instead of the implementing `evp::kdf` / `evp::mac` modules.
// The handle types and `OsslParam` are leaf definitions, so the declarations do
// not recreate the `ssl -> evp` edge. No call site is repointed yet; declaring
// these only makes that routing possible. The `OSSL_PARAM_construct_*` helpers
// are leaf-clean (their signatures name only `core` types and `OsslParam`).
unsafe extern "C" {
    /// `EVP_KDF *EVP_KDF_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live library context; `algorithm` and `properties` must each be
    /// NULL or a NUL-terminated C string.
    pub(crate) unsafe fn EVP_KDF_fetch(
        ctx: *mut c_void,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut crate::evp_leaf::EvpKdf;

    /// `int EVP_KDF_derive(EVP_KDF_CTX *ctx, unsigned char *key, size_t keylen, const OSSL_PARAM params[])`
    ///
    /// # Safety
    /// `ctx` must be live; `key` must be writable for `keylen` bytes; `params` must satisfy the
    /// function's own NULL-or-valid array contract.
    pub(crate) unsafe fn EVP_KDF_derive(
        ctx: *mut crate::evp_leaf::EvpKdfCtx,
        key: *mut c_uchar,
        keylen: usize,
        params: *const crate::evp_leaf::OsslParam,
    ) -> c_int;

    /// `void EVP_KDF_free(EVP_KDF *kdf)`
    ///
    /// # Safety
    /// `kdf` must be NULL or a live handle whose ownership is released here.
    pub(crate) unsafe fn EVP_KDF_free(kdf: *mut crate::evp_leaf::EvpKdf);

    /// `EVP_KDF_CTX *EVP_KDF_CTX_new(EVP_KDF *kdf)`
    ///
    /// # Safety
    /// `kdf` must be a live handle.
    pub(crate) unsafe fn EVP_KDF_CTX_new(
        kdf: *mut crate::evp_leaf::EvpKdf,
    ) -> *mut crate::evp_leaf::EvpKdfCtx;

    /// `void EVP_KDF_CTX_free(EVP_KDF_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live context whose ownership is released here.
    pub(crate) unsafe fn EVP_KDF_CTX_free(ctx: *mut crate::evp_leaf::EvpKdfCtx);

    /// `EVP_MAC *EVP_MAC_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live library context; `algorithm` and `properties` must each be
    /// NULL or a NUL-terminated C string.
    pub(crate) unsafe fn EVP_MAC_fetch(
        ctx: *mut c_void,
        algorithm: *const c_char,
        properties: *const c_char,
    ) -> *mut crate::evp_leaf::EvpMac;

    /// `int EVP_MAC_init(EVP_MAC_CTX *ctx, const unsigned char *key, size_t keylen, const OSSL_PARAM params[])`
    ///
    /// # Safety
    /// `ctx` must be live; `key` must be readable for `keylen` bytes or NULL; `params` must
    /// satisfy the function's own NULL-or-valid array contract.
    pub(crate) unsafe fn EVP_MAC_init(
        ctx: *mut crate::evp_leaf::EvpMacCtx,
        key: *const c_uchar,
        keylen: usize,
        params: *const crate::evp_leaf::OsslParam,
    ) -> c_int;

    /// `int EVP_MAC_update(EVP_MAC_CTX *ctx, const unsigned char *in, size_t inl)`
    ///
    /// # Safety
    /// `ctx` must be live; `in` must be readable for `inl` bytes.
    pub(crate) unsafe fn EVP_MAC_update(
        ctx: *mut crate::evp_leaf::EvpMacCtx,
        in_: *const c_uchar,
        inl: usize,
    ) -> c_int;

    /// `int EVP_MAC_final(EVP_MAC_CTX *ctx, unsigned char *out, size_t *outl, size_t outsize)`
    ///
    /// # Safety
    /// `ctx` must be live; `out` must be writable for `outsize` bytes; `outl` must be writable.
    pub(crate) unsafe fn EVP_MAC_final(
        ctx: *mut crate::evp_leaf::EvpMacCtx,
        out: *mut c_uchar,
        outl: *mut usize,
        outsize: usize,
    ) -> c_int;

    /// `void EVP_MAC_free(EVP_MAC *mac)`
    ///
    /// # Safety
    /// `mac` must be NULL or a live handle whose ownership is released here.
    pub(crate) unsafe fn EVP_MAC_free(mac: *mut crate::evp_leaf::EvpMac);

    /// `EVP_MAC_CTX *EVP_MAC_CTX_new(EVP_MAC *mac)`
    ///
    /// # Safety
    /// `mac` must be a live handle.
    pub(crate) unsafe fn EVP_MAC_CTX_new(
        mac: *mut crate::evp_leaf::EvpMac,
    ) -> *mut crate::evp_leaf::EvpMacCtx;

    /// `void EVP_MAC_CTX_free(EVP_MAC_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live context whose ownership is released here.
    pub(crate) unsafe fn EVP_MAC_CTX_free(ctx: *mut crate::evp_leaf::EvpMacCtx);

    /// `OSSL_PARAM OSSL_PARAM_construct_end(void)`
    ///
    /// # Safety
    /// No caller precondition: the function returns the all-zero terminator by
    /// value and owns or borrows nothing.
    pub(crate) unsafe fn OSSL_PARAM_construct_end() -> crate::evp_leaf::OsslParam;

    /// `OSSL_PARAM OSSL_PARAM_construct_utf8_string(const char *key, char *buf, size_t bsize)`
    ///
    /// # Safety
    /// `key` must be NULL or NUL-terminated; `buf` NULL or valid for `bsize` bytes.
    pub(crate) unsafe fn OSSL_PARAM_construct_utf8_string(
        key: *const c_char,
        buf: *mut c_char,
        bsize: usize,
    ) -> crate::evp_leaf::OsslParam;

    /// `OSSL_PARAM OSSL_PARAM_construct_octet_string(const char *key, void *buf, size_t bsize)`
    ///
    /// # Safety
    /// `key` must be NULL or NUL-terminated; `buf` NULL or valid for `bsize` bytes.
    pub(crate) unsafe fn OSSL_PARAM_construct_octet_string(
        key: *const c_char,
        buf: *mut c_void,
        bsize: usize,
    ) -> crate::evp_leaf::OsslParam;

    /// `OSSL_PARAM OSSL_PARAM_construct_size_t(const char *key, size_t *buf)`
    ///
    /// # Safety
    /// `key` must be NULL or NUL-terminated; `buf` NULL or writable for a `size_t`.
    pub(crate) unsafe fn OSSL_PARAM_construct_size_t(
        key: *const c_char,
        buf: *mut usize,
    ) -> crate::evp_leaf::OsslParam;

    /// `OSSL_PARAM OSSL_PARAM_construct_uint(const char *key, unsigned int *buf)`
    ///
    /// # Safety
    /// `key` must be NULL or NUL-terminated; `buf` NULL or writable for an `unsigned int`.
    pub(crate) unsafe fn OSSL_PARAM_construct_uint(
        key: *const c_char,
        buf: *mut c_uint,
    ) -> crate::evp_leaf::OsslParam;

    /// `void OSSL_PARAM_free(OSSL_PARAM *params)`
    ///
    /// # Safety
    /// `params` must be NULL or an array whose terminator has `data_type == 0`, or one
    /// returned by `OSSL_PARAM_dup`; its ownership is released here.
    pub(crate) unsafe fn OSSL_PARAM_free(params: *mut crate::evp_leaf::OsslParam);
}

const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpKdf = EVP_KDF_fetch;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpKdf = crate::evp::kdf::EVP_KDF_fetch;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpKdfCtx,
    *mut c_uchar,
    usize,
    *const crate::evp_leaf::OsslParam,
) -> c_int = EVP_KDF_derive;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpKdfCtx,
    *mut c_uchar,
    usize,
    *const crate::evp_leaf::OsslParam,
) -> c_int = crate::evp::kdf::EVP_KDF_derive;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpKdf) = EVP_KDF_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpKdf) = crate::evp::kdf::EVP_KDF_free;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpKdf) -> *mut crate::evp_leaf::EvpKdfCtx =
    EVP_KDF_CTX_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpKdf) -> *mut crate::evp_leaf::EvpKdfCtx =
    crate::evp::kdf::EVP_KDF_CTX_new;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpKdfCtx) = EVP_KDF_CTX_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpKdfCtx) = crate::evp::kdf::EVP_KDF_CTX_free;
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpMac = EVP_MAC_fetch;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
) -> *mut crate::evp_leaf::EvpMac = crate::evp::mac::EVP_MAC_fetch;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMacCtx,
    *const c_uchar,
    usize,
    *const crate::evp_leaf::OsslParam,
) -> c_int = EVP_MAC_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMacCtx,
    *const c_uchar,
    usize,
    *const crate::evp_leaf::OsslParam,
) -> c_int = crate::evp::mac::EVP_MAC_init;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMacCtx, *const c_uchar, usize) -> c_int =
    EVP_MAC_update;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMacCtx, *const c_uchar, usize) -> c_int =
    crate::evp::mac::EVP_MAC_update;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMacCtx,
    *mut c_uchar,
    *mut usize,
    usize,
) -> c_int = EVP_MAC_final;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::EvpMacCtx,
    *mut c_uchar,
    *mut usize,
    usize,
) -> c_int = crate::evp::mac::EVP_MAC_final;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMac) = EVP_MAC_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMac) = crate::evp::mac::EVP_MAC_free;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMac) -> *mut crate::evp_leaf::EvpMacCtx =
    EVP_MAC_CTX_new;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMac) -> *mut crate::evp_leaf::EvpMacCtx =
    crate::evp::mac::EVP_MAC_CTX_new;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMacCtx) = EVP_MAC_CTX_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::EvpMacCtx) = crate::evp::mac::EVP_MAC_CTX_free;
const _: unsafe extern "C" fn() -> crate::evp_leaf::OsslParam = OSSL_PARAM_construct_end;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn() -> crate::evp_leaf::OsslParam =
    crate::params::OSSL_PARAM_construct_end;
const _: unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> crate::evp_leaf::OsslParam =
    OSSL_PARAM_construct_utf8_string;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> crate::evp_leaf::OsslParam =
    crate::params::OSSL_PARAM_construct_utf8_string;
const _: unsafe extern "C" fn(*const c_char, *mut c_void, usize) -> crate::evp_leaf::OsslParam =
    OSSL_PARAM_construct_octet_string;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char, *mut c_void, usize) -> crate::evp_leaf::OsslParam =
    crate::params::OSSL_PARAM_construct_octet_string;
const _: unsafe extern "C" fn(*const c_char, *mut usize) -> crate::evp_leaf::OsslParam =
    OSSL_PARAM_construct_size_t;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char, *mut usize) -> crate::evp_leaf::OsslParam =
    crate::params::OSSL_PARAM_construct_size_t;
const _: unsafe extern "C" fn(*const c_char, *mut c_uint) -> crate::evp_leaf::OsslParam =
    OSSL_PARAM_construct_uint;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const c_char, *mut c_uint) -> crate::evp_leaf::OsslParam =
    crate::params::OSSL_PARAM_construct_uint;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OsslParam) = OSSL_PARAM_free;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::OsslParam) =
    crate::params::dup::OSSL_PARAM_free;

// --- Exported SRP verifier ABI ---------------------------------------------
//
// The SSL SRP credential surface (`ssl/tls_srp.c`) creates the server verifier
// through `SRP_create_verifier_BN_ex` (`crypto/srp/srp_vfy.c`). Naming the
// declared ABI instead of `crate::srp::srp_vfy` removes the `ssl -> srp` edge to
// the implementing module, so the SSL artifact can resolve the entry point from
// libcrypto rather than compiling its own copy. `BigNum` is the leaf handle in
// `evp_leaf`; the definition names the `crate::bn::bignum::BigNum` re-export of
// the same type, so the coercion below proves the declaration matches.
unsafe extern "C" {
    /// `int SRP_create_verifier_BN_ex(const char *user, const char *pass, BIGNUM **salt,
    /// BIGNUM **verifier, const BIGNUM *N, const BIGNUM *g, OSSL_LIB_CTX *libctx,
    /// const char *propq)`
    ///
    /// # Safety
    /// `user` and `pass` must be NULL or NUL-terminated; `salt` and `verifier` writable
    /// slots; `N` and `g` NULL or live `BIGNUM`s; `libctx` NULL or live; `propq` NULL or
    /// NUL-terminated.
    #[allow(improper_ctypes)]
    pub(crate) unsafe fn SRP_create_verifier_BN_ex(
        user: *const c_char,
        pass: *const c_char,
        salt: *mut *mut crate::evp_leaf::BigNum,
        verifier: *mut *mut crate::evp_leaf::BigNum,
        n: *const crate::evp_leaf::BigNum,
        g: *const crate::evp_leaf::BigNum,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    *mut *mut crate::evp_leaf::BigNum,
    *mut *mut crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *mut c_void,
    *const c_char,
) -> c_int = SRP_create_verifier_BN_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    *mut *mut crate::evp_leaf::BigNum,
    *mut *mut crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *const crate::evp_leaf::BigNum,
    *mut c_void,
    *const c_char,
) -> c_int = crate::srp::srp_vfy::SRP_create_verifier_BN_ex;

// --- Exported RAND ABI ------------------------------------------------------
//
// The TLS handshake draws its random values (`server_random`, session ids,
// tickets, SRP credentials) through the exported `RAND_bytes` /
// `RAND_priv_bytes_ex` entry points. Naming the declared ABI instead of
// `crate::rand::rand_lib` removes the `ssl -> rand` edge to the implementing
// module, so the SSL artifact resolves the entry point from libcrypto rather
// than compiling its own copy. The coercions below prove each declaration
// agrees with the module's `#[no_mangle]` definition in the configurations that
// compile it; as for the other definition-side checks they are gated out of the
// SSL artifact build.
unsafe extern "C" {
    /// `int RAND_bytes(unsigned char *buf, int num)`
    ///
    /// # Safety
    /// `buf` must be NULL or writable for `num` bytes.
    pub(crate) unsafe fn RAND_bytes(buf: *mut c_uchar, num: c_int) -> c_int;

    /// `int RAND_priv_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num,
    /// unsigned int strength)`
    ///
    /// # Safety
    /// `ctx` NULL or live; `buf` NULL or writable for `num` bytes.
    pub(crate) unsafe fn RAND_priv_bytes_ex(
        ctx: *mut c_void,
        buf: *mut c_uchar,
        num: usize,
        strength: c_uint,
    ) -> c_int;
}

const _: unsafe extern "C" fn(*mut c_uchar, c_int) -> c_int = RAND_bytes;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_uchar, c_int) -> c_int = crate::rand::rand_lib::RAND_bytes;

const _: unsafe extern "C" fn(*mut c_void, *mut c_uchar, usize, c_uint) -> c_int =
    RAND_priv_bytes_ex;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, *mut c_uchar, usize, c_uint) -> c_int =
    crate::rand::rand_lib::RAND_priv_bytes_ex;

// --- Exported OSSL_LIB_CTX accessor ABI ------------------------------------
//
// `ssl_ciph` reads the compression-method slot and `ssl_mcnf` reads/configures
// the thread-default library context through these exported entry points. Each
// takes and returns the opaque `OSSL_LIB_CTX *` as `void *`, so the declaration
// names no gated type and the entry points move no state. The declaration- and
// definition-side coercions prove the signatures agree; as for the other
// definition-side checks they are gated out of the SSL artifact build, where the
// `context` module that defines them is not compiled.
unsafe extern "C" {
    /// `void *OSSL_LIB_CTX_get_data(OSSL_LIB_CTX *ctx, int index)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live `OSSL_LIB_CTX`; `index` selects the slot.
    pub(crate) unsafe fn OSSL_LIB_CTX_get_data(ctx: *mut c_void, index: c_int) -> *mut c_void;

    /// `void *OSSL_LIB_CTX_set0_default(OSSL_LIB_CTX *libctx)`
    ///
    /// # Safety
    /// `libctx` must be NULL or a live `OSSL_LIB_CTX`; the previous default is returned.
    pub(crate) unsafe fn OSSL_LIB_CTX_set0_default(libctx: *mut c_void) -> *mut c_void;

    /// `int OSSL_LIB_CTX_get_conf_diagnostics(OSSL_LIB_CTX *ctx)`
    ///
    /// # Safety
    /// `ctx` must be NULL or a live `OSSL_LIB_CTX`.
    pub(crate) unsafe fn OSSL_LIB_CTX_get_conf_diagnostics(ctx: *mut c_void) -> c_int;
}

const _: unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void = OSSL_LIB_CTX_get_data;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void =
    crate::context::OSSL_LIB_CTX_get_data;

const _: unsafe extern "C" fn(*mut c_void) -> *mut c_void = OSSL_LIB_CTX_set0_default;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void) -> *mut c_void =
    crate::context::OSSL_LIB_CTX_set0_default;

const _: unsafe extern "C" fn(*mut c_void) -> c_int = OSSL_LIB_CTX_get_conf_diagnostics;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut c_void) -> c_int =
    crate::context::OSSL_LIB_CTX_get_conf_diagnostics;

// --- Exported EC group-accessor ABI ----------------------------------------
//
// `EC_KEY_get0_group` reads the group field of the key it is handed and
// `EC_GROUP_get_curve_name` reads the curve NID of the group it is handed. Both
// operate solely on their argument and touch no process or thread global, so
// naming the exports here moves no state. Their concrete pointee types
// (`crate::ec::EcKey`, `crate::ec::EcGroup`) live in the gated `ec` tree and are
// not FFI-safe (`EcGroup` reaches the non-`repr(C)` `MontCtx`), so the
// declarations name the opaque `EcKeyHandle`/`EcGroupHandle` from `evp_leaf`,
// whose zero-sized pointee is FFI-safe. The exported definitions in `ec_abi`
// name the same handles and cast to the concrete types only inside the boundary;
// the definition-side coercions below, gated out of the SSL artifact, prove each
// definition matches.
unsafe extern "C" {
    /// `const EC_GROUP *EC_KEY_get0_group(const EC_KEY *key)`
    ///
    /// # Safety
    /// `key` must be NULL or a live `EC_KEY`; a non-NULL result is the group that
    /// key owns and remains live with it.
    pub(crate) unsafe fn EC_KEY_get0_group(
        key: *const crate::evp_leaf::EcKeyHandle,
    ) -> *const crate::evp_leaf::EcGroupHandle;

    /// `int EC_GROUP_get_curve_name(const EC_GROUP *group)`
    ///
    /// # Safety
    /// `group` must be NULL or a live `EC_GROUP`; a NULL group yields `NID_undef`.
    pub(crate) unsafe fn EC_GROUP_get_curve_name(
        group: *const crate::evp_leaf::EcGroupHandle,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EcKeyHandle,
) -> *const crate::evp_leaf::EcGroupHandle = EC_KEY_get0_group;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::EcKeyHandle,
) -> *const crate::evp_leaf::EcGroupHandle = crate::ec_abi::EC_KEY_get0_group;
const _: unsafe extern "C" fn(*const crate::evp_leaf::EcGroupHandle) -> c_int =
    EC_GROUP_get_curve_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::EcGroupHandle) -> c_int =
    crate::ec_abi::EC_GROUP_get_curve_name;

// --- Exported ENGINE lifecycle ABI -----------------------------------------
//
// `ENGINE_init`/`ENGINE_finish` adjust the functional-reference count of the
// engine passed in and `ENGINE_get_ssl_client_cert_function` reads one callback
// field of it. All three operate solely on their argument, so they move no
// process or thread state. `Engine` and the callback type are the `evp_leaf`
// layout handles, so the signatures name only leaf types.
unsafe extern "C" {
    /// `int ENGINE_init(ENGINE *e)`
    ///
    /// # Safety
    /// `e` must be NULL or point to a live `ENGINE`; a functional reference is taken here.
    pub(crate) unsafe fn ENGINE_init(e: *mut crate::evp_leaf::Engine) -> c_int;

    /// `int ENGINE_finish(ENGINE *e)`
    ///
    /// # Safety
    /// `e` must be NULL or point to a live `ENGINE`; one functional reference is released here.
    pub(crate) unsafe fn ENGINE_finish(e: *mut crate::evp_leaf::Engine) -> c_int;

    /// `ENGINE_SSL_CLIENT_CERT_PTR ENGINE_get_ssl_client_cert_function(const ENGINE *e)`
    ///
    /// # Safety
    /// `e` must be a non-NULL pointer to a live `ENGINE`.
    pub(crate) unsafe fn ENGINE_get_ssl_client_cert_function(
        e: *const crate::evp_leaf::Engine,
    ) -> Option<crate::evp_leaf::EngineSslClientCertPtr>;
}

const _: unsafe extern "C" fn(*mut crate::evp_leaf::Engine) -> c_int = ENGINE_init;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Engine) -> c_int =
    crate::engine::eng_init::ENGINE_init;
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Engine) -> c_int = ENGINE_finish;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Engine) -> c_int =
    crate::engine::eng_init::ENGINE_finish;
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::Engine,
) -> Option<crate::evp_leaf::EngineSslClientCertPtr> = ENGINE_get_ssl_client_cert_function;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *const crate::evp_leaf::Engine,
) -> Option<crate::evp_leaf::EngineSslClientCertPtr> =
    crate::engine::eng_pkey::ENGINE_get_ssl_client_cert_function;

// --- Exported BIO printf ABI -------------------------------------------------
//
// `BIO_printf` is the C-variadic formatter the session and trace printers call.
// It writes through the BIO it is handed and touches no process or thread global,
// so naming the export here moves no state. `Bio` is the shared `evp_leaf`
// handle, so the signature names only a leaf type. The definition is in
// `bio_variadic.c`; the definition-side coercion below, gated out of the SSL
// artifact, proves the declaration matches the in-crate `extern "C"` item.
unsafe extern "C" {
    /// `int BIO_printf(BIO *bio, const char *format, ...)`
    ///
    /// # Safety
    /// `bio` must be NULL or a live BIO; `format` must be a valid NUL-terminated
    /// format string whose conversions match the variadic arguments.
    pub(crate) unsafe fn BIO_printf(
        bio: *mut crate::evp_leaf::Bio,
        format: *const c_char,
        ...
    ) -> c_int;
}

const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const c_char, ...) -> c_int = BIO_printf;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*mut crate::evp_leaf::Bio, *const c_char, ...) -> c_int =
    crate::runtime::bio::print::BIO_printf;

// --- Exported BIO poll-descriptor ABI ---------------------------------------
//
// `BIO_get_rpoll_descriptor`/`BIO_get_wpoll_descriptor` ask the BIO's method for
// the descriptor QUIC polls on. Both operate solely on the BIO and the descriptor
// slot handed in. `Bio` and `BioPollDescriptor` are the shared `evp_leaf` handles.
unsafe extern "C" {
    /// `int BIO_get_rpoll_descriptor(BIO *b, BIO_POLL_DESCRIPTOR *desc)`
    ///
    /// # Safety
    /// `bio` must be NULL or live; `desc` NULL or writable for one
    /// `BIO_POLL_DESCRIPTOR`.
    pub(crate) unsafe fn BIO_get_rpoll_descriptor(
        bio: *mut crate::evp_leaf::Bio,
        desc: *mut crate::evp_leaf::BioPollDescriptor,
    ) -> c_int;

    /// `int BIO_get_wpoll_descriptor(BIO *b, BIO_POLL_DESCRIPTOR *desc)`
    ///
    /// # Safety
    /// `bio` must be NULL or live; `desc` NULL or writable for one
    /// `BIO_POLL_DESCRIPTOR`.
    pub(crate) unsafe fn BIO_get_wpoll_descriptor(
        bio: *mut crate::evp_leaf::Bio,
        desc: *mut crate::evp_leaf::BioPollDescriptor,
    ) -> c_int;
}

const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut crate::evp_leaf::BioPollDescriptor,
) -> c_int = BIO_get_rpoll_descriptor;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut crate::evp_leaf::BioPollDescriptor,
) -> c_int = crate::runtime::bio::iolib::BIO_get_rpoll_descriptor;
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut crate::evp_leaf::BioPollDescriptor,
) -> c_int = BIO_get_wpoll_descriptor;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(
    *mut crate::evp_leaf::Bio,
    *mut crate::evp_leaf::BioPollDescriptor,
) -> c_int = crate::runtime::bio::iolib::BIO_get_wpoll_descriptor;

// --- Exported COMP accessor ABI ---------------------------------------------
//
// `COMP_get_type`/`COMP_get_name` read a field of the method they are handed and
// touch no global. `CompMethod` is the shared `evp_leaf` handle, so the signatures
// name only a leaf type.
unsafe extern "C" {
    /// `int COMP_get_type(const COMP_METHOD *meth)`
    ///
    /// # Safety
    /// `meth` must be NULL or point to a live `COMP_METHOD`.
    pub(crate) unsafe fn COMP_get_type(meth: *const crate::evp_leaf::CompMethod) -> c_int;

    /// `const char *COMP_get_name(const COMP_METHOD *meth)`
    ///
    /// # Safety
    /// `meth` must be NULL or point to a live `COMP_METHOD`; the result is the
    /// method's own name and remains live while the method does.
    pub(crate) unsafe fn COMP_get_name(meth: *const crate::evp_leaf::CompMethod) -> *const c_char;
}

const _: unsafe extern "C" fn(*const crate::evp_leaf::CompMethod) -> c_int = COMP_get_type;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::CompMethod) -> c_int =
    crate::runtime::bio::comp::COMP_get_type;
const _: unsafe extern "C" fn(*const crate::evp_leaf::CompMethod) -> *const c_char = COMP_get_name;
#[cfg(not(ossl_rs_artifact_ssl))]
const _: unsafe extern "C" fn(*const crate::evp_leaf::CompMethod) -> *const c_char =
    crate::runtime::bio::comp::COMP_get_name;

#[cfg(test)]
mod tests {
    //! Parity checks for the OSSL_PARAM terminator routed through this boundary.
    //!
    //! In the default monolithic build this test is **tautological**: the declared
    //! ABI and `crate::params` resolve to the same item, so it compares a value to
    //! itself. It exists for the split configuration, where the SSL artifact names
    //! only this declaration and libcrypto provides the definition; there it is a
    //! value-level witness that both sides build the authority's all-zero
    //! `OSSL_PARAM_END`.

    use super::OSSL_PARAM_construct_end;

    use super::{COMP_get_name, COMP_get_type};

    #[test]
    fn comp_accessors_treat_null_as_nid_undef() {
        // Tautological in the monolithic build: `crypto_abi::COMP_get_type` and
        // `runtime::bio::comp::COMP_get_type` are the same item. It is a
        // value-level witness for the split configuration, where libssl names
        // only this declaration and libcrypto provides the definition, and it
        // pins the NULL contract the declaration advertises.
        // SAFETY: the NULL argument is the documented null case for both entry
        // points; neither dereferences it.
        assert_eq!(unsafe { COMP_get_type(core::ptr::null()) }, 0);
        // SAFETY: same documented null case; `COMP_get_name` returns NULL for it.
        assert!(unsafe { COMP_get_name(core::ptr::null()) }.is_null());
    }

    #[test]
    fn ossl_param_construct_end_is_the_all_zero_terminator() {
        // SAFETY: `OSSL_PARAM_construct_end` only writes a terminator descriptor.
        let p = unsafe { OSSL_PARAM_construct_end() };
        assert!(p.key.is_null());
        assert_eq!(p.data_type, 0);
        assert!(p.data.is_null());
        assert_eq!(p.data_size, 0);
        assert_eq!(p.return_size, 0);
    }
}
