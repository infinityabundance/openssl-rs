//! The crypto artifact's exported memory ABI, as the SSL artifact consumes it.
//!
//! `src/ssl/` allocates, duplicates and cleanses through the C functions
//! `libcrypto` exports (`CRYPTO_malloc`, `CRYPTO_free`, `OPENSSL_cleanse`, …).
//! In the monolithic default build those symbols are defined by the memory
//! module in `runtime`; the declarations here are the same symbols seen from
//! the consumer side. Keeping the reference at the declared ABI rather than at
//! the implementing Rust module is what lets a separate crypto artifact provide
//! them: the SSL artifact then links the definitions instead of naming the
//! module that owns them.
//!
//! The declarations add no implementation and no exported symbol. Their calling
//! convention, argument order and `file`/`line` seam are the definitions' own;
//! `forensics/rt-split/SPLIT-OWNER-DEPS.tsv` records the edges they replace.
//!
//! The test-only allocator-injection harness (`ssl::adv_alloc`) and the
//! test-only `free_probe` instrument stay on the memory module: neither is part
//! of the shipped artifact's ABI, and the derivation keeps counting them.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void};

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

    /// `void OPENSSL_cleanse(void *ptr, size_t len)`
    ///
    /// # Safety
    /// `ptr` must be NULL or writable for `len` bytes.
    pub(crate) fn OPENSSL_cleanse(ptr: *mut c_void, len: usize);
}
