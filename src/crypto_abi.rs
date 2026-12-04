//! The crypto artifact's exported memory ABI, as its consumers see it.
//!
//! Both the SSL tree (`src/ssl/`) and the crypto tree allocate, duplicate and
//! cleanse through the C functions `libcrypto` exports (`CRYPTO_malloc`,
//! `CRYPTO_free`, `OPENSSL_cleanse`, …). In the monolithic default build those
//! symbols are defined by the memory module in `runtime`; the declarations here
//! are the same symbols seen from the consumer side. Keeping the reference at
//! the declared ABI rather than at the implementing Rust module is what lets a
//! separate crypto artifact provide them: a consumer then links the definitions
//! instead of naming the module that owns them.
//!
//! The declarations add no implementation and no exported symbol. Their calling
//! convention, argument order and `file`/`line` seam are the definitions' own;
//! `forensics/rt-split/SPLIT-OWNER-DEPS.tsv` records the edges they replace.
//!
//! The test-only allocator-injection harness (`ssl::adv_alloc`), the
//! `free_probe` instrument, and the allocator-installation entry points used
//! only by tests stay on the memory module: none is part of the shipped
//! artifact's ABI, and the derivation keeps counting them.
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
}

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
