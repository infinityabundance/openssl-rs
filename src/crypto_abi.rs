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
//! The test-only allocator-injection harness (`ssl::adv_alloc`), the
//! `free_probe` instrument, and the allocator-installation entry points used
//! only by tests stay on the memory module: none is part of the shipped
//! artifact's ABI, and the derivation keeps counting them.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_ulong, c_void};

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
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_malloc;
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void = CRYPTO_zalloc;
const _: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_zalloc;
const _: unsafe extern "C" fn(usize, usize, *const c_char, c_int) -> *mut c_void = CRYPTO_calloc;
const _: unsafe extern "C" fn(usize, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_calloc;
const _: unsafe extern "C" fn(usize, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_malloc_array;
const _: unsafe extern "C" fn(usize, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_malloc_array;
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_realloc;
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_realloc;
const _: unsafe extern "C" fn(*mut c_void, usize, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_clear_realloc;
const _: unsafe extern "C" fn(*mut c_void, usize, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_clear_realloc;
const _: unsafe extern "C" fn(*mut c_void, usize, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_realloc_array;
const _: unsafe extern "C" fn(*mut c_void, usize, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_realloc_array;
const _: unsafe extern "C" fn(*mut c_void, *const c_char, c_int) = CRYPTO_free;
const _: unsafe extern "C" fn(*mut c_void, *const c_char, c_int) = crate::runtime::mem::CRYPTO_free;
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) = CRYPTO_clear_free;
const _: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) =
    crate::runtime::mem::CRYPTO_clear_free;
const _: unsafe extern "C" fn(*const c_void, usize, *const c_char, c_int) -> *mut c_void =
    CRYPTO_memdup;
const _: unsafe extern "C" fn(*const c_void, usize, *const c_char, c_int) -> *mut c_void =
    crate::runtime::mem::CRYPTO_memdup;
const _: unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> *mut c_char = CRYPTO_strdup;
const _: unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> *mut c_char =
    crate::runtime::mem::CRYPTO_strdup;
const _: unsafe extern "C" fn(*const c_char, usize, *const c_char, c_int) -> *mut c_char =
    CRYPTO_strndup;
const _: unsafe extern "C" fn(*const c_char, usize, *const c_char, c_int) -> *mut c_char =
    crate::runtime::mem::CRYPTO_strndup;
const _: unsafe extern "C" fn(*const c_void, *const c_void, usize) -> c_int = CRYPTO_memcmp;
const _: unsafe extern "C" fn(*const c_void, *const c_void, usize) -> c_int =
    crate::runtime::mem::CRYPTO_memcmp;
const _: unsafe extern "C" fn(*mut c_void, usize) = OPENSSL_cleanse;
const _: unsafe extern "C" fn(*mut c_void, usize) = crate::runtime::mem::OPENSSL_cleanse;

// The same agreement for the exported error ABI: each declaration above is
// coerced, alongside its `#[no_mangle]` definition in the error module, to
// one explicit `extern "C" fn` type, so a drift in arity, argument type, return
// type or calling convention is a compile error. What is not covered is the
// same as for the memory block: C symbol versioning and visibility, an external
// implementation, and C widths beyond `c_int`/`c_ulong` on this target.
const _: extern "C" fn() = ERR_clear_error;
const _: extern "C" fn() = crate::runtime::err::ERR_clear_error;
const _: extern "C" fn() -> c_ulong = ERR_get_error;
const _: extern "C" fn() -> c_ulong = crate::runtime::err::ERR_get_error;
const _: extern "C" fn() -> c_ulong = ERR_peek_error;
const _: extern "C" fn() -> c_ulong = crate::runtime::err::ERR_peek_error;
const _: extern "C" fn() = ERR_new;
const _: extern "C" fn() = crate::runtime::err::ERR_new;
const _: unsafe extern "C" fn(*const c_char, c_int, *const c_char) = ERR_set_debug;
const _: unsafe extern "C" fn(*const c_char, c_int, *const c_char) =
    crate::runtime::err::ERR_set_debug;
const _: extern "C" fn() -> c_int = ERR_set_mark;
const _: extern "C" fn() -> c_int = crate::runtime::err::ERR_set_mark;
const _: extern "C" fn() -> c_int = ERR_pop_to_mark;
const _: extern "C" fn() -> c_int = crate::runtime::err::ERR_pop_to_mark;
const _: extern "C" fn() -> c_int = ERR_clear_last_mark;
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
const _: extern "C" fn(c_int) -> *const c_char = crate::runtime::obj::OBJ_nid2sn;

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
