//! Shared ownership for a crate-allocator byte block.
//!
//! This is the one owner for the `B-R1a`/`B-R1b`/`B-R3` duplicate groups: an
//! allocator-seam block whose release is the authority's plain
//! `CRYPTO_free(ptr, file, line)`, its cleansing `CRYPTO_clear_free(ptr, num,
//! file, line)`, or its secure-heap `CRYPTO_secure_clear_free(ptr, num, file,
//! line)`.
//!
//! The block stays a raw allocation through the crate's allocator seam: a Rust
//! `Box`/`Vec` would hide both the allocation and its release from a
//! caller-installed `CRYPTO_set_mem_functions` hook. Only *ownership* is this
//! type. The constructors allocate or adopt the block and `Drop` performs its
//! single release, at the exact authority coordinates the caller supplies.
//!
//! The release representation is private: safe callers cannot construct a
//! cleansing release with a length larger than the block they allocated. The
//! safe allocating constructors always set `num` to the allocation length; the
//! only constructor that accepts a distinct `num` is `unsafe` and carries the
//! `num <= len` obligation.
//!
//! A NULL pointer is a valid, empty buffer: the adoption constructors answer
//! `None` for it, and `Drop` accepts a NULL block, matching the authority's own
//! no-op `free(NULL)`.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_uchar, c_void};

// The allocator and secure-heap entry points are reached through the exported
// ABI declarations, not the implementing `runtime` modules: in the monolithic
// build they are the same `#[no_mangle]` functions, and in a split build the
// SSL artifact resolves them from the crypto artifact that owns them.
use crate::crypto_abi::{
    CRYPTO_clear_free, CRYPTO_free, CRYPTO_malloc, CRYPTO_malloc_array, CRYPTO_memdup,
    CRYPTO_secure_clear_free, CRYPTO_secure_malloc, CRYPTO_secure_zalloc, CRYPTO_strdup,
    CRYPTO_strndup, CRYPTO_zalloc,
};
use crate::mem_coords::SeamFile;

/// An owned block allocated through the crate's `CRYPTO_*` allocator seam.
pub(crate) struct OwnedBuf {
    ptr: *mut c_uchar,
    release: Release,
}

/// How the authority releases a buffer [`OwnedBuf`] owns.
///
/// Private to this module so safe code cannot manufacture a cleansing release
/// whose `num` exceeds the allocated extent.
enum Release {
    /// The authority's plain `CRYPTO_free(ptr, file, line)`.
    Plain { file: SeamFile, line: c_int },
    /// The authority's cleansing `CRYPTO_clear_free(ptr, num, file, line)`, which
    /// zeroes `num` bytes before releasing the block.
    Cleansed {
        num: usize,
        file: SeamFile,
        line: c_int,
    },
    /// The authority's conditional release: cleansing over `num` bytes when `clear`, plain
    /// `CRYPTO_free` otherwise. `num` is fixed at construction and at most the allocated
    /// extent; only the release mode may be changed afterwards through `set_clear`, so the
    /// cleansing write can never exceed the block.
    Conditional {
        num: usize,
        clear: bool,
        file: SeamFile,
        line: c_int,
    },
    /// The authority's secure-heap cleansing
    /// `CRYPTO_secure_clear_free(ptr, num, file, line)`, which zeroes the whole
    /// usable allocation and releases it through the secure allocator.
    SecureCleansed {
        num: usize,
        file: SeamFile,
        line: c_int,
    },
}

/// Test-only observation of the conditional release arm. Thread-local so a concurrent test in
/// another module cannot perturb the value and vice versa.
#[cfg(test)]
mod conditional_probe {
    use core::cell::Cell;

    thread_local! {
        pub(super) static LAST: Cell<Option<(bool, usize)>> = const { Cell::new(None) };
    }
}

/// Test-only observation of the release arm `Drop` selected, for the OB-1 model
/// correspondence tests. Thread-local so concurrent tests cannot perturb each other.
#[cfg(test)]
mod drop_probe {
    use core::cell::Cell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Call {
        Plain,
        Cleansed { num: usize },
        SecureCleansed { num: usize },
    }

    thread_local! {
        pub(super) static LAST: Cell<Option<Call>> = const { Cell::new(None) };
    }
}

impl OwnedBuf {
    /// `CRYPTO_malloc(len, file, line)` for a plainly released block, or `None`
    /// when the allocator answers NULL.
    pub(crate) fn new(len: usize, file: SeamFile, line: c_int) -> Option<Self> {
        Self::alloc_plain(len, file, line, file, line)
    }

    /// `CRYPTO_malloc(len, alloc_file, alloc_line)` for a plainly released block
    /// whose `Drop` records `release_file`/`release_line`, or `None` when the
    /// allocator answers NULL.
    ///
    /// The two coordinate pairs stay separate so a caller-installed
    /// `CRYPTO_set_mem_functions` hook observes each at the authority's own site.
    pub(crate) fn new_plain_released(
        len: usize,
        alloc_file: SeamFile,
        alloc_line: c_int,
        release_file: SeamFile,
        release_line: c_int,
    ) -> Option<Self> {
        Self::alloc_plain(len, alloc_file, alloc_line, release_file, release_line)
    }

    /// `CRYPTO_zalloc(len, file, line)` for a plainly released block, or `None`
    /// when the allocator answers NULL.
    pub(crate) fn new_zeroed(len: usize, file: SeamFile, line: c_int) -> Option<Self> {
        Self::new_zeroed_released(len, file, line, file, line)
    }

    /// `CRYPTO_zalloc(len, alloc_file, alloc_line)` for a plainly released block
    /// whose `Drop` records `release_file`/`release_line`, or `None` when the
    /// allocator answers NULL.
    ///
    /// The two coordinate pairs stay separate so a caller-installed
    /// `CRYPTO_set_mem_functions` hook observes each at the authority's own site.
    pub(crate) fn new_zeroed_released(
        len: usize,
        alloc_file: SeamFile,
        alloc_line: c_int,
        release_file: SeamFile,
        release_line: c_int,
    ) -> Option<Self> {
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_zalloc(len, alloc_file.as_ptr(), alloc_line)
        }
        .cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Plain {
                file: release_file,
                line: release_line,
            },
        })
    }

    /// `CRYPTO_malloc_array(count, size, file, line)` -- `count * size` bytes -- for a
    /// plainly released block, or `None` when the product overflows or the
    /// allocator answers NULL.
    ///
    /// # Safety
    ///
    /// `count * size` is the extent the caller intends to use, and the caller's
    /// subsequent accesses stay within the checked product. An overflowing product
    /// is refused with `None` rather than allocated, so a caller must not treat
    /// `None` as a zero-length success.
    // The `new_array` construction is exercised by this module's tests; no production caller
    // remains after the `x509spki` extent fix moved that site to the safe `new`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) unsafe fn new_array(
        count: usize,
        size: usize,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        // `CRYPTO_malloc_array` applies the authority's checked `ossl_size_mul`: an
        // unrepresentable product raises `CRYPTO_R_INTEGER_OVERFLOW` and answers NULL,
        // so no unchecked product is ever used as an allocation size.
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_malloc_array(count, size, file.as_ptr(), line)
        }
        .cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Plain { file, line },
        })
    }

    /// `CRYPTO_memdup(src, len, file, line)` for a plainly released copy at the same
    /// coordinates, or `None` when the source is NULL or the allocator answers NULL.
    ///
    /// # Safety
    ///
    /// `src` is NULL or readable for `len` bytes.
    pub(crate) unsafe fn new_memdup(
        src: *const c_uchar,
        len: usize,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        // SAFETY: `src` is NULL or readable for `len` bytes per this function's
        // contract.
        let raw = unsafe { CRYPTO_memdup(src.cast::<c_void>(), len, file.as_ptr(), line) }
            .cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Plain { file, line },
        })
    }

    /// `CRYPTO_memdup(src, len, alloc_file, alloc_line)` for a plainly released
    /// copy whose `Drop` records `release_file`/`release_line`, or `None` when the
    /// source is NULL or the allocator answers NULL.
    ///
    /// As [`Self::new_memdup`], the allocation and release coordinate pairs stay
    /// separate so a caller-installed `CRYPTO_set_mem_functions` hook observes
    /// each at the authority's own site. The owner is constructed directly from
    /// the seam call, so no raw adoption is re-asserted at the caller.
    ///
    /// # Safety
    ///
    /// `src` is NULL or readable for `len` bytes. The returned block is fresh and
    /// exclusively owned.
    pub(crate) unsafe fn memdup_released(
        src: *const c_void,
        len: usize,
        alloc_file: SeamFile,
        alloc_line: c_int,
        release_file: SeamFile,
        release_line: c_int,
    ) -> Option<Self> {
        // SAFETY: `src` is NULL or readable for `len` bytes per this function's
        // contract and the seam answers NULL or a fresh block this call owns;
        // `alloc_file` is a static coordinate.
        let raw =
            unsafe { CRYPTO_memdup(src, len, alloc_file.as_ptr(), alloc_line) }.cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Plain {
                file: release_file,
                line: release_line,
            },
        })
    }

    /// `CRYPTO_malloc(len, file, line)` for a block whose `Drop` cleanses exactly
    /// its allocation length, or `None` when the allocator answers NULL.
    pub(crate) fn new_cleansed(len: usize, file: SeamFile, line: c_int) -> Option<Self> {
        Self::alloc_cleansed(len, len, file, line, file, line)
    }

    /// `CRYPTO_malloc(len, file, alloc_line)` for a block whose `Drop` cleanses
    /// exactly its allocation length at `file`/`release_line`, or `None` when the
    /// allocator answers NULL.
    pub(crate) fn new_cleansed_at(
        len: usize,
        file: SeamFile,
        alloc_line: c_int,
        release_line: c_int,
    ) -> Option<Self> {
        if alloc_line == release_line {
            Self::new_cleansed(len, file, alloc_line)
        } else {
            Self::alloc_cleansed(len, len, file, alloc_line, file, release_line)
        }
    }

    /// `CRYPTO_malloc(len, alloc_file, alloc_line)` for a block whose `Drop`
    /// cleanses exactly its allocation length at `release_file`/`release_line`,
    /// or `None` when the allocator answers NULL.
    ///
    /// `B-R1b`'s cleansing wrapper records constant release coordinates that
    /// differ from the allocation site, so the two pairs stay separate.
    pub(crate) fn new_cleansed_released(
        len: usize,
        alloc_file: SeamFile,
        alloc_line: c_int,
        release_file: SeamFile,
        release_line: c_int,
    ) -> Option<Self> {
        Self::alloc_cleansed(len, len, alloc_file, alloc_line, release_file, release_line)
    }

    /// `CRYPTO_zalloc(len, file, line)` for a block whose `Drop` cleanses exactly
    /// its allocation length, or `None` when the allocator answers NULL.
    pub(crate) fn new_zeroed_cleansed(len: usize, file: SeamFile, line: c_int) -> Option<Self> {
        Self::new_zeroed_cleansed_at(len, file, line, line)
    }

    /// `CRYPTO_zalloc(len, file, alloc_line)` for a block whose `Drop` cleanses
    /// exactly its allocation length at `file`/`release_line`, or `None` when the
    /// allocator answers NULL.
    pub(crate) fn new_zeroed_cleansed_at(
        len: usize,
        file: SeamFile,
        alloc_line: c_int,
        release_line: c_int,
    ) -> Option<Self> {
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_zalloc(len, file.as_ptr(), alloc_line)
        }
        .cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Cleansed {
                num: len,
                file,
                line: release_line,
            },
        })
    }

    /// `CRYPTO_secure_malloc(len, file, line)` for a block whose `Drop` releases
    /// through the authority's secure-heap cleansing
    /// `CRYPTO_secure_clear_free(ptr, len, file, line)`, or `None` when the
    /// allocator answers NULL.
    ///
    /// When the secure heap is not initialised the secure allocator falls back to
    /// the plain seam, exactly as the authority does;
    /// `CRYPTO_secure_clear_free` routes both provenances correctly.
    pub(crate) fn new_secure_cleansed(len: usize, file: SeamFile, line: c_int) -> Option<Self> {
        // SAFETY: `file.as_ptr()` is NULL or a NUL-terminated C string with static
        // storage, enforced by `SeamFile`.
        let raw = unsafe { CRYPTO_secure_malloc(len, file.as_ptr(), line) }.cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::SecureCleansed {
                num: len,
                file,
                line,
            },
        })
    }

    /// `CRYPTO_secure_zalloc(len, file, line)` for a block whose `Drop` releases
    /// through the authority's secure-heap cleansing
    /// `CRYPTO_secure_clear_free(ptr, len, file, line)`, or `None` when the
    /// allocator answers NULL.
    pub(crate) fn new_secure_zalloc_cleansed(
        len: usize,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        // SAFETY: `file.as_ptr()` is NULL or a NUL-terminated C string with static
        // storage, enforced by `SeamFile`.
        let raw = unsafe { CRYPTO_secure_zalloc(len, file.as_ptr(), line) }.cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::SecureCleansed {
                num: len,
                file,
                line,
            },
        })
    }

    /// `CRYPTO_malloc(len, file, alloc_line)` for a block whose `Drop` cleanses
    /// `num` bytes at `file`/`release_line`, or `None` when the allocator answers
    /// NULL.
    ///
    /// # Safety
    ///
    /// `num <= len`. `len` is the allocation extent; `num` is the number of bytes
    /// the cleansing write will cover. Passing `num > len` would make
    /// `CRYPTO_clear_free` write outside the block.
    pub(crate) unsafe fn new_cleansed_num(
        len: usize,
        num: usize,
        file: SeamFile,
        alloc_line: c_int,
        release_line: c_int,
    ) -> Option<Self> {
        debug_assert!(
            num <= len,
            "the cleansing length must not exceed the allocation"
        );
        Self::alloc_cleansed(len, num, file, alloc_line, file, release_line)
    }

    /// `CRYPTO_strdup(str_, file, line)`, or `None` when the helper answers NULL.
    ///
    /// # Safety
    ///
    /// `str_` is NULL or points at a NUL-terminated C string.
    pub(crate) unsafe fn new_strdup(
        str_: *const c_char,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        // SAFETY: `str_` is NULL or NUL-terminated per this function's contract.
        let raw = unsafe { CRYPTO_strdup(str_, file.as_ptr(), line) }.cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Plain { file, line },
        })
    }

    /// `CRYPTO_strndup(str_, max, file, line)`: a NUL-terminated copy of at most
    /// `max` bytes, or `None` when the helper answers NULL.
    ///
    /// # Safety
    ///
    /// `str_` is NULL or readable for `max` bytes; a non-NULL `str_` need not be
    /// NUL-terminated within `max`.
    pub(crate) unsafe fn new_strndup(
        str_: *const c_char,
        max: usize,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        // SAFETY: `str_` is NULL or readable for `max` bytes per this function's
        // contract.
        let raw = unsafe { CRYPTO_strndup(str_, max, file.as_ptr(), line) }.cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Plain { file, line },
        })
    }

    /// Adopt a plainly released block, or `None` for NULL.
    ///
    /// # Safety
    ///
    /// For a non-NULL `ptr` the caller must establish:
    ///
    /// * **provenance** — the block came from the plain `CRYPTO_*` seam (not `Box`,
    ///   `Vec`, `malloc`, a foreign allocator, or the secure heap), so `CRYPTO_free` is
    ///   its valid release. A secure-heap pointer is **excluded**: releasing it
    ///   through `CRYPTO_free` is undefined behaviour, not a fallback;
    /// * **allocation identity and extent** — `ptr` is the whole block's base, not a
    ///   sub-range or an interior pointer, and the extent is the allocation the
    ///   seam made;
    /// * **alignment** — it is aligned for the allocator's own release;
    /// * **initialization** — any bytes read before release were initialized for
    ///   their use; a plain release performs no reads;
    /// * **exclusive ownership** — no other owner will release the block; this
    ///   handle's `Drop` is its single release;
    /// * **exact release** — `file`/`line` name the authority's own plain
    ///   `CRYPTO_free` site for this block.
    pub(crate) unsafe fn adopt_plain(
        ptr: *mut c_uchar,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self {
                ptr,
                release: Release::Plain { file, line },
            })
        }
    }

    /// Adopt a block whose authority release is conditional: cleansing over `num` bytes when
    /// `clear`, plain `CRYPTO_free` otherwise. `clear` is fixed at construction and never
    /// mutated. Answer `None` for NULL.
    ///
    /// # Safety
    ///
    /// For a non-NULL `ptr` the caller must establish the same conditions as
    /// [`Self::adopt_cleansed`]: plain `CRYPTO_*` seam provenance (a secure-heap pointer is
    /// excluded), whole-block identity and extent with `num <= allocated extent`, alignment,
    /// initialization, exclusive ownership, and the exact `file`/`line` at which the authority
    /// releases this block. `clear` must be the authority's own decision for this block at
    /// adoption. A later `set_clear` may change only the release mode; it cannot change `num`,
    /// which this arm fixes at or below the allocation extent.
    pub(crate) unsafe fn adopt_conditional(
        ptr: *mut c_uchar,
        num: usize,
        clear: bool,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self {
                ptr,
                release: Release::Conditional {
                    num,
                    clear,
                    file,
                    line,
                },
            })
        }
    }

    /// Adopt a secret block released cleansing over `num` bytes, or `None` for
    /// NULL.
    ///
    /// # Safety
    ///
    /// For a non-NULL `ptr` the caller must establish:
    ///
    /// * **provenance** — the block came from the plain `CRYPTO_*` seam (not `Box`,
    ///   `Vec`, `malloc`, a foreign allocator, or the secure heap), so
    ///   `CRYPTO_clear_free` is its valid release. A secure-heap pointer is
    ///   **excluded**: this arm performs a plain release after cleansing and does not
    ///   carry the secure allocator's provenance;
    /// * **allocation identity and extent** — `ptr` is the whole block's base, not a
    ///   sub-range or an interior pointer, and `num <= allocated extent`;
    /// * **alignment** — it is aligned for the allocator's own release;
    /// * **initialization** — the `num` bytes the cleansing write touches are
    ///   inside the allocation; `CRYPTO_clear_free` performs no read that depends
    ///   on their values;
    /// * **exclusive ownership** — no other owner will release the block; this
    ///   handle's `Drop` is its single release;
    /// * **exact release** — `file`/`line` name the authority's own cleansing
    ///   `CRYPTO_clear_free` site for this block.
    pub(crate) unsafe fn adopt_cleansed(
        ptr: *mut c_uchar,
        num: usize,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self {
                ptr,
                release: Release::Cleansed { num, file, line },
            })
        }
    }

    /// Adopt a plainly released block, treating NULL as the authority's empty
    /// buffer. `Drop` then calls `CRYPTO_free(NULL, ...)`, the authority's no-op.
    ///
    /// # Safety
    ///
    /// For a non-NULL `ptr` the caller must establish the same conditions as
    /// [`Self::adopt_plain`]: provenance from the `CRYPTO_*` seam, whole-block
    /// identity and extent, alignment, initialization for any reads, exclusive
    /// ownership, and the exact plain `CRYPTO_free` release site. A secure-heap
    /// pointer is excluded here for the same reason as in [`Self::adopt_plain`].
    pub(crate) unsafe fn adopt_plain_nullable(
        ptr: *mut c_uchar,
        file: SeamFile,
        line: c_int,
    ) -> Self {
        Self {
            ptr,
            release: Release::Plain { file, line },
        }
    }

    /// Adopt a secret block released cleansing over `num` bytes, treating NULL as
    /// the authority's empty buffer. `Drop` then calls
    /// `CRYPTO_clear_free(NULL, ...)`, the authority's no-op.
    ///
    /// # Safety
    ///
    /// For a non-NULL `ptr` the caller must establish the same conditions as
    /// [`Self::adopt_cleansed`]: provenance from the `CRYPTO_*` seam, whole-block
    /// identity and extent with `num <= allocated extent`, alignment, exclusive
    /// ownership, and the exact cleansing `CRYPTO_clear_free` release site. A
    /// secure-heap pointer is excluded here for the same reason as in
    /// [`Self::adopt_cleansed`].
    pub(crate) unsafe fn adopt_cleansed_nullable(
        ptr: *mut c_uchar,
        num: usize,
        file: SeamFile,
        line: c_int,
    ) -> Self {
        Self {
            ptr,
            release: Release::Cleansed { num, file, line },
        }
    }

    /// Adopt a secure-heap block released cleansing over `num` bytes, or `None`
    /// for NULL.
    ///
    /// # Safety
    ///
    /// For a non-NULL `ptr` the caller must establish:
    ///
    /// * **provenance** — the block is either (a) a live allocation from this
    ///   module's secure heap, or (b) the exact plain-fallback block
    ///   `CRYPTO_secure_malloc`/`CRYPTO_secure_zalloc` returned while the secure heap
    ///   was uninitialised. `CRYPTO_secure_clear_free` is the release for both. An
    ///   independently allocated plain `CRYPTO_malloc` block is **excluded** — the
    ///   reverse of the exclusion in `adopt_plain`/`adopt_cleansed`; a plain block
    ///   reaches this arm only through the secure allocator's own fallback;
    /// * **allocation identity and extent** — `ptr` is the whole block's base, not a
    ///   sub-range or an interior pointer, and `num <= allocated extent` (for the
    ///   fallback case, that plain allocation's extent);
    /// * **alignment** — it is aligned for the secure allocator's own release;
    /// * **initialization** — the `num` bytes the caller reasons about are inside
    ///   the allocation; the secure release cleanses the whole usable chunk and does
    ///   not read those bytes for a decision;
    /// * **exclusive ownership** — no other owner will release the block; this
    ///   handle's `Drop` is its single release;
    /// * **exact release** — `file`/`line` name the authority's own secure cleansing
    ///   `CRYPTO_secure_clear_free` site for this block.
    pub(crate) unsafe fn adopt_secure_cleansed(
        ptr: *mut c_uchar,
        num: usize,
        file: SeamFile,
        line: c_int,
    ) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self {
                ptr,
                release: Release::SecureCleansed { num, file, line },
            })
        }
    }

    /// Re-point the diagnostic line in the active release arm, preserving the file,
    /// the release mode and any stored cleansing length. The line is metadata only:
    /// no extent or ownership invariant depends on it.
    pub(crate) fn set_release_line(&mut self, line: c_int) {
        match &mut self.release {
            Release::Plain { line: stored, .. }
            | Release::Cleansed { line: stored, .. }
            | Release::Conditional { line: stored, .. }
            | Release::SecureCleansed { line: stored, .. } => *stored = line,
        }
    }

    /// Set the `clear` flag of a `Conditional` release and answer whether this handle
    /// carries that arm; other arms are left unchanged and answer `false`.
    ///
    /// Safe because `Conditional` can only be constructed with `num` at most the
    /// allocated extent (the safe constructors or `adopt_conditional`'s contract), and
    /// the arm already stores that `num`: changing only the mode cannot make the
    /// cleansing write exceed the block.
    // The conditional-release consumers that need to flip the mode (the `OwnedBlock`
    // group's remaining exclusions) land after this API change; the guard keeps the
    // ordinary library build warning-free until then.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_clear(&mut self, clear: bool) -> bool {
        match &mut self.release {
            Release::Conditional { clear: stored, .. } => {
                *stored = clear;
                true
            }
            _ => false,
        }
    }

    /// Test-only observation of the release arm: the cleansing length when this handle releases
    /// with the cleansing arm, `None` for every other arm. Exists so a canary can distinguish a
    /// secret block adopted with [`Self::adopt_cleansed`] from one adopted with
    /// [`Self::adopt_plain`]; it never changes the release.
    #[cfg(test)]
    pub(crate) fn cleansed_num_for_test(&self) -> Option<usize> {
        match &self.release {
            Release::Cleansed { num, .. } => Some(*num),
            _ => None,
        }
    }

    /// The writable start of the block.
    pub(crate) fn as_ptr(&self) -> *mut c_uchar {
        self.ptr
    }

    /// Give up ownership of the block to a consumer that takes it over.
    pub(crate) fn into_raw(self) -> *mut c_uchar {
        let p = self.ptr;
        core::mem::forget(self);
        p
    }

    fn alloc_plain(
        len: usize,
        alloc_file: SeamFile,
        alloc_line: c_int,
        release_file: SeamFile,
        release_line: c_int,
    ) -> Option<Self> {
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_malloc(len, alloc_file.as_ptr(), alloc_line)
        }
        .cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Plain {
                file: release_file,
                line: release_line,
            },
        })
    }

    fn alloc_cleansed(
        len: usize,
        num: usize,
        alloc_file: SeamFile,
        alloc_line: c_int,
        release_file: SeamFile,
        release_line: c_int,
    ) -> Option<Self> {
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_malloc(len, alloc_file.as_ptr(), alloc_line)
        }
        .cast::<c_uchar>();
        if raw.is_null() {
            return None;
        }
        Some(Self {
            ptr: raw,
            release: Release::Cleansed {
                num,
                file: release_file,
                line: release_line,
            },
        })
    }
}

impl Drop for OwnedBuf {
    /// The block's single release, through the same seam the authority uses.
    fn drop(&mut self) {
        match self.release {
            Release::Plain { file, line } => {
                #[cfg(test)]
                drop_probe::LAST.with(|last| last.set(Some(drop_probe::Call::Plain)));
                // SAFETY: `self.ptr` is the block this handle owns and has not
                // released; the authority's `CRYPTO_free` accepts NULL.
                unsafe { CRYPTO_free(self.ptr.cast::<c_void>(), file.as_ptr(), line) };
            }
            Release::Cleansed { num, file, line } => {
                #[cfg(test)]
                drop_probe::LAST.with(|last| last.set(Some(drop_probe::Call::Cleansed { num })));
                // SAFETY: `self.ptr` is the block this handle owns and has not
                // released; `num` was set to the allocation length by a safe
                // constructor or established by `adopt_cleansed`'s contract, so it
                // is readable for `num` bytes. `CRYPTO_clear_free` zeroes then
                // releases it and accepts NULL.
                unsafe { CRYPTO_clear_free(self.ptr.cast::<c_void>(), num, file.as_ptr(), line) };
            }
            Release::Conditional {
                num,
                clear,
                file,
                line,
            } => {
                // SAFETY: `self.ptr` is the block this handle owns and has not released. `num`
                // was established by `adopt_conditional`'s contract as at most the allocated
                // extent, so the cleansing write is in bounds. `set_clear` can change only the
                // mode and leaves `num` intact; both releases accept NULL.
                #[cfg(test)]
                conditional_probe::LAST.with(|last| last.set(Some((clear, num))));
                #[cfg(test)]
                drop_probe::LAST.with(|last| {
                    last.set(Some(if clear {
                        drop_probe::Call::Cleansed { num }
                    } else {
                        drop_probe::Call::Plain
                    }))
                });
                // SAFETY: both releases accept the block this handle owns; the preceding comment
                // establishes its provenance, extent and single-release obligation.
                unsafe {
                    if clear {
                        CRYPTO_clear_free(self.ptr.cast::<c_void>(), num, file.as_ptr(), line);
                    } else {
                        CRYPTO_free(self.ptr.cast::<c_void>(), file.as_ptr(), line);
                    }
                }
            }
            Release::SecureCleansed { num, file, line } => {
                #[cfg(test)]
                drop_probe::LAST
                    .with(|last| last.set(Some(drop_probe::Call::SecureCleansed { num })));
                // SAFETY: `self.ptr` is the whole block a secure constructor allocated or
                // `adopt_secure_cleansed` established as secure-allocator provenance
                // (including that allocator's documented plain fallback); this handle has
                // not released it. `CRYPTO_secure_clear_free` cleanses
                // the whole usable secure chunk, routes its documented plain fallback,
                // and accepts NULL.
                unsafe {
                    CRYPTO_secure_clear_free(self.ptr.cast::<c_void>(), num, file.as_ptr(), line)
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::conditional_probe;
    use super::OwnedBuf;
    use crate::runtime::mem::CRYPTO_malloc;
    use crate::runtime::mem_coords::SeamFile;
    use crate::runtime::secure::{
        test_arena_bytes, test_offset_of, CRYPTO_secure_actual_size, CRYPTO_secure_malloc_done,
        CRYPTO_secure_malloc_init, CRYPTO_secure_used,
    };
    use core::ffi::CStr;
    use core::ptr;

    const FILE: &CStr = c"test/owned_buf.rs";

    #[test]
    fn new_allocates_and_plain_releases() {
        let buf = OwnedBuf::new(16, SeamFile::new(FILE), 11);
        assert!(buf.is_some(), "a 16-byte block must be allocatable");
        let Some(buf) = buf else { return };
        assert!(!buf.as_ptr().is_null());
        drop(buf);
    }

    #[test]
    fn new_zeroed_allocates() {
        let buf = OwnedBuf::new_zeroed(16, SeamFile::new(FILE), 12);
        assert!(buf.is_some(), "a 16-byte block must be allocatable");
        let Some(buf) = buf else { return };
        // SAFETY: `as_ptr` is the block's writable start, 16 bytes long.
        assert_eq!(unsafe { *buf.as_ptr() }, 0);
    }

    #[test]
    fn new_cleansed_uses_the_allocation_length() {
        let buf = OwnedBuf::new_cleansed(8, SeamFile::new(FILE), 15);
        assert!(buf.is_some(), "an 8-byte block must be allocatable");
        let Some(buf) = buf else { return };
        // SAFETY: the block is 8 bytes and exclusively owned by `buf`; the
        // constructor fixed the cleansing length to that same 8 bytes.
        unsafe { core::ptr::write_bytes(buf.as_ptr(), 0xab, 8) };
        drop(buf);
    }

    #[test]
    fn adopt_null_is_none_for_both_releases() {
        // SAFETY: NULL is explicitly permitted by the adoption contract.
        let plain = unsafe { OwnedBuf::adopt_plain(ptr::null_mut(), SeamFile::new(FILE), 13) };
        assert!(plain.is_none());
        // SAFETY: NULL is explicitly permitted by the adoption contract.
        let cleansed =
            unsafe { OwnedBuf::adopt_cleansed(ptr::null_mut(), 0, SeamFile::new(FILE), 14) };
        assert!(cleansed.is_none());
    }

    #[test]
    fn adopt_secure_null_is_none() {
        // SAFETY: NULL is explicitly permitted by the adoption contract; no secure
        // heap needs to be initialised for it.
        let adopted =
            unsafe { OwnedBuf::adopt_secure_cleansed(ptr::null_mut(), 0, SeamFile::new(FILE), 23) };
        assert!(adopted.is_none());
    }

    #[test]
    fn secure_cleansed_block_releases_through_the_secure_allocator() {
        let _guard = crate::test_support::lock_global_state();
        let _ = CRYPTO_secure_malloc_done();
        let init = CRYPTO_secure_malloc_init(1 << 20, 16);
        assert!(
            init == 1 || init == 2,
            "the secure heap must initialise for this test (init returned {init})"
        );
        let buf = OwnedBuf::new_secure_cleansed(64, SeamFile::new(FILE), 24);
        assert!(
            buf.is_some(),
            "a 64-byte allocation from an initialised secure heap must succeed"
        );
        let Some(buf) = buf else { return };
        let ptr = buf.as_ptr().cast::<core::ffi::c_void>();
        let size = CRYPTO_secure_actual_size(ptr);
        assert!(size >= 64, "actual size {size} covers the request");
        let offset = test_offset_of(ptr);
        assert!(offset.is_some(), "the allocation must be inside the arena");
        let Some(offset) = offset else { return };
        assert!(
            test_arena_bytes(offset, size).iter().all(|&b| b == 0),
            "a fresh secure allocation starts zeroed"
        );
        // SAFETY: `buf` exclusively owns the whole `size`-byte usable chunk.
        unsafe { core::ptr::write_bytes(buf.as_ptr(), 0xab, size) };
        assert!(
            test_arena_bytes(offset, size).iter().all(|&b| b == 0xab),
            "the nonzero pattern must be observable before release"
        );
        drop(buf);
        let released = test_arena_bytes(offset, size);
        assert_eq!(released.len(), size, "the released chunk stays readable");
        assert!(
            released.iter().all(|&b| b == 0),
            "the secure release must cleanse the whole usable chunk"
        );
        assert_eq!(CRYPTO_secure_used(), 0);
        assert_eq!(CRYPTO_secure_malloc_done(), 1);
    }

    #[test]
    fn secure_cleansed_zero_length_block_is_a_cleansed_minimum_chunk() {
        let _guard = crate::test_support::lock_global_state();
        let _ = CRYPTO_secure_malloc_done();
        let init = CRYPTO_secure_malloc_init(1 << 20, 16);
        assert!(
            init == 1 || init == 2,
            "the secure heap must initialise for this test (init returned {init})"
        );
        let buf = OwnedBuf::new_secure_cleansed(0, SeamFile::new(FILE), 25);
        assert!(
            buf.is_some(),
            "a zero-length request from an initialised secure heap still allocates"
        );
        let Some(buf) = buf else { return };
        let ptr = buf.as_ptr().cast::<core::ffi::c_void>();
        let size = CRYPTO_secure_actual_size(ptr);
        assert_eq!(size, 16, "a zero-length request gets the minimum chunk");
        let offset = test_offset_of(ptr);
        assert!(offset.is_some(), "the allocation must be inside the arena");
        let Some(offset) = offset else { return };
        // SAFETY: `buf` exclusively owns the whole `size`-byte usable chunk.
        unsafe { core::ptr::write_bytes(buf.as_ptr(), 0x5a, size) };
        assert!(test_arena_bytes(offset, size).iter().all(|&b| b == 0x5a));
        drop(buf);
        let released = test_arena_bytes(offset, size);
        assert_eq!(released.len(), size);
        assert!(
            released.iter().all(|&b| b == 0),
            "the secure release cleanses even when the stored num is zero"
        );
        assert_eq!(CRYPTO_secure_used(), 0);
        assert_eq!(CRYPTO_secure_malloc_done(), 1);
    }

    #[test]
    fn conditional_release_selects_the_mode_and_keeps_the_length() {
        // The constructor must carry the authority's decision and its cleansing length through to
        // `Drop`: `clear = true` selects `CRYPTO_clear_free` over exactly `num` bytes, while
        // `clear = false` selects the plain `CRYPTO_free`.
        fn observed_release(clear: bool) -> Option<(bool, usize)> {
            // SAFETY: the block is a fresh 8-byte allocation from this crate's seam, owned by this
            // frame and released exactly once by `buf`.
            let buf = unsafe {
                OwnedBuf::adopt_conditional(
                    CRYPTO_malloc(8, FILE.as_ptr(), 18).cast(),
                    8,
                    clear,
                    SeamFile::new(FILE),
                    19,
                )
            }?;
            conditional_probe::LAST.with(|last| last.set(None));
            drop(buf);
            conditional_probe::LAST.with(core::cell::Cell::take)
        }

        assert_eq!(
            observed_release(true),
            Some((true, 8)),
            "clear = true must take the cleansing release over the stored length"
        );
        assert_eq!(
            observed_release(false),
            Some((false, 8)),
            "clear = false must take the plain release"
        );
    }

    #[test]
    fn set_release_line_keeps_the_conditional_mode_and_length() {
        // The line is diagnostic metadata: re-pointing it must not disturb the release arm's
        // `clear` decision or its stored cleansing length.
        // SAFETY: a fresh 8-byte allocation from this crate's seam, owned by this frame and
        // released exactly once by `buf`.
        let buf = unsafe {
            OwnedBuf::adopt_conditional(
                CRYPTO_malloc(8, FILE.as_ptr(), 40).cast(),
                8,
                true,
                SeamFile::new(FILE),
                41,
            )
        };
        assert!(buf.is_some(), "a fresh 8-byte block must be allocatable");
        let Some(mut buf) = buf else { return };
        conditional_probe::LAST.with(|last| last.set(None));
        buf.set_release_line(99);
        drop(buf);
        assert_eq!(
            conditional_probe::LAST.with(core::cell::Cell::take),
            Some((true, 8)),
            "re-pointing the line must preserve the mode and the cleansing length"
        );
    }

    #[test]
    fn set_clear_selects_the_release_mode_and_keeps_the_length() {
        fn observed(initial: bool, set: bool) -> Option<(bool, Option<(bool, usize)>)> {
            // SAFETY: a fresh 8-byte allocation from this crate's seam, owned by this frame and
            // released exactly once by `buf`.
            let mut buf = unsafe {
                OwnedBuf::adopt_conditional(
                    CRYPTO_malloc(8, FILE.as_ptr(), 42).cast(),
                    8,
                    initial,
                    SeamFile::new(FILE),
                    43,
                )
            }?;
            let matched = buf.set_clear(set);
            conditional_probe::LAST.with(|last| last.set(None));
            drop(buf);
            Some((
                matched,
                conditional_probe::LAST.with(core::cell::Cell::take),
            ))
        }

        assert_eq!(
            observed(true, false),
            Some((true, Some((false, 8)))),
            "clear = false must take the plain release over the stored length"
        );
        assert_eq!(
            observed(false, true),
            Some((true, Some((true, 8)))),
            "clear = true must take the cleansing release over the stored length"
        );
    }

    #[test]
    fn set_clear_answers_false_on_other_arms() {
        let buf = OwnedBuf::new(8, SeamFile::new(FILE), 44);
        assert!(buf.is_some(), "an 8-byte block must be allocatable");
        let Some(mut buf) = buf else { return };
        assert!(!buf.set_clear(true), "a Plain arm has no clear flag");
        assert!(!buf.set_clear(false), "a Plain arm has no clear flag");
    }

    #[test]
    fn new_array_overflow_is_none() {
        // SAFETY: the only precondition is that the checked product is the intended extent; this
        // product overflows, so the seam reports the overflow and answers NULL before allocating,
        // and no block is accessed.
        let buf = unsafe { OwnedBuf::new_array(usize::MAX, 2, SeamFile::new(FILE), 45) };
        assert!(buf.is_none(), "an overflowing product must answer None");
    }

    #[test]
    fn into_raw_suppresses_release() {
        let buf = OwnedBuf::new(4, SeamFile::new(FILE), 17);
        assert!(buf.is_some(), "a 4-byte block must be allocatable");
        let Some(buf) = buf else { return };
        let raw = buf.into_raw();
        assert!(!raw.is_null());
        // SAFETY: `raw` is the whole block allocated above and is released here
        // exactly once; no `OwnedBuf` still owns it.
        unsafe { crate::runtime::mem::CRYPTO_free(raw.cast(), FILE.as_ptr(), 17) };
    }
}

// The exhaustive release-state model and the production correspondence tests. Test-only: nothing
// here is compiled into the library, and it never changes the production transition rules.
#[cfg(test)]
#[path = "../runtime/owned_buf_model.rs"]
mod release_model_tests;
