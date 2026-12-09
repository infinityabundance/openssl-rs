//! Owned seam blocks for the ASN.1 template machinery.
//!
//! The `d2i`/`i2d` codec and the primitive encoders allocate a handful of
//! *transient* blocks -- the `SET OF` sort scratch, the joined error string, the
//! growing OID digit heap, the two opaque context objects -- and release each by
//! hand on its tail path and (for some) an error path. [`OwnedBlock`] gives every
//! such block a single owning handle whose `Drop` is the only release, so the tail
//! free and the error-path frees become one `Drop` rather than a hand-written walk.
//!
//! The blocks stay `CRYPTO_*` allocations at the authority's exact sizes and
//! through the authority's own `__FILE__`/`__LINE__`, so a caller-installed
//! `CRYPTO_set_mem_functions` hook observes each allocation and its size exactly as
//! it observes the authority's. Ownership is expressed *above* the seam; the seam
//! stays the raw boundary, and the one dereference the handle performs -- the
//! release in its `Drop` -- is its documented `unsafe` boundary.
//!
//! This is not the `Collected` constructed-string buffer of [`crate::asn1::d2i`]:
//! that one grows through `CRYPTO_realloc` and hands its block to an `ASN1_STRING`,
//! so it carries its own handle in the module that owns that lifecycle.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use crate::crypto_abi::{CRYPTO_free, CRYPTO_malloc, CRYPTO_zalloc};
use crate::runtime::mem::SEAM_MALLOC_ALIGN;
use crate::runtime::mem_coords::SeamFile;

/// An owned `CRYPTO_*` block.
///
/// The block keeps the authority's size and the authority's `__FILE__`/`__LINE__`
/// (both observable to an installed hook), but its *ownership* is this type: the
/// two constructors allocate through the crate's allocator seam and [`Drop`] is the
/// block's single release. A C caller receives the block's stable address through
/// [`into_raw`](OwnedBlock::into_raw) and hands it back to be reclaimed by
/// [`from_raw`](OwnedBlock::from_raw), whose `Drop` releases it.
pub(crate) struct OwnedBlock<T> {
    ptr: ptr::NonNull<T>,
    file: *const c_char,
    line: c_int,
}

impl<T> OwnedBlock<T> {
    /// Allocate `count` blocks of `T` through the installed allocator's *malloc*
    /// arm, or `None` when it answers NULL.
    ///
    /// `count` items of `T` is `count * size_of::<T>()` bytes, which is the size the
    /// authority asks for. The product is `checked_mul`-guarded: an overflow is the
    /// module's failure outcome (`None`, the same arm as a refused allocation), so a
    /// wrapped, too-small request never reaches the allocator. No block is allocated
    /// on that path, so nothing is leaked, and when the product does not overflow the
    /// request is byte-for-byte the authority's own size.
    pub(crate) fn malloc(count: usize, file: SeamFile, line: c_int) -> Option<OwnedBlock<T>> {
        // The seam guarantees pointer alignment (see `SEAM_MALLOC_ALIGN`). A type whose
        // alignment exceeds that bound is refused here, before the allocator is asked, so this
        // safe constructor cannot hand out a misaligned `NonNull<T>`. The comparison is a
        // constant for a monomorphisation.
        if core::mem::align_of::<T>() > SEAM_MALLOC_ALIGN {
            return None;
        }
        let file = file.as_ptr();
        let size = count.checked_mul(core::mem::size_of::<T>())?;
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_malloc(size, file, line)
        }
        .cast::<T>();
        ptr::NonNull::new(raw).map(|ptr| OwnedBlock { ptr, file, line })
    }

    /// Allocate `count` *zeroed* blocks of `T` through the installed allocator's
    /// *zalloc* arm, or `None` when it answers NULL.
    ///
    /// As [`malloc`](OwnedBlock::malloc), the byte count is `checked_mul`-guarded so
    /// an overflow answers the module's failure outcome without ever asking the
    /// allocator for a wrapped size.
    pub(crate) fn zalloc(count: usize, file: SeamFile, line: c_int) -> Option<OwnedBlock<T>> {
        // As `malloc`: an over-aligned `T` is refused rather than handed a misaligned block.
        if core::mem::align_of::<T>() > SEAM_MALLOC_ALIGN {
            return None;
        }
        let file = file.as_ptr();
        let size = count.checked_mul(core::mem::size_of::<T>())?;
        let raw = unsafe {
            // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
            CRYPTO_zalloc(size, file, line)
        }
        .cast::<T>();
        ptr::NonNull::new(raw).map(|ptr| OwnedBlock { ptr, file, line })
    }

    /// Reclaim a block a previous [`into_raw`](OwnedBlock::into_raw) handed to a C
    /// caller, for release by `Drop`.
    ///
    /// # Safety
    ///
    /// `ptr` is NULL or a live block of `T` from the crate's allocator that a
    /// previous `into_raw` gave up and `Drop` has not released, and it is aligned
    /// for `T`. A non-NULL misaligned pointer answers `None` (the allocation-refusal
    /// arm), so a caller that violates the alignment precondition loses the block
    /// instead of obtaining UB.
    pub(crate) unsafe fn from_raw(
        ptr: *mut T,
        file: *const c_char,
        line: c_int,
    ) -> Option<OwnedBlock<T>> {
        ptr::NonNull::new(ptr)
            .filter(|ptr| {
                ptr.as_ptr()
                    .addr()
                    .is_multiple_of(core::mem::align_of::<T>())
            })
            .map(|ptr| OwnedBlock { ptr, file, line })
    }

    /// The block's stable address, for the raw C calls the codec makes.
    pub(crate) fn as_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Re-point the release diagnostic at the authority's other site for this
    /// block, preserving the allocation file. The line is metadata only: no
    /// extent or ownership invariant depends on it.
    pub(crate) fn set_release_line(&mut self, line: c_int) {
        self.line = line;
    }

    /// Give up ownership of the block to the C caller's pointer.
    pub(crate) fn into_raw(self) -> *mut T {
        let p = self.ptr.as_ptr();
        core::mem::forget(self);
        p
    }
}

impl<T> Drop for OwnedBlock<T> {
    /// Release the block through the same allocator seam it was allocated on.
    fn drop(&mut self) {
        #[cfg(test)]
        crate::runtime::release_probe::record(
            crate::runtime::release_probe::Arm::Plain,
            self.ptr.as_ptr().cast::<c_void>(),
            self.file,
            self.line,
        );
        // SAFETY: `self.ptr` is the exclusively owned block this handle allocated
        // (`malloc`/`zalloc`, or reclaimed by `from_raw`) and has not released; the
        // stored release coordinates, which `set_release_line` may update, are the
        // authority's release site for this block; `Drop` runs once, so this is its
        // single release.
        unsafe { CRYPTO_free(self.ptr.as_ptr().cast::<c_void>(), self.file, self.line) };
    }
}

#[cfg(test)]
mod release_family_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::runtime::release_probe::{self, Arm};

    const FILE: &core::ffi::CStr = c"test/asn1_owned.rs";

    // Compile-time lock on the NEO-ERR-6 safe interface: both safe constructors'
    // `file` parameter is `SeamFile`, not a raw pointer. A regression to
    // `*const c_char` (which a safe caller could fabricate) fails to compile here.
    const _: fn(usize, crate::runtime::mem_coords::SeamFile, c_int) -> Option<OwnedBlock<u8>> =
        OwnedBlock::<u8>::malloc;
    const _: fn(usize, crate::runtime::mem_coords::SeamFile, c_int) -> Option<OwnedBlock<u8>> =
        OwnedBlock::<u8>::zalloc;

    /// D1-style drift guard: this family's release is the plain `CRYPTO_free` at the
    /// caller-supplied per-instance `(file, line)`, not the module constants or a
    /// cleansed arm.
    #[test]
    fn release_is_plain_at_the_instance_coordinates() {
        release_probe::clear();
        let block = OwnedBlock::<u8>::malloc(4, SeamFile::new(FILE), 7).expect("4 bytes allocate");
        drop(block);
        let call = release_probe::take().expect("the release was recorded");
        assert_eq!(call.arm, Arm::Plain);
        assert_eq!(call.file, FILE.as_ptr());
        assert_eq!(call.line, 7);
    }

    /// A type with an alignment the seam cannot guarantee is refused by the safe constructor
    /// (ADV-R3): the block is never allocated, so no misaligned `NonNull<T>` can exist.
    #[test]
    fn over_aligned_block_is_refused() {
        #[repr(align(64))]
        #[allow(dead_code)]
        struct OverAligned(u8);

        assert!(core::mem::align_of::<OverAligned>() > SEAM_MALLOC_ALIGN);
        assert!(OwnedBlock::<OverAligned>::malloc(1, SeamFile::new(FILE), 1).is_none());
        assert!(OwnedBlock::<OverAligned>::zalloc(1, SeamFile::new(FILE), 2).is_none());
    }

    /// Negative control: a type the seam can align is still allocated, and the returned block is
    /// aligned for it. A constructor that refused everything would make the test above vacuous.
    #[test]
    fn seam_aligned_block_is_adopted_and_aligned() {
        let block = OwnedBlock::<u64>::zalloc(1, SeamFile::new(FILE), 3).expect("8 bytes allocate");
        assert_eq!(
            (block.as_ptr() as usize) % core::mem::align_of::<u64>(),
            0,
            "the adopted block is aligned for T"
        );
    }
}
