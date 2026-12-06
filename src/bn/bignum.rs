//! Phase 5 — the `BIGNUM` object: lifetime, predicates, flags and conversions.
//!
//! `BIGNUM` is opaque to callers of the authority (`include/openssl/bn.h` declares
//! `typedef struct bignum_st BIGNUM;` and defines nothing), so the representation
//! here is ours: sign-magnitude, the magnitude a normalised little-endian limb
//! vector (`limbs.rs`). Two fields survive from the authority's struct because they
//! are **observable through the API** rather than private layout:
//!
//! * `neg` — `BN_is_negative`, `BN_set_negative`, the sign `BN_div` gives its
//!   remainder, and the byte order `BN_bn2mpi` writes all read it.
//! * `flags` — `BN_get_flags` exists so a caller can inspect them, and
//!   `BN_FLG_CONSTTIME` changes what several operations promise.
//!
//! ## The discipline this module follows
//!
//! Every entry point takes raw pointers and dereferences them, so every entry
//! point is `unsafe` with a `# Safety` section, and each one reads those pointers
//! in **exactly one** `unsafe` block whose comment states the invariant. After that
//! block the body works with `Option<&BigNum>` / `Option<&mut BigNum>` and owned
//! vectors, so there is no second place where a pointer could be misused.
//!
//! ## Allocation, and a recorded narrowing
//!
//! Strings returned by `BN_bn2hex` and `BN_bn2dec` are allocated through
//! `CRYPTO_malloc`, because that is the authority's contract: `OPENSSL_free` is a
//! *macro* over `CRYPTO_free(ptr, file, line)` in this profile — neither
//! `OPENSSL_free` nor `OPENSSL_malloc` is an exported symbol, which was checked
//! rather than assumed — so a caller frees the string through the same allocator
//! hooks a program can install with `CRYPTO_set_mem_functions`.
//!
//! The `BIGNUM` object and its limb vector are allocated through Rust's allocator,
//! so a program that installs those hooks does **not** see them, and an allocation
//! failure aborts rather than returning `NULL`. That difference is real, it is
//! recorded as `OBL-BN-ALLOCATOR` in `forensics/phase5-obligations.json`, and it is
//! *not* claimed as parity.

use core::ffi::{c_char, c_int, c_ulong};
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::bn::limbs::{self, cleanse_storage, Limb};
use crate::ffi::guard_ffi;

/// The allocating site reported to `CRYPTO_malloc`.
const FILE: &core::ffi::CStr = c"crypto/bn/bn_lib.c";
/// The authority passes `__LINE__`; the line is inert in this profile because
/// `OPENSSL_NO_CRYPTO_MDEBUG` is defined, but it still has to be a number.
const LINE: c_int = 0;

/// `BN_FLG_MALLOCED` — set on a `BIGNUM` this library allocated.
pub(crate) const BN_FLG_MALLOCED: c_int = 0x01;

/// `BN_FLG_CONSTTIME` — `include/openssl/bn.h:67`. The bit that asks constant-time behaviour
/// from several operations; `dsa_ossl.c`'s blinding and nonce temporaries set it, and
/// `BN_set_flags`'s own doc names it.
pub(crate) const BN_FLG_CONSTTIME: c_int = 0x04;

/// `BN_FLG_FIXED_TOP` — `include/openssl/bn.h:60`. Set by `ossl_bn_mask_bits_fixed_top`
/// (`crypto/bn/bn_lib.c:863-880`) and by the authority's `bn_correct_top`s on the path that
/// hands a fixed-top temporary back to a caller.
///
/// The crate models the *flag* because a caller can read it through `BN_get_flags`, but it
/// does **not** model the representation the flag describes: this `BIGNUM`'s magnitude is a
/// normalised limb vector with no `top` of its own, so a "fixed top" — a `top` that is
/// deliberately wider than the value — cannot be expressed. That is the whole reason
/// `ossl_bn_mask_bits_fixed_top` and `bn_wexpand` below are ports rather than transcriptions,
/// and each says so at its site.
pub(crate) const BN_FLG_FIXED_TOP: c_int = 0x10;

/// `BN_FLG_STATIC_DATA` — `include/openssl/bn.h:59`. Set on a `BIGNUM` whose magnitude
/// lives in storage the library does not own, so `BN_free` must not release it.
///
/// Two readers make it load-bearing in this crate rather than descriptive:
/// `crypto/bn/bn_lib.c`'s `BN_free`/`BN_clear_free` test it *first* and skip the whole
/// release when it is set, and `crate::ffc::params`'s `ffc_bn_cpy` copies the *pointer*
/// rather than the number when a source carries this bit **without** `BN_FLG_MALLOCED`.
/// The authority's own `const BIGNUM` objects — `bn_dh.c`'s thirty-two `ossl_bignum_*`
/// — carry exactly that pair, and `ossl_ffc_named_group_set` hands them to a `DH`
/// object that will later `BN_free` them.
pub(crate) const BN_FLG_STATIC_DATA: c_int = 0x02;

/// `BN_FLG_SECURE` — `include/openssl/bn.h:68`. In the authority the bit makes
/// `bn_free_d` release the limbs through `OPENSSL_secure_clear_free`, so **even a plain
/// `BN_free` cleanses a secure bignum's magnitude**. This crate cannot model the secure
/// heap itself (the limb vector is an ordinary Rust allocation, recorded as
/// `OBL-BN-ALLOCATOR`), so the bit is modelled where it is observable and load-bearing:
/// `BN_secure_new` sets it and `BN_free` honours it by cleansing the allocation.
/// `BN_get_flags` reports it as the authority does.
pub(crate) const BN_FLG_SECURE: c_int = 0x08;

/// The authority's `BIGNUM` — the definition lives in [`crate::evp_leaf`] so the exported
/// `EVP_PKEY_get_bn_param` signature can name it without a `bn` implementation dependency.
pub use crate::evp_leaf::BigNum;

/// Test-only live-object counter for heap `BIGNUM`s.
///
/// A unit test cannot run valgrind, so this counts the boxes `try_new_owned`
/// allocates and `BN_free`/`BN_clear_free` reclaim. It is thread-local, and a
/// test measures a delta after warming up process-lifetime state, so an object
/// that is allocated and released on the same thread cancels exactly. Objects
/// built by [`new_static_data`] are deliberately not counted: they are never
/// released.
#[cfg(test)]
pub(crate) mod live_probe {
    use core::cell::Cell;

    thread_local! {
        static LIVE: Cell<isize> = const { Cell::new(0) };
    }

    pub(crate) fn allocated() {
        LIVE.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn released() {
        LIVE.with(|c| c.set(c.get() - 1));
    }

    pub(crate) fn count() -> isize {
        LIVE.with(|c| c.get())
    }
}

/// Read a `*const BigNum` as a reference.
///
/// # Safety
///
/// `p` must be null or point to a live `BigNum` that is not mutated for the
/// lifetime of the returned borrow.
pub(crate) unsafe fn as_ref<'a>(p: *const BigNum) -> Option<&'a BigNum> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live and
        // unmutated.
        Some(unsafe { &*p })
    }
}

/// Read a `*mut BigNum` as a mutable reference.
///
/// # Safety
///
/// `p` must be null or point to a live, uniquely-owned `BigNum`.
pub(crate) unsafe fn as_mut<'a>(p: *mut BigNum) -> Option<&'a mut BigNum> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's contract is exactly that a non-null `p` is live and
        // uniquely owned.
        Some(unsafe { &mut *p })
    }
}

/// A fresh heap `BIGNUM`, with the magnitude normalised and `neg` cleared on zero.
///
/// Infallible convenience form; the allocation is the process-allocator `Box`, so
/// failure aborts. Entry points that must report allocation failure use
/// [`try_new_owned`].
pub(crate) fn new_owned(d: Vec<Limb>, neg: c_int) -> *mut BigNum {
    #[allow(clippy::expect_used)]
    try_new_owned(d, neg).expect("new_owned: allocation failed")
}

/// [`new_owned`], answering `NULL` instead of aborting when the object cannot be
/// allocated.
pub(crate) fn try_new_owned(mut d: Vec<Limb>, neg: c_int) -> Option<*mut BigNum> {
    limbs::normalise(&mut d);
    let zero = d.is_empty();
    match crate::bn::alloc::try_boxed(BigNum {
        d,
        // The authority never leaves `neg` set on zero, and neither may we:
        // `BN_is_negative(BN_new())` is 0, and a negative zero would print a sign
        // no authority path prints.
        neg: if zero { 0 } else { neg },
        flags: BN_FLG_MALLOCED,
    }) {
        Ok(p) => {
            #[cfg(test)]
            live_probe::allocated();
            Some(p)
        }
        // Boxing failed and returns the value we built. Its magnitude may be
        // secret, so an ordinary `Vec` drop would release it uncleansed.
        Err(mut value) => {
            cleanse_storage(&mut value.d);
            None
        }
    }
}

/// [`new_owned`] with the trim performed by [`limbs::normalise_consttime`].
///
/// The caller's magnitude may be secret-derived (for example the inverse computed
/// on the constant-time path), so neither the length trim nor the "is zero" test
/// may be a value-dependent branch. The length itself remains observable, as it
/// must for a normalised [`BigNum`]; that residual is tracked with T8.
pub(crate) fn new_owned_consttime(mut d: Vec<Limb>, neg: c_int, width: usize) -> *mut BigNum {
    let Some(keep) = limbs::normalise_consttime(&mut d, width) else {
        // The trim's zero-extension could not be allocated; `d` still holds the
        // secret magnitude and would otherwise be freed by an ordinary drop.
        cleanse_storage(&mut d);
        return core::ptr::null_mut();
    };
    let not_zero = !crate::runtime::constant_time::constant_time_is_zero_s(keep);
    let neg = (((neg as usize) & not_zero) & 1) as c_int;
    match crate::bn::alloc::try_boxed(BigNum {
        d,
        neg,
        flags: BN_FLG_MALLOCED,
    }) {
        Ok(p) => {
            #[cfg(test)]
            live_probe::allocated();
            p
        }
        // Boxing failed and handed the secret value back; cleanse before release.
        Err(mut value) => {
            cleanse_storage(&mut value.d);
            core::ptr::null_mut()
        }
    }
}

/// A heap `BIGNUM` whose magnitude is kept at a **fixed public limb width**.
///
/// This is the storage half of the private-scalar ingress: the EC key stores its
/// scalar with `d.len() == width` and every limb in `0..width` initialised, the
/// high limbs zero when the value is shorter. A reader may therefore load all
/// `width` limbs at fixed offsets without a value-derived index and without
/// touching uninitialised spare capacity — the property the mask-plus-`d[0]`
/// staging could not provide.
///
/// The chain is used for the key's private scalar only. It is **not** a general
/// `BIGNUM` representation and must not be produced by `store`/`normalise`, which
/// trim to the significant length as the authority does; the fixed width is
/// installed once at key import and the scalar is never stored back into.
///
/// `d.len()` must not exceed `width`. A shorter input is zero-extended without a
/// value-dependent branch; no trim runs, so no `while v.last() == 0` loop observes
/// the secret's magnitude. `neg` is stored as supplied: the private-scalar ingress
/// passes the caller's sign (the authority preserves it, and signing uses the
/// magnitude), while a caller that requires the "no negative zero" invariant for a
/// possibly-zero magnitude passes `neg == 0`. No `is the magnitude zero` test runs
/// on the secret limbs; that test would be a branch on the value, which is exactly
/// what this constructor exists to avoid.
pub(crate) fn try_new_owned_fixed_top(
    mut d: Vec<Limb>,
    neg: c_int,
    width: usize,
) -> Option<*mut BigNum> {
    if d.len() > width {
        // A caller asking to keep a value at a width it already exceeds would have
        // to truncate, which is not this constructor's contract. Refuse.
        cleanse_storage(&mut d);
        return None;
    }
    if d.len() < width {
        if d.try_reserve_exact(width - d.len()).is_err() {
            cleanse_storage(&mut d);
            return None;
        }
        d.resize(width, 0);
    }
    match crate::bn::alloc::try_boxed(BigNum {
        d,
        neg,
        flags: BN_FLG_MALLOCED,
    }) {
        Ok(p) => {
            #[cfg(test)]
            live_probe::allocated();
            Some(p)
        }
        // Boxing failed and handed the value back; it may be secret, so cleanse
        // before the ordinary drop releases it.
        Err(mut value) => {
            cleanse_storage(&mut value.d);
            None
        }
    }
}

/// A heap `BIGNUM` carrying `BN_FLG_STATIC_DATA`, the crate's model of the authority's
/// `const BIGNUM` objects in `.rodata`.
///
/// The flag pair is the whole point: `BN_FLG_STATIC_DATA` **without** `BN_FLG_MALLOCED`
/// is what `crypto/bn/bn_lib.c:224-232` tests before it releases anything, and what
/// `ffc_bn_cpy` tests before it decides to share a pointer rather than duplicate a
/// number. `crypto/bn/bn_dh.c`'s `make_dh_bn` gives every `ossl_bignum_*` exactly this
/// pair, which is how the authority hands its RFC 7919 primes to `DH` objects that
/// later `BN_free` them without freeing `.rodata`.
///
/// The object is deliberately **never released**: it is process-lifetime constant
/// storage, so the caller caches it and leaks exactly one object per constant.
pub(crate) fn new_static_data(mut d: Vec<Limb>) -> *mut BigNum {
    limbs::normalise(&mut d);
    Box::into_raw(Box::new(BigNum {
        d,
        neg: 0,
        flags: BN_FLG_STATIC_DATA,
    }))
}

/// The shared object behind one of the authority's `const BIGNUM`s, built once and
/// cached in `cache`.
///
/// `bytes` is the magnitude **big-endian**, which is how `BN_bn2hex` prints it and how
/// the generators that read a constant back from the authority record it. Two calls
/// answer the same pointer, which is what a `static` object means in C; a caller that
/// leaks the pointer (it must not free it) leaks exactly one.
pub(crate) fn static_data_bignum(cache: &AtomicPtr<BigNum>, bytes: &[u8]) -> *const BigNum {
    let existing = cache.load(Ordering::Acquire);
    if !existing.is_null() {
        return existing;
    }
    let mut limbs = vec![0 as Limb; bytes.len().div_ceil(8)];
    for (i, &byte) in bytes.iter().rev().enumerate() {
        limbs[i / 8] |= (byte as Limb) << (8 * (i % 8));
    }
    let fresh = new_static_data(limbs);
    match cache.compare_exchange(
        core::ptr::null_mut(),
        fresh,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => fresh,
        Err(winner) => {
            // SAFETY: `fresh` is the object this call built and has not published, and
            // nothing else has seen it, so releasing it here leaves the cached one
            // alone. It carries no `BN_FLG_STATIC_DATA`, so dropping the box is the
            // whole release.
            drop(unsafe { Box::from_raw(fresh) });
            winner
        }
    }
}

/// Replace `dst`'s magnitude with `src`, keeping `dst`'s allocation where it fits.
///
/// In-place reuse is what the authority does (`BN_copy` writes through `bn_wexpand`),
/// and it keeps the old block alive so a later `BN_clear`/`BN_clear_free` can cleanse
/// it. If the copy forces a reallocation the old block is released here instead, so it
/// is cleansed first — the obligation `bn_expand2`'s `bn_free_d(b, 1)` discharges when
/// the authority grows a limb array.
#[allow(clippy::panic)] // guard_ffi turns this into the exported call's error answer
fn assign_limbs(dst: &mut Vec<Limb>, src: &[Limb]) {
    if !try_assign_limbs(dst, src) {
        // Preserve the pre-existing value (the reservation was attempted before any
        // mutation). The exported `void` callers cannot report the failure, so this
        // panic is caught by `guard_ffi` and becomes their ordinary error answer.
        panic!("assign_limbs: allocation failed");
    }
}

/// [`assign_limbs`], answering `false` instead of aborting when the destination
/// must grow and the allocator refuses.
///
/// Growth never goes through `Vec`'s reallocation path. That path may move the
/// allocation and free the old block as part of the reservation, so a secret
/// magnitude would be released before any cleanse could reach it. Instead the
/// replacement is built in a separate fallible allocation, the complete old
/// allocation is cleansed while `dst` still owns it, and only then is the old
/// block swapped out and released. A refused allocation leaves `dst`'s value
/// valid and untouched.
fn try_assign_limbs(dst: &mut Vec<Limb>, src: &[Limb]) -> bool {
    if dst.capacity() < src.len() {
        // The fresh block is empty, so `try_reserve_exact` here cannot release an
        // old allocation; the *destination's* old block is cleansed below before
        // the swap. (Its direct use keeps the allocation-failure seam's coverage
        // unchanged: this site was seam-invisible before the repair too.)
        let mut fresh: Vec<Limb> = Vec::new();
        if fresh.try_reserve_exact(src.len()).is_err() {
            return false;
        }
        fresh.extend_from_slice(src);
        cleanse_storage(dst);
        limbs::release_cleansed(core::mem::replace(dst, fresh));
        return true;
    }
    dst.clear();
    dst.extend_from_slice(src);
    true
}

/// The magnitude and sign of an optional object; `(empty, false)` for null.
///
/// Infallible form for callers on the variable-time public path. The secret-bearing
/// entry points use [`parts_fallible`] so the operand copy's allocation failure is
/// their ordinary error answer.
pub(crate) fn parts(b: Option<&BigNum>) -> (Vec<Limb>, bool) {
    match b {
        Some(b) => (b.d.clone(), b.neg != 0),
        None => (Vec::new(), false),
    }
}

/// [`parts`], answering `None` when the operand copy cannot be allocated.
pub(crate) fn parts_fallible(b: Option<&BigNum>) -> Option<(Vec<Limb>, bool)> {
    match b {
        Some(b) => Some((crate::bn::alloc::try_clone_slice(&b.d)?, b.neg != 0)),
        None => Some((Vec::new(), false)),
    }
}

/// The magnitude of an optional object as a **borrowed** slice; empty for null.
///
/// The constant-time exponentiation entry points use this instead of the
/// length-sized [`parts`] clone: the exponent is copied exactly once, directly
/// from the caller's storage into the public-width staging buffer, so the
/// secret-length allocation and its duplicate copy do not exist. The borrow
/// must end before the output is borrowed; each caller sequences the staging
/// (which copies) ahead of the store.
pub(crate) fn magnitude(b: Option<&BigNum>) -> &[Limb] {
    match b {
        Some(b) => &b.d,
        None => &[],
    }
}

/// A borrowed magnitude whose storage is initialised across a **public fixed
/// width**.
///
/// There are two constructors, and both make the `0..width` range this view
/// exposes initialised by construction rather than by a documented caller
/// precondition:
///
/// * [`zero_extend_storage`] zero-fills an arbitrary magnitude to `width`.
/// * [`FixedWidth::from_stored`] borrows a magnitude that
///   [`store_consttime_fixed`] already left at exactly `width`; the safe slice it
///   borrows *is* the initialised range, so no raw read is involved.
///
/// Either way [`copy_magnitude_fixed_width`] indexes a fully-initialised slice.
pub(crate) struct FixedWidth<'a> {
    /// Exactly `width` limbs, every one initialised.
    limbs: &'a [Limb],
    /// The number of low limbs the copy may consume, at most `limbs.len()`.
    /// Secret-derived when the source is a normalised store (T8); fixed at
    /// `limbs.len()` for a [`store_consttime_fixed`] magnitude, whose spare limbs
    /// are zero. Used only as a constant-time mask input.
    stored_len: usize,
}

impl<'a> FixedWidth<'a> {
    /// A view of a magnitude [`store_consttime_fixed`] left at exactly `width`.
    ///
    /// Safe: the source is the magnitude's own slice, whose length is `width` and
    /// whose every limb is initialised by that store's zero-fill. Returns `None`
    /// for any other length, so a normalised magnitude takes the caller's growing
    /// path instead of being read past its length.
    pub(crate) fn from_stored(dst: &'a BigNum, width: usize) -> Option<FixedWidth<'a>> {
        let limbs: &'a [Limb] = dst.d.as_slice();
        if limbs.len() != width {
            return None;
        }
        Some(FixedWidth {
            limbs,
            stored_len: width,
        })
    }

    /// The initialised public-width storage, `store_consttime`'s `width` limbs.
    pub(crate) fn limbs(&self) -> &'a [Limb] {
        self.limbs
    }

    /// The magnitude's normalised length (possibly secret-derived).
    pub(crate) fn stored_len(&self) -> usize {
        self.stored_len
    }
}

/// Why a [`PublicWidthScalar`] could not be constructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageError {
    /// The source magnitude is wider than the requested public width.
    TooWide,
    /// The fixed-width allocation was refused.
    Refused,
}

/// A secret scalar whose magnitude is stored at a **public** limb width.
///
/// This is the admission boundary for a scalar that later feeds the EC ladder.
/// [`from_bn`](Self::from_bn) reads the caller's stored length exactly once, to
/// copy that many limbs, and then gives the destination a length word equal to
/// the public `width`. Every consumer that reads `d.len()` afterwards therefore
/// reads public geometry rather than a value-derived length: the ladder's setup
/// guard, the blinding `add_fixed_width` calls and the per-bit `BN_is_bit_set`
/// perform no secret-dependent length read. The value and sign are unchanged.
///
/// `BigNum`'s own invariant is "no trailing zero limbs"; a fixed-width scalar
/// deliberately stores zero limbs above the value, which [`FixedWidth`] and the
/// constant-time readers already accept for a [`store_consttime_fixed`]
/// magnitude.
pub(crate) struct PublicWidthScalar {
    value: BigNum,
    width: usize,
}

impl PublicWidthScalar {
    /// Copy `src` into storage whose magnitude length is exactly `width`.
    ///
    /// The single read of `src.d.len()` below is the admission read: the number
    /// of limbs to copy is a property of the secret value, so it is read once,
    /// here. The destination's length comes from the public constant `width`,
    /// so the taint does not propagate into the stored-length word.
    pub(crate) fn from_bn(src: &BigNum, width: usize) -> Result<Self, StageError> {
        let source_len = src.d.len();
        if source_len > width {
            return Err(StageError::TooWide);
        }
        let mut value = crate::bn::alloc::try_zeroed(width, 0u64).ok_or(StageError::Refused)?;
        if source_len != 0 {
            // SAFETY: `value` holds `width >= source_len` initialised limbs and
            // `src.d` holds `source_len` initialised limbs. `value` is a fresh
            // allocation, so the ranges cannot overlap even when a caller stages
            // a scalar from the object it is about to replace.
            unsafe {
                core::ptr::copy_nonoverlapping(src.d.as_ptr(), value.as_mut_ptr(), source_len)
            };
        }
        Ok(PublicWidthScalar {
            value: BigNum {
                d: value,
                neg: src.neg,
                flags: 0,
            },
            width,
        })
    }

    /// Install the staged magnitude into `dst`, preserving `dst`'s own flags.
    ///
    /// The destination's length word is the public width from [`try_zeroed`],
    /// not a value-derived count. `dst` keeps flags such as `BN_FLG_MALLOCED`
    /// that its owner set; the caller sets `BN_FLG_CONSTTIME` as it did before.
    ///
    /// [`try_zeroed`]: crate::bn::alloc::try_zeroed
    pub(crate) fn install(self, dst: &mut BigNum) {
        debug_assert_eq!(self.value.d.len(), self.width);
        dst.d = self.value.d;
        dst.neg = self.value.neg;
    }
}

/// Copy `width` limbs of a secret magnitude into `out` without a branch on the
/// magnitude's (possibly secret-derived) length.
///
/// [`store_consttime`] records a length computed from the result's limbs, so a
/// later `d.len()` is tainted even though its bytes are defined. Every slice
/// operation that tests that length (`get`, indexing, `ad.len() > n`) is then a
/// secret-dependent branch. This helper instead loops over the **public** width
/// and selects each limb with [`constant_time_lt_s`]: limbs at or beyond the
/// stored length contribute zero.
///
/// `src` is a [`FixedWidth`], whose constructor zero-initialised every limb in
/// `0..width`; this function indexes that fully-initialised slice, so it reads no
/// uninitialised capacity and needs no `unsafe` block or caller precondition. It
/// does not allocate.
pub(crate) fn copy_magnitude_fixed_width(out: &mut [Limb], src: &FixedWidth<'_>) -> bool {
    use crate::runtime::constant_time::constant_time_lt_s;

    let limbs = src.limbs();
    if out.len() != limbs.len() {
        return false;
    }
    let len = src.stored_len();
    debug_assert!(
        len <= limbs.len(),
        "a fixed-width magnitude's stored length cannot exceed its public width"
    );
    for (i, slot) in out.iter_mut().enumerate() {
        // `i < len` is evaluated in constant time; `len` may be tainted, so an
        // ordinary comparison here would be the branch this helper exists to
        // avoid. The barriers keep LLVM from folding the mask expression back
        // into a `cmp`/`jae` (which it did before they were added).
        let present = constant_time_lt_s(
            crate::runtime::constant_time::value_barrier(i),
            crate::runtime::constant_time::value_barrier(len),
        ) as Limb;
        // `i < out.len() == limbs.len()`, so this indexes only the initialised
        // public-width storage; no raw read can reach spare capacity.
        *slot = limbs[i] & present;
    }
    true
}

/// Return a view of a `BIGNUM`'s magnitude at `width` limbs, initialising it if
/// needed.
///
/// Two cases, both initialising the exposed range by construction:
/// * a magnitude [`store_consttime_fixed`] left at exactly `width` is borrowed
///   directly — its own slice is the initialised range, so no grow or trim runs;
/// * any other magnitude is zero-extended: `grow_cleansed` writes zeros into
///   `dst.d.len()..width` and `normalise_consttime` trims the recorded length back
///   without moving the bytes. The slice this returns then covers that initialised
///   extent.
///
/// [`copy_magnitude_fixed_width`] reads the result at fixed offsets without a
/// value-dependent index. Returns `None` for a null destination or a magnitude
/// already wider than `width`, which the caller's contract must exclude.
pub(crate) fn zero_extend_storage<'a>(
    dst: Option<&'a mut BigNum>,
    width: usize,
) -> Option<FixedWidth<'a>> {
    let dst = dst?;
    // Fast path: `store_consttime_fixed` already zero-filled the magnitude to
    // exactly `width`, so its own slice is the initialised range and no grow or
    // trim is needed. The length test is on public geometry (`width`) for such a
    // magnitude; a normalised magnitude simply falls through to the growing path.
    if dst.d.len() == width {
        let stored: &'a BigNum = dst;
        return FixedWidth::from_stored(stored, width);
    }
    if dst.d.len() > width {
        return None;
    }
    let d: &'a mut Vec<Limb> = &mut dst.d;
    // `grow_cleansed` zero-initialises `[len..width)` through `resize`; it only
    // allocates when the capacity is short.
    if !limbs::grow_cleansed(d, width) {
        return None;
    }
    // `d.len() == width` here, so this only trims back to the normalised length
    // (no allocation, no value-dependent branch).
    limbs::normalise_consttime(d, width)?;
    let stored_len = d.len();
    // SAFETY: `grow_cleansed` wrote an initialised zero to every limb in
    // `[old_len..width)`, so the whole `0..width` extent is initialised, and
    // `normalise_consttime` only shortened the length — it released nothing and
    // left both the allocation and those bytes intact. The shared borrow is tied
    // to `dst`, so no mutation can invalidate it while the view lives.
    let limbs: &'a [Limb] = unsafe { core::slice::from_raw_parts(d.as_ptr(), width) };
    Some(FixedWidth { limbs, stored_len })
}

/// [`zero_extend_storage`] that leaves the magnitude at `width` limbs and hands
/// back the writable extent.
///
/// The extension zero-initialises `[len, width)` (through the same
/// `grow_cleansed`), so the whole `0..width` extent is initialised storage the
/// caller may both read and overwrite. The length stays at the public `width`
/// instead of being trimmed back, which is what a fixed-width in-place routine
/// needs. The length/growth tests are on the stored length, which the RSA
/// ctgrind harness keeps defined (only magnitude limbs are tainted), so this
/// introduces no value-dependent branch.
///
/// It allocates only when the existing capacity is short. A magnitude produced by
/// [`store_consttime`] at this width already grew to it, so its capacity covers
/// the extension and the normal path allocates nothing. Returns `None` for a null
/// destination or a magnitude already wider than `width`.
pub(crate) fn zero_extend_storage_mut(
    dst: Option<&mut BigNum>,
    width: usize,
) -> Option<&mut [Limb]> {
    let dst = dst?;
    if dst.d.len() > width {
        return None;
    }
    if !limbs::grow_cleansed(&mut dst.d, width) {
        return None;
    }
    Some(&mut dst.d[..])
}

/// [`parts_fallible`] without the operand copy: magnitude borrowed in place, plus
/// the sign.
///
/// Every arithmetic entry point that only *reads* its operands can use this: the
/// slice's last use is the limb operation, which returns an owned vector, and the
/// output is not borrowed until that operation is over. Copying the operand instead
/// costs one heap allocation per operand per call, which is the dominant cost of a
/// field operation (T29 measured 30 950 operand copies in one P-256 signature).
///
/// A caller must still sequence the read before the store: an aliased output would
/// otherwise mutate the storage this slice borrows. The `store`/`store_consttime`
/// call is the last statement of each such function for exactly that reason.
pub(crate) fn parts_borrowed(b: Option<&BigNum>) -> (&[Limb], bool) {
    match b {
        Some(b) => (&b.d, b.neg != 0),
        None => (&[], false),
    }
}

/// Release the magnitude a [`store`] is about to replace, when it is secret storage.
///
/// `store`/`store_consttime` hand the destination a freshly built `Vec`, so the
/// assignment releases the old allocation. `BN_FLG_SECURE` is what marks the crate's
/// secret-material objects (`BN_secure_new`: EC/DSA private scalars, the ECDSA nonce,
/// the ASN.1 private-integer type), and both `BN_clear_free` and `BN_free` cleanse
/// such an allocation on release. Replacing the storage is a release too, so the same
/// obligation applies: without this wipe the limbs of the value being overwritten are
/// handed back to the allocator intact — for the ECDSA nonce, the nonce itself when
/// `k` is overwritten by `k⁻¹`, and a rejected candidate when the range draw retries.
/// [`assign_limbs`] already discharges the obligation on its growth path; this is the
/// assignment path's half of it.
fn cleanse_replaced(dst: &mut BigNum) {
    if (dst.flags & BN_FLG_SECURE) == 0 {
        return;
    }
    cleanse_storage(&mut dst.d);
    #[cfg(test)]
    replace_probe::record();
}

/// Test-only observation seam for [`cleanse_replaced`].
///
/// Records how many times a store wiped the allocation it replaced, so a test can
/// assert that the `BN_FLG_SECURE` decision — not the value or the magnitude's
/// length — is what selects the wipe. Compiled out of every non-test build.
#[cfg(test)]
pub(crate) mod replace_probe {
    use core::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static WIPES: Cell<usize> = const { Cell::new(0) };
    }

    /// Start a fresh observation on this thread.
    pub(crate) fn arm() {
        ARMED.with(|a| a.set(true));
        WIPES.with(|c| c.set(0));
    }

    /// Stop observing and answer how many replacements were cleansed.
    pub(crate) fn disarm() -> usize {
        ARMED.with(|a| a.set(false));
        WIPES.with(Cell::get)
    }

    pub(super) fn record() {
        if ARMED.with(Cell::get) {
            WIPES.with(|c| c.set(c.get() + 1));
        }
    }
}

/// Store a magnitude and sign into an optional destination.
///
/// Answers `false` only for a null destination, which is how the entry points
/// report "no `r` to write to".
#[cfg_attr(test, track_caller)]
pub(crate) fn store(r: Option<&mut BigNum>, mut d: Vec<Limb>, neg: bool) -> bool {
    // The crate's existing secret marks are the only classification used here:
    // a destination the caller marked secure or constant-time is confidential,
    // so a trim of what is stored into it is an implicit-flow source. An
    // unmarked temporary carrying secret bytes is outside this signal and is
    // recorded as a limit of the tripwire, not silently assumed safe.
    #[cfg(test)]
    let secret = r
        .as_ref()
        .is_some_and(|dst| dst.flags & (BN_FLG_SECURE | BN_FLG_CONSTTIME) != 0);
    #[cfg(test)]
    let before = d.len();
    limbs::normalise(&mut d);
    #[cfg(test)]
    if secret {
        crate::bn::implicit_flow::probe::record(core::panic::Location::caller(), d.len() != before);
    }
    match r {
        None => false,
        Some(dst) => {
            cleanse_replaced(dst);
            let zero = d.is_empty();
            dst.d = d;
            dst.neg = if zero { 0 } else { c_int::from(neg) };
            true
        }
    }
}

/// Store a result whose magnitude may be secret, trimming it without a branch.
///
/// This is [`store`] with the trim performed by [`limbs::normalise_consttime`], and
/// with the "is the magnitude zero" test written as a mask rather than an
/// `is_empty()` branch. It exists for the constant-time exponentiation paths:
/// `store`'s `while v.last() == Some(&0)` and `d.is_empty()` both take a
/// secret-dependent branch when the magnitude is a function of a secret.
///
/// `width` is the **public** limb width the magnitude was produced at (the
/// modulus or operand limb count the caller already uses as public geometry).
/// The trim scans exactly `width` limbs, so its cost cannot reveal the result's
/// normalised length even when a variable-time fallback hands over a shorter
/// vector.
///
/// The representation still records the trimmed length, as it must for a
/// normalised `BIGNUM`; see [`limbs::normalise_consttime`] for what remains
/// observable. That residual is deliberate and recorded as T8: a caller that
/// asks for `BN_num_bits`, `BN_bn2bin` or `d.len()` observes the result's bit
/// length, because a fixed-width representation would report a width OpenSSL's
/// normalised `BIGNUM` does not.
#[cfg_attr(test, track_caller)]
pub(crate) fn store_consttime(
    r: Option<&mut BigNum>,
    mut d: Vec<Limb>,
    neg: bool,
    width: usize,
) -> bool {
    // `store_consttime` exists for magnitudes that may be secret (it is the
    // constant-time entry points' store), so this site is always recorded. The
    // event is a source of a secret-derived stored length whether or not this
    // particular value was shorter than `width`.
    #[cfg(test)]
    let before = d.len();
    let Some(keep) = limbs::normalise_consttime(&mut d, width) else {
        // The zero-extension allocation was refused; the magnitude is still ours
        // and may be secret, so cleanse it before the ordinary drop.
        cleanse_storage(&mut d);
        return false;
    };
    #[cfg(test)]
    crate::bn::implicit_flow::probe::record(core::panic::Location::caller(), keep != before);
    match r {
        None => {
            // No destination to receive a secret-derived magnitude: cleanse it
            // rather than let the `Vec` drop release it intact.
            cleanse_storage(&mut d);
            false
        }
        Some(dst) => {
            // The constant-time entry points are exactly where a secret-flagged
            // destination is overwritten (the nonce's `k -> k⁻¹` among them), so the
            // replaced magnitude is cleansed before the assignment releases it.
            cleanse_replaced(dst);
            // All-ones when `keep != 0`, so `neg` survives only for a non-zero
            // magnitude. No comparison is in control position.
            let not_zero = !crate::runtime::constant_time::constant_time_is_zero_s(keep);
            dst.d = d;
            dst.neg = (((neg as usize) & not_zero) & 1) as c_int;
            true
        }
    }
}

/// [`store_consttime`] that leaves the magnitude at the **public width** instead of
/// trimming it.
///
/// The destination keeps `width` limbs, all initialised: a shorter input is
/// zero-extended and a full-width one is left as produced. That is the storage
/// [`FixedWidth::from_stored`] consumes — its safe slice is exactly `width` limbs —
/// so a reader needs no grow/trim pass and performs no length-dependent work. It is
/// used only where the value is read again at that fixed width (the RSA CRT halves
/// and their recombination); public results still go through [`store_consttime`].
///
/// `d.len()` must be **public geometry** (the producer's declared width), not a
/// secret-derived length, so that the extend/refuse tests below are not branches on
/// a secret. Both callers satisfy that: the ladder returns its modulus' limb count
/// and the recombination sum is `n`'s. A magnitude wider than `width` is refused
/// (and cleansed) rather than truncated.
pub(crate) fn store_consttime_fixed(
    r: Option<&mut BigNum>,
    mut d: Vec<Limb>,
    neg: bool,
    width: usize,
) -> bool {
    if d.len() > width {
        cleanse_storage(&mut d);
        return false;
    }
    // `grow_cleansed` writes zeros across `[len, width)` through `resize`, so after
    // this (or immediately, when the input is already at width) every limb in
    // `0..width` is initialised. The length it tests is public at every caller.
    if !limbs::grow_cleansed(&mut d, width) {
        cleanse_storage(&mut d);
        return false;
    }
    match r {
        None => {
            cleanse_storage(&mut d);
            false
        }
        Some(dst) => {
            cleanse_replaced(dst);
            // A zero magnitude has no sign, as [`store_consttime`]'s masked test
            // establishes. The fold visits the whole public width, so the pattern
            // is the same whatever the value.
            let mut acc: Limb = 0;
            for &limb in d.iter() {
                acc |= limb;
            }
            let not_zero = !crate::runtime::constant_time::constant_time_is_zero_s(acc as usize);
            dst.d = d;
            dst.neg = (((neg as usize) & not_zero) & 1) as c_int;
            true
        }
    }
}

/// [`store_consttime_fixed`] for a magnitude that is still held by the
/// secret-bearing owner.
///
/// The source [`SecretBuf`] wipes its allocation in `Drop` on **every** path,
/// including the refusal and allocation-failure arms below. This copies its
/// visible prefix into a destination-owned vector, which
/// [`store_consttime_fixed`] then either moves into `dst` or cleanses on its own
/// failure paths. No secret-derived byte is abandoned uncleansed, and the copy
/// is the same size class the producer previously made when it transferred its
/// result out of its own `SecretBuf`.
///
/// [`SecretBuf`]: crate::runtime::secret::SecretBuf
pub(crate) fn store_consttime_fixed_secret(
    r: Option<&mut BigNum>,
    d: crate::runtime::secret::SecretBuf<Limb>,
    neg: bool,
    width: usize,
) -> bool {
    if d.len() > width {
        // `d` drops and cleanses.
        return false;
    }
    let Some(mut out) = crate::runtime::alloc::try_zeroed(width, 0u64) else {
        // `d` drops and cleanses.
        return false;
    };
    // `d.len() <= width == out.len()`.
    out[..d.len()].copy_from_slice(&d);
    // `store_consttime_fixed` cleanses `out` on every failure path and adopts it
    // on success; `d` is cleansed by its own `Drop` when this frame returns.
    store_consttime_fixed(r, out, neg, width)
}

/// Copy `s` into a NUL-terminated block the caller owns.
///
/// This is the caller-ownership ABI edge: the block is one `CRYPTO_malloc(n, FILE, LINE)`
/// allocation through the crate's allocator seam for `n == bytes.len() + 1` bytes, every byte of
/// that extent is initialised (the payload followed by the terminator), and ownership transfers to
/// the caller when this function returns. This frame keeps no owner, so the caller releases the
/// block exactly once with `OPENSSL_free`/`CRYPTO_free`. The length sum is `checked_add`-guarded;
/// on overflow the module's allocation-failure outcome (NULL) is returned without asking the
/// allocator for a wrapped size.
pub(crate) fn dup_cstring(s: &str) -> *mut c_char {
    let bytes = s.as_bytes();
    let Some(n) = bytes.len().checked_add(1) else {
        return core::ptr::null_mut();
    };
    let p = unsafe {
        // SAFETY: `file` is NULL or a NUL-terminated coordinate valid for the call (a static literal/default, or a precondition established by the calling boundary), so `malloc_request`/the installed hook may read it.
        crate::crypto_abi::CRYPTO_malloc(n, FILE.as_ptr(), LINE)
    };
    if p.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `p` came from `CRYPTO_malloc(n, ..)`, so it owns at least `n`
    // writable bytes and `bytes.len() + 1 == n`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), p.cast::<u8>(), bytes.len());
        *p.cast::<u8>().add(bytes.len()) = 0;
    }
    p.cast()
}

/// Read a NUL-terminated string, replacing invalid UTF-8 rather than failing.
///
/// # Safety
///
/// `p` must be null or point to a NUL-terminated string that stays valid for the
/// call.
pub(crate) unsafe fn from_cstr_lossy(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees `p` is NUL-terminated and readable for the
    // length of the string.
    Some(
        unsafe { core::ffi::CStr::from_ptr(p) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// Hex of the magnitude, with a leading `-` when negative and no leading zero
/// *bytes*; `"0"` for zero. `BN_bn2hex`'s format.
///
/// The authority writes its limbs out byte by byte, so it suppresses leading zero
/// bytes but emits both digits of every byte it keeps: `2` is `"02"` and
/// `0x30000000000000000` is `"030000000000000000"`. A nibble-oriented encoder —
/// the obvious way to write this — drops the leading zero and is a divergence the
/// `RT-BN` court detects on almost every other line.
fn hex_of(b: &BigNum, upper: bool) -> String {
    const UPPER: [u8; 16] = *b"0123456789ABCDEF";
    const LOWER: [u8; 16] = *b"0123456789abcdef";
    let digits = if upper { &UPPER } else { &LOWER };

    let mut out: Vec<u8> = Vec::with_capacity(b.d.len() * 16 + 1);
    if b.neg != 0 {
        out.push(b'-');
    }
    let mut started = false;
    // Limbs high to low, and within a limb the high byte first: the authority's
    // nesting order, which is what the `z` flag advances through.
    for limb in b.d.iter().rev() {
        for shift in (0..8).rev() {
            let byte = ((limb >> (shift * 8)) & 0xff) as u8;
            if !started && byte == 0 {
                continue;
            }
            started = true;
            out.push(digits[(byte >> 4) as usize]);
            out.push(digits[(byte & 0x0f) as usize]);
        }
    }
    if !started {
        out.push(b'0');
    }
    // Every byte pushed is an ASCII hex digit or `-`, so this cannot fail; the
    // fallback keeps the function total rather than unwrapping.
    String::from_utf8(out).unwrap_or_default()
}

/// Decimal digits of the magnitude, by repeated division by `10^19` (the largest
/// power of ten that fits in a limb, so the largest chunk one division can yield).
fn dec_of(b: &BigNum) -> String {
    const CHUNK: u64 = 10_000_000_000_000_000_000;
    let mut s = String::new();
    if b.neg != 0 {
        s.push('-');
    }
    let mut work = b.d.clone();
    let mut parts: Vec<u64> = Vec::new();
    while !work.is_empty() {
        let (q, r) = limbs::div_rem_small(&work, CHUNK);
        parts.push(r);
        work = q;
    }
    match parts.pop() {
        None => s.push('0'),
        Some(top) => {
            s.push_str(&top.to_string());
            for part in parts.iter().rev() {
                s.push_str(&format!("{part:019}"));
            }
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Lifetime
// ---------------------------------------------------------------------------

/// `BIGNUM *BN_new(void)`
///
/// # Safety
///
/// This entry point takes no pointers; it is `unsafe` only because the rest of the
/// `BN_*` surface it belongs to is, and libc-ABI consistency matters more than a
/// per-function exception.
#[no_mangle]
pub unsafe extern "C" fn BN_new() -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        try_new_owned(Vec::new(), 0).unwrap_or(core::ptr::null_mut())
    })
}

/// `BIGNUM *BN_secure_new(void)`
///
/// # Safety
///
/// Takes no pointers; see `BN_new`.
#[no_mangle]
pub unsafe extern "C" fn BN_secure_new() -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        let Some(p) = try_new_owned(Vec::new(), 0) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `p` is a live object this call just created.
        unsafe { (*p).flags |= BN_FLG_SECURE };
        p
    })
}

/// `void BN_free(BIGNUM *a)`
///
/// A null pointer is explicitly allowed and does nothing. An object carrying
/// `BN_FLG_SECURE` has its whole limb allocation cleansed before release, because the
/// authority's `bn_free_d` sends that arm through `OPENSSL_secure_clear_free` even for
/// this non-clearing entry point.
///
/// **An object carrying `BN_FLG_STATIC_DATA` is left completely alone**, which is
/// `crypto/bn/bn_lib.c:224-232`'s first test and the reason the flag exists. In the
/// authority the two tests there are separable — the magnitude is released unless the
/// data is static, and the object itself is released only when it is `BN_FLG_MALLOCED`
/// — but this crate's `BIGNUM` is one box holding both, so a static object's release is
/// *nothing at all*. The objects that reach that arm are `crypto/bn/bn_dh.c`'s
/// thirty-two `ossl_bignum_*` constants, which `ossl_ffc_named_group_set` hands to a
/// `DH` whose own release `BN_free`s them.
///
/// # Safety
///
/// `a` must be null or a `BIGNUM` this library allocated and has not freed.
#[no_mangle]
pub unsafe extern "C" fn BN_free(a: *mut BigNum) {
    guard_ffi((), || {
        if a.is_null() {
            return;
        }
        // SAFETY: by this function's `# Safety` section `a` came from `Box::into_raw`
        // in this module and is not yet freed; this is the only read of the pointer,
        // and it happens before anything is reclaimed.
        if (unsafe { (*a).flags } & BN_FLG_STATIC_DATA) != 0 {
            return;
        }
        // SAFETY: as above, and the flag test just established that this object is not
        // one of the shared constants, so reclaiming the box is exactly what is owed.
        #[cfg(test)]
        live_probe::released();
        // SAFETY: `a` is the live box the check above established, and this is its
        // single reconstruction.
        let mut b = unsafe { Box::from_raw(a) };
        if (b.flags & BN_FLG_SECURE) != 0 {
            cleanse_storage(&mut b.d);
        }
        drop(b);
    });
}

/// `void BN_clear_free(BIGNUM *a)`
///
/// The authority zeroises the limbs first. That is observable only to a program
/// reading freed memory — not a contract — but `BN_clear_free` exists to make the
/// promise, and a custodian does not quietly drop a security promise it can keep.
///
/// **A `BN_FLG_STATIC_DATA` object is not zeroised either**, which is again the
/// authority's own first test: `bn_lib.c:216` skips the limb release *and* the zeroise
/// together, so a shared constant is not scrubbed out from under its other readers.
///
/// # Safety
///
/// As `BN_free`.
#[no_mangle]
pub unsafe extern "C" fn BN_clear_free(a: *mut BigNum) {
    guard_ffi((), || {
        if a.is_null() {
            return;
        }
        // SAFETY: as `BN_free` — the flag is read before the box is reclaimed.
        if (unsafe { (*a).flags } & BN_FLG_STATIC_DATA) != 0 {
            return;
        }
        // SAFETY: as `BN_free` — `a` is a live box this module allocated.
        #[cfg(test)]
        live_probe::released();
        // SAFETY: `a` is the live box the check above established, and this is its
        // single reconstruction.
        let mut b = unsafe { Box::from_raw(a) };
        // The authority clears `a->dmax` limbs, the whole allocation, not `a->top`
        // limbs. `capacity()` is the corresponding extent here.
        cleanse_storage(&mut b.d);
        drop(b);
    });
}

/// `void BN_clear(BIGNUM *a)`
///
/// The authority (`crypto/bn/bn_lib.c:391-401`) cleanses `a->d[0..a->dmax]`, clears
/// `neg` and `top`, and clears `BN_FLG_FIXED_TOP`; other flags are left alone. The
/// allocation is retained, not released. This is the same contract with `capacity()`
/// standing in for `dmax`: the whole limb allocation is zeroed (including spare
/// capacity holding limbs from a previously larger value) before the length is
/// discarded, so a subsequent `BN_free` cannot leave secret residue in the freed block.
///
/// `BN_FLG_CONSTTIME`, `BN_FLG_MALLOCED` and `BN_FLG_STATIC_DATA` survive, which is the
/// authority's own mask. As in the authority, cleansing a `BN_FLG_STATIC_DATA` object
/// mutates shared constant storage; callers must not call this on one.
///
/// # Safety
///
/// `a` must be null or a live, uniquely-owned `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_clear(a: *mut BigNum) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section, and the only
        // read of the pointer.
        if let Some(b) = unsafe { as_mut(a) } {
            cleanse_storage(&mut b.d);
            b.d.clear();
            b.neg = 0;
            b.flags &= !BN_FLG_FIXED_TOP;
        }
    });
}

/// `void BN_zero_ex(BIGNUM *a)` — the function behind the `BN_zero` macro.
///
/// **Recorded strengthening.** The authority's `BN_zero_ex` (`bn_lib.c:1040-1045`) only
/// drops the top and sign and clears `BN_FLG_FIXED_TOP`; it does **not** cleanse the
/// limbs, because the limbs stay reachable through `d` and are cleansed at teardown.
/// Delegating to `BN_clear` zeroes them earlier as well. Value, sign and flags are
/// exactly the authority's; only the storage contents change, which is the safe
/// direction and matters because callers use `BN_zero` on secret temporaries.
///
/// # Safety
///
/// `a` must be null or a live, uniquely-owned `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_zero_ex(a: *mut BigNum) {
    // SAFETY: `BN_clear`'s contract is this function's contract.
    unsafe { BN_clear(a) };
}

/// `const BIGNUM *BN_value_one(void)`
///
/// The authority returns a pointer to a process-wide constant. This returns a
/// fresh object, which differs in that a caller must not free the authority's and
/// must free this one. The difference is recorded as
/// `OBL-BN-VALUE-ONE-IDENTITY` rather than claimed as parity: making it a true
/// static would mean an object with no owner and no way to free it, which is a
/// worse contract than the one the authority is trying to express.
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_value_one() -> *const BigNum {
    guard_ffi(core::ptr::null(), || {
        try_new_owned(vec![1], 0).unwrap_or(core::ptr::null_mut())
    })
}

/// `BIGNUM *BN_dup(const BIGNUM *a)`
///
/// Returns `NULL` for a null input, as the authority does.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_dup(a: *const BigNum) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: null-or-live per this function's `# Safety` section; the only
        // read of the pointer.
        match unsafe { as_ref(a) } {
            None => core::ptr::null_mut(),
            Some(b) => crate::bn::alloc::try_clone_slice(&b.d)
                .and_then(|d| try_new_owned(d, b.neg))
                .unwrap_or(core::ptr::null_mut()),
        }
    })
}

/// `BIGNUM *BN_copy(BIGNUM *a, const BIGNUM *b)`
///
/// `a == b` is a valid authority call and answers `a` unchanged
/// (`bn_lib.c:341-342`'s own early return), so it is handled **before** any borrow of
/// either pointer is formed.
///
/// # Safety
///
/// `a` and `b` must each be null or live.
#[no_mangle]
pub unsafe extern "C" fn BN_copy(a: *mut BigNum, b: *const BigNum) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        if a.cast_const() == b {
            return a;
        }
        // SAFETY: `a` and `b` are null or live, which is this function's `# Safety`
        // section; the only read of either pointer.
        let (dst, src) = unsafe { (as_mut(a), as_ref(b)) };
        match (dst, src) {
            (Some(dst), Some(src)) => {
                if !try_assign_limbs(&mut dst.d, &src.d) {
                    return core::ptr::null_mut();
                }
                dst.neg = src.neg;
                a
            }
            _ => core::ptr::null_mut(),
        }
    })
}

/// `void BN_swap(BIGNUM *a, BIGNUM *b)`
///
/// # Safety
///
/// `a` and `b` must each be null or live, and distinct when both are non-null.
#[no_mangle]
pub unsafe extern "C" fn BN_swap(a: *mut BigNum, b: *mut BigNum) {
    guard_ffi((), || {
        if a == b {
            return;
        }
        // SAFETY: two distinct, live, uniquely-owned objects, so the two mutable
        // borrows cannot alias; the only read of either pointer.
        let (x, y) = unsafe { (as_mut(a), as_mut(b)) };
        if let (Some(x), Some(y)) = (x, y) {
            // Flags travel with the object rather than the value: the authority
            // swaps only the limbs, the top and the sign.
            core::mem::swap(&mut x.d, &mut y.d);
            core::mem::swap(&mut x.neg, &mut y.neg);
        }
    });
}

// ---------------------------------------------------------------------------
// Predicates
// ---------------------------------------------------------------------------

/// `int BN_num_bits(const BIGNUM *a)`
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_num_bits(a: *const BigNum) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => limbs::bit_len(&b.d) as c_int,
            None => 0,
        }
    })
}

/// [`BN_num_bits`] without a branch or a value-dependent loop bound.
///
/// The RSA CRT `smooth` decision compares the two primes' bit lengths. Those are
/// the same for a balanced key, but a scan that stops at the top non-zero limb
/// makes the *path* depend on the top limbs' leading zeros. This form visits
/// every limb under a mask instead. The result is identical to `BN_num_bits`.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
pub(crate) unsafe fn bn_num_bits_consttime(a: *const BigNum) -> c_int {
    // SAFETY: null-or-live per this function's `# Safety` section.
    match unsafe { as_ref(a) } {
        Some(b) => limbs::bit_len_consttime(&b.d) as c_int,
        None => 0,
    }
}

/// `int BN_num_bits_word(BN_ULONG w)`
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_num_bits_word(w: c_ulong) -> c_int {
    guard_ffi(0, || limbs::bit_len_word(w as Limb) as c_int)
}

/// `int BN_is_zero(const BIGNUM *a)`
///
/// The authority dereferences without a null check, so a null argument faults
/// there and answers `1` here. That is a recorded safety divergence, not a
/// reproduced fault.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_is_zero(a: *const BigNum) -> c_int {
    guard_ffi(1, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => c_int::from(limbs::is_zero(&b.d)),
            None => 1,
        }
    })
}

/// `int BN_is_one(const BIGNUM *a)`
///
/// The test is on the value, not on the limb count: a fixed-width magnitude with
/// leading zero limbs (`[1, 0, 0, 0]`) is one exactly as a normalised `[1]` is.
/// The sign is part of the predicate, as it is in the authority's
/// `BN_abs_is_word(a, 1) && !a->neg`: a negative magnitude that happens to equal
/// one answers `0`. (`-1` is reachable: `BN_set_word` then `BN_set_negative`.)
/// A zero magnitude never carries `neg` — every writer either clears it for zero
/// or guards on a non-empty magnitude — so there is no `-0` case to answer.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_is_one(a: *const BigNum) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => c_int::from(limbs::is_word(&b.d, 1) && b.neg == 0),
            None => 0,
        }
    })
}

/// `int BN_is_word(const BIGNUM *a, const BN_ULONG w)`
///
/// Compares the trimmed magnitude with `w`, so a representation that keeps leading
/// zero limbs answers as the normalised value would. The authority's predicate is
/// `BN_abs_is_word(a, w) && (!w || !a->neg)`: a **non-zero** word requires a
/// non-negative value, while the zero word ignores the sign (the authority's own
/// `w == 0` arm, which is the only way a negative zero could be asked about).
/// This crate reproduces both arms; `[1, 0, 0, 0]` with `neg = 1` is not the word.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_is_word(a: *const BigNum, w: c_ulong) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => c_int::from(limbs::is_word(&b.d, w as Limb) && (w == 0 || b.neg == 0)),
            None => 0,
        }
    })
}

/// `int BN_abs_is_word(const BIGNUM *a, const BN_ULONG w)`
///
/// The magnitude word test, and therefore `BN_is_word` on an object whose sign the
/// caller means to ignore. Both now compare the value, not the limb count.
///
/// The sign is deliberately **not** consulted: the authority's `BN_abs_is_word`
/// has no `neg` term, so `BN_abs_is_word(-1, 1)` answers `1` while `BN_is_one(-1)`
/// and `BN_is_word(-1, 1)` answer `0`. It therefore does not delegate to
/// `BN_is_word`, which now carries the sign rule.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_abs_is_word(a: *const BigNum, w: c_ulong) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => c_int::from(limbs::is_word(&b.d, w as Limb)),
            None => 0,
        }
    })
}

/// `int BN_is_odd(const BIGNUM *a)`
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_is_odd(a: *const BigNum) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => c_int::from(!limbs::is_even(&b.d)),
            None => 0,
        }
    })
}

/// `int BN_is_negative(const BIGNUM *a)`
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_is_negative(a: *const BigNum) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => b.neg,
            None => 0,
        }
    })
}

/// `int BN_is_bit_set(const BIGNUM *a, int n)`
///
/// A negative `n` answers `0` rather than reading out of bounds, which is why the
/// parameter is signed in the first place.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_is_bit_set(a: *const BigNum, n: c_int) -> c_int {
    guard_ffi(0, || {
        if n < 0 {
            return 0;
        }
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => c_int::from(limbs::bit(&b.d, n as usize)),
            None => 0,
        }
    })
}

// ---------------------------------------------------------------------------
// Setters and flags
// ---------------------------------------------------------------------------

/// `int BN_set_word(BIGNUM *a, BN_ULONG w)`
///
/// # Safety
///
/// `a` must be null or a live, uniquely-owned `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_set_word(a: *mut BigNum, w: c_ulong) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_mut(a) } {
            Some(b) => {
                // Reuse the allocation the way the authority's `bn_wexpand` does, so a
                // previously secret magnitude is not freed un-cleansed here. Stale
                // limbs above the new top remain in the retained allocation and are
                // cleansed by `BN_clear`/`BN_clear_free` at teardown, exactly as the
                // authority leaves them until `dmax` is cleared.
                //
                // Reserve before clearing: a refused reservation must leave the old
                // value intact, and after it the `push` cannot allocate.
                if w != 0 && b.d.capacity() == 0 && !crate::bn::alloc::try_reserve(&mut b.d, 1) {
                    return 0;
                }
                b.d.clear();
                if w != 0 {
                    b.d.push(w as Limb);
                }
                b.neg = 0;
                1
            }
            None => 0,
        }
    })
}

/// `unsigned long BN_get_word(const BIGNUM *a)`
///
/// Answers `(unsigned long)-1` when the value does not fit, the authority's
/// documented "too large" sentinel.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_get_word(a: *const BigNum) -> c_ulong {
    guard_ffi(c_ulong::MAX, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let b = match unsafe { as_ref(a) } {
            Some(b) => b,
            None => return 0,
        };
        // The fit test is on the value, not on the limb count: a fixed-width
        // magnitude with leading zero limbs fits exactly as the normalised value
        // does.
        match limbs::word_value(&b.d) {
            Some(w) => w as c_ulong,
            None => c_ulong::MAX,
        }
    })
}

/// `int BN_set_bit(BIGNUM *a, int n)`
///
/// # Safety
///
/// `a` must be null or a live, uniquely-owned `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_set_bit(a: *mut BigNum, n: c_int) -> c_int {
    guard_ffi(0, || {
        if n < 0 {
            return 0;
        }
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_mut(a) } {
            Some(b) => c_int::from(limbs::set_bit(&mut b.d, n as usize)),
            None => 0,
        }
    })
}

/// `int BN_clear_bit(BIGNUM *a, int n)`
///
/// Clearing a bit above the value is a no-op that reports success.
///
/// # Safety
///
/// `a` must be null or a live, uniquely-owned `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_clear_bit(a: *mut BigNum, n: c_int) -> c_int {
    guard_ffi(0, || {
        if n < 0 {
            return 0;
        }
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_mut(a) } {
            Some(b) => {
                limbs::clear_bit(&mut b.d, n as usize);
                if b.d.is_empty() {
                    b.neg = 0;
                }
                1
            }
            None => 0,
        }
    })
}

/// `void BN_set_negative(BIGNUM *a, int n)`
///
/// The authority refuses to mark zero negative, and neither does this.
///
/// # Safety
///
/// `a` must be null or a live, uniquely-owned `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_set_negative(a: *mut BigNum, n: c_int) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(b) = unsafe { as_mut(a) } {
            b.neg = if n != 0 && !b.d.is_empty() { 1 } else { 0 };
        }
    });
}

/// `void BN_set_flags(BIGNUM *a, int n)`
///
/// The flag word is opaque here: the bits a caller sets are the bits
/// `BN_get_flags` reads back. The ones this profile can observe are
/// `BN_FLG_CONSTTIME` (`0x04`), which asks constant-time behaviour from several
/// operations, and the internal markers `BN_FLG_STATIC_DATA` (`0x02`) and
/// `BN_FLG_FIXED_TOP` (`0x10`) the authority sets on its NIST prime constants. No
/// behaviour here branches on them yet, which the ledger records rather than
/// implies.
///
/// # Safety
///
/// `a` must be null or a live, uniquely-owned `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_set_flags(a: *mut BigNum, n: c_int) {
    guard_ffi((), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        if let Some(b) = unsafe { as_mut(a) } {
            b.flags |= n;
        }
    });
}

/// `int BN_get_flags(const BIGNUM *a, int n)`
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_get_flags(a: *const BigNum, n: c_int) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => b.flags & n,
            None => 0,
        }
    })
}

/// `void BN_with_flags(BIGNUM *dest, const BIGNUM *b, int flags)`
///
/// **Recorded narrowing.** The authority makes `dest` *alias* `b`'s limb array, so
/// a later write through `dest` is visible through `b`. That trick exists for
/// internal constant-time temporaries; reproducing it needs the limb array owned
/// as a raw pointer with an aliasing flag, and getting that wrong turns a temporary
/// into a double free. This copies the value instead, so `dest` and `b` are
/// independent. Recorded as `OBL-BN-WITH-FLAGS-ALIASING` rather than claimed as
/// parity.
///
/// # Safety
///
/// `dest` and `b` must each be null or live; when both are non-null they must be
/// distinct, or the caller must not rely on the authority's aliasing.
#[no_mangle]
pub unsafe extern "C" fn BN_with_flags(dest: *mut BigNum, b: *const BigNum, flags: c_int) {
    guard_ffi((), || {
        // SAFETY: null-or-live and distinct per this function's `# Safety` section.
        let (dst, src) = unsafe { (as_mut(dest), as_ref(b)) };
        if let (Some(dst), Some(src)) = (dst, src) {
            assign_limbs(&mut dst.d, &src.d);
            dst.neg = src.neg;
            dst.flags = src.flags | flags;
        }
    });
}

/// `int BN_consttime_swap(BN_ULONG condition, BIGNUM *a, BIGNUM *b, unsigned int nwords)`
///
/// Swaps `a` and `b` when `condition` is non-zero, in time independent of it: the
/// loop touches `nwords` limbs of both operands either way and the mask is derived
/// from `condition` without branching.
///
/// # Safety
///
/// `a` and `b` must each be null or live, and distinct when both are non-null.
#[no_mangle]
pub unsafe extern "C" fn BN_consttime_swap(
    condition: c_ulong,
    a: *mut BigNum,
    b: *mut BigNum,
    nwords: c_int,
) {
    guard_ffi((), || {
        if a == b {
            return;
        }
        // SAFETY: two distinct live objects, so the borrows cannot alias; the only
        // read of either pointer.
        let (x, y) = unsafe { (as_mut(a), as_mut(b)) };
        let (x, y) = match (x, y) {
            (Some(x), Some(y)) => (x, y),
            _ => return,
        };
        let mask = 0u64.wrapping_sub((condition != 0) as u64);
        let n = nwords.max(0) as usize;
        // Both operands may be secret. Ensure capacity through the separate
        // allocation path first; the `resize`s below then cannot reallocate, so no
        // old block is released before it can be cleansed.
        if !limbs::reserve_cleansed(&mut x.d, n) || !limbs::reserve_cleansed(&mut y.d, n) {
            // The authority's `BN_consttime_swap` also returns without swapping
            // when `bn_wexpand` fails.
            return;
        }
        x.d.resize(x.d.len().max(n), 0);
        y.d.resize(y.d.len().max(n), 0);
        for i in 0..n {
            let t = (x.d[i] ^ y.d[i]) & mask;
            x.d[i] ^= t;
            y.d[i] ^= t;
        }
        limbs::normalise(&mut x.d);
        limbs::normalise(&mut y.d);
        let t = ((x.neg as u64) ^ (y.neg as u64)) & mask;
        x.neg = ((x.neg as u64) ^ t) as c_int;
        y.neg = ((y.neg as u64) ^ t) as c_int;
    });
}

// ---------------------------------------------------------------------------
// Conversions
// ---------------------------------------------------------------------------

/// Decode big- or little-endian bytes into an optional destination, clearing the
/// sign because a byte string is a magnitude.
///
/// The limbs are accumulated straight from `bytes` in least-significant-first
/// order. The big-endian arm used to materialise a reversed byte vector first and
/// read that; the vector had no reader other than this loop, so it was a pure
/// per-call temporary (PFP-24: one of `BN_bin2bn`'s two allocations per call).
/// Indexing `bytes[n - 1 - i]` visits exactly the indices the reversed vector did,
/// and `little` is a constant at every call site, so the branch folds away — no
/// value-dependent branch, no length-dependent access that the old copy did not
/// already make.
fn from_bytes(bytes: &[u8], bn: Option<&mut BigNum>, little: bool) -> bool {
    let Some(mut d) = crate::bn::alloc::try_zeroed(bytes.len() / 8 + 1, 0u64) else {
        return false;
    };
    let n = bytes.len();
    let mut acc: u128 = 0;
    let mut have = 0usize;
    let mut used = 0usize;
    for i in 0..n {
        let byte = if little { bytes[i] } else { bytes[n - 1 - i] };
        acc |= (byte as u128) << (8 * have);
        have += 1;
        if have == 8 {
            d[used] = acc as Limb;
            used += 1;
            acc = 0;
            have = 0;
        }
    }
    if have != 0 {
        d[used] = acc as Limb;
        used += 1;
    }
    d.truncate(used);
    store(bn, d, false)
}

/// Write a magnitude stored at a **public fixed width** as exactly `out.len()`
/// bytes, most significant first unless `little`, zero padded on the
/// insignificant side.
///
/// Unlike [`to_bytes`], this walks every limb of `v` at the public width and never
/// scans for the value's top limb: neither the byte index nor the read depends on
/// a limb's content. `v` is the initialised slice a [`FixedWidth`] exposes, and the
/// caller establishes the public geometry — `out.len() <= v.len() * 8` and every bit
/// of the top limb at or above `out.len() * 8` is zero (the value fits). A byte never
/// straddles a limb because a byte offset is a multiple of eight bits and eight
/// divides `Limb`'s width, so each byte is a pure shift of one limb.
pub(crate) fn to_bytes_fixed(v: &[Limb], out: &mut [u8], little: bool) {
    let n = out.len();
    for (i, byte) in out.iter_mut().enumerate() {
        let bitpos = if little { i * 8 } else { (n - 1 - i) * 8 };
        // The limb index, the shift and whether the index is in range all depend on
        // `i`, `n` and `v.len()` — public geometry — never on a limb's value.
        *byte = v.get(bitpos / 64).map_or(0, |l| (l >> (bitpos % 64)) as u8);
    }
}

/// Write the magnitude as `out.len()` bytes, most significant first unless
/// `little`, zero padded on the insignificant side.
fn to_bytes(v: &[Limb], out: &mut [u8], little: bool) {
    let n = out.len();
    for (i, byte) in out.iter_mut().enumerate() {
        let bitpos = if little { i * 8 } else { (n - 1 - i) * 8 };
        *byte = match v.get(bitpos / 64) {
            Some(&l) => (l >> (bitpos % 64)) as u8,
            None => 0,
        };
    }
}

/// The optional object an `int len` byte string names, or `None` when the arguments
/// cannot describe one.
///
/// # Safety
///
/// `s` must point to at least `len` readable bytes when `len` is positive.
unsafe fn bytes_arg<'a>(s: *const u8, len: c_int) -> Option<&'a [u8]> {
    if len < 0 || (s.is_null() && len != 0) {
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    // SAFETY: the caller's contract is exactly that `s` covers `len` bytes, and
    // `len` is positive here.
    Some(unsafe { core::slice::from_raw_parts(s, len as usize) })
}

/// `BIGNUM *BN_bin2bn(const unsigned char *s, int len, BIGNUM *ret)`
///
/// # Safety
///
/// `s` must point to at least `len` readable bytes when `len` is positive; `ret`
/// must be null or a live, uniquely-owned `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_bin2bn(s: *const u8, len: c_int, ret: *mut BigNum) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: both arguments' contracts are this function's `# Safety` section.
        let (bytes, dst) = unsafe { (bytes_arg(s, len), as_mut(ret)) };
        let bytes = match bytes {
            Some(b) => b,
            None => return core::ptr::null_mut(),
        };
        if ret.is_null() {
            let Some(fresh) = try_new_owned(Vec::new(), 0) else {
                return core::ptr::null_mut();
            };
            // SAFETY: `fresh` is a live object this function owns.
            if !unsafe { as_mut(fresh) }.is_some_and(|d| from_bytes(bytes, Some(d), false)) {
                // SAFETY: `fresh` is this call's own object and was never handed out.
                unsafe { BN_free(fresh) };
                return core::ptr::null_mut();
            }
            return fresh;
        }
        if from_bytes(bytes, dst, false) {
            ret
        } else {
            core::ptr::null_mut()
        }
    })
}

/// `BIGNUM *BN_lebin2bn(const unsigned char *s, int len, BIGNUM *ret)`
///
/// # Safety
///
/// As `BN_bin2bn`.
#[no_mangle]
pub unsafe extern "C" fn BN_lebin2bn(s: *const u8, len: c_int, ret: *mut BigNum) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: both arguments' contracts are this function's `# Safety` section.
        let (bytes, dst) = unsafe { (bytes_arg(s, len), as_mut(ret)) };
        let bytes = match bytes {
            Some(b) => b,
            None => return core::ptr::null_mut(),
        };
        if ret.is_null() {
            let Some(fresh) = try_new_owned(Vec::new(), 0) else {
                return core::ptr::null_mut();
            };
            // SAFETY: `fresh` is a live object this function owns.
            if !unsafe { as_mut(fresh) }.is_some_and(|d| from_bytes(bytes, Some(d), true)) {
                // SAFETY: `fresh` is this call's own object and was never handed out.
                unsafe { BN_free(fresh) };
                return core::ptr::null_mut();
            }
            return fresh;
        }
        if from_bytes(bytes, dst, true) {
            ret
        } else {
            core::ptr::null_mut()
        }
    })
}

/// Decompose a two's-complement byte string as `(magnitude, negative)`, with the
/// magnitude in big-endian order and no sign extension.
///
/// `little` selects where the sign lives: the authority reads a little-endian string
/// most-significant byte last, so the sign is the top bit of the *final* byte.
fn signed_magnitude(bytes: &[u8], little: bool) -> (Vec<u8>, bool) {
    let mut ordered: Vec<u8> = bytes.to_vec();
    if little {
        ordered.reverse();
    }
    // `ordered` is big-endian from here, so its first byte carries the sign.
    let negative = ordered.first().is_some_and(|b| b & 0x80 != 0);
    if negative {
        for byte in ordered.iter_mut() {
            *byte = !*byte;
        }
        let mut carry = 1u16;
        for byte in ordered.iter_mut().rev() {
            let t = *byte as u16 + carry;
            *byte = t as u8;
            carry = t >> 8;
        }
    }
    (ordered, negative)
}

/// Place a two's-complement decode into a fresh object when `ret` is null, or into
/// `ret` otherwise — the allocation contract `BN_bin2bn` and its signed relatives
/// share, and the reason a null `ret` is not an error.
///
/// # Safety
///
/// `ret` must be null or a live, uniquely-owned `BIGNUM`.
unsafe fn signed_store(magnitude: &[u8], negative: bool, ret: *mut BigNum) -> *mut BigNum {
    let target = if ret.is_null() {
        new_owned(Vec::new(), 0)
    } else {
        ret
    };
    // SAFETY: the caller guarantees `ret` is null or live and uniquely owned, and
    // `target` is `ret` when it is not null and a fresh object otherwise.
    let Some(d) = (unsafe { as_mut(target) }) else {
        return core::ptr::null_mut();
    };
    if !from_bytes(magnitude, Some(d), false) {
        if ret.is_null() {
            // SAFETY: `target` is the fresh object this call allocated.
            unsafe { BN_free(target) };
        }
        return core::ptr::null_mut();
    }
    if negative && !d.d.is_empty() {
        d.neg = 1;
    }
    target
}

/// `BIGNUM *BN_native2bn(const unsigned char *s, int len, BIGNUM *ret)`
///
/// The native byte order of this target is little-endian, which is what the
/// authority's own `BN_native2bn` compiles to here.
///
/// # Safety
///
/// As `BN_bin2bn`.
#[no_mangle]
pub unsafe extern "C" fn BN_native2bn(s: *const u8, len: c_int, ret: *mut BigNum) -> *mut BigNum {
    // SAFETY: `BN_lebin2bn`'s contract is this function's contract on this target.
    unsafe { BN_lebin2bn(s, len, ret) }
}

/// `int BN_bn2bin(const BIGNUM *a, unsigned char *to)`
///
/// Writes the **magnitude** in big-endian order, exactly `BN_num_bytes`
/// (= `(BN_num_bits + 7) / 8`) bytes; the caller must have sized `to` for that.
///
/// # Safety
///
/// `a` must be null or live; `to` must point to at least `(BN_num_bits(a) + 7) / 8`
/// writable bytes when that count is non-zero, and may be null when it is zero.
#[no_mangle]
pub unsafe extern "C" fn BN_bn2bin(a: *const BigNum, to: *mut u8) -> c_int {
    guard_ffi(-1, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let b = match unsafe { as_ref(a) } {
            Some(b) => b,
            None => return -1,
        };
        let n = limbs::bit_len(&b.d).div_ceil(8);
        if n == 0 {
            return 0;
        }
        if to.is_null() {
            return -1;
        }
        // SAFETY: the caller guarantees `to` holds `n` writable bytes and
        // `n > 0`, so the slice is non-empty and valid.
        let out = unsafe { core::slice::from_raw_parts_mut(to, n) };
        to_bytes(&b.d, out, false);
        n as c_int
    })
}

/// Write the magnitude into `tolen` bytes, big-endian unless `little`, zero padded.
/// `None` when the value does not fit, which the entry points report as `-1`.
///
/// # Safety
///
/// `to` must point to at least `tolen` writable bytes when `tolen` is positive.
unsafe fn padded_bytes(a: *const BigNum, to: *mut u8, tolen: c_int, little: bool) -> Option<c_int> {
    if tolen < 0 {
        return None;
    }
    // SAFETY: null-or-live per the caller's contract.
    let b = unsafe { as_ref(a) }?;
    if limbs::bit_len(&b.d).div_ceil(8) > tolen as usize {
        return None;
    }
    if tolen > 0 {
        if to.is_null() {
            return None;
        }
        // SAFETY: the caller guarantees `to` holds `tolen` writable bytes.
        let out = unsafe { core::slice::from_raw_parts_mut(to, tolen as usize) };
        to_bytes(&b.d, out, little);
    }
    Some(tolen)
}

/// `int BN_bn2binpad(const BIGNUM *a, unsigned char *to, int tolen)`
///
/// # Safety
///
/// `a` must be null or live; `to` must point to at least `tolen` writable bytes
/// when `tolen` is positive.
#[no_mangle]
pub unsafe extern "C" fn BN_bn2binpad(a: *const BigNum, to: *mut u8, tolen: c_int) -> c_int {
    guard_ffi(-1, || {
        // SAFETY: both arguments' contracts are this function's `# Safety` section.
        unsafe { padded_bytes(a, to, tolen, false) }.unwrap_or(-1)
    })
}

/// `int BN_bn2lebinpad(const BIGNUM *a, unsigned char *to, int tolen)`
///
/// # Safety
///
/// As `BN_bn2binpad`.
#[no_mangle]
pub unsafe extern "C" fn BN_bn2lebinpad(a: *const BigNum, to: *mut u8, tolen: c_int) -> c_int {
    guard_ffi(-1, || {
        // SAFETY: both arguments' contracts are this function's `# Safety` section.
        unsafe { padded_bytes(a, to, tolen, true) }.unwrap_or(-1)
    })
}

/// `int BN_bn2nativepad(const BIGNUM *a, unsigned char *to, int tolen)`
///
/// # Safety
///
/// As `BN_bn2binpad`.
#[no_mangle]
pub unsafe extern "C" fn BN_bn2nativepad(a: *const BigNum, to: *mut u8, tolen: c_int) -> c_int {
    // SAFETY: `BN_bn2lebinpad`'s contract is this function's contract on this
    // little-endian target.
    unsafe { BN_bn2lebinpad(a, to, tolen) }
}

/// `char *BN_bn2hex(const BIGNUM *a)` — uppercase hex, allocated by
/// `CRYPTO_malloc` so a caller frees it with `OPENSSL_free`.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_bn2hex(a: *const BigNum) -> *mut c_char {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => dup_cstring(&hex_of(b, true)),
            None => core::ptr::null_mut(),
        }
    })
}

/// `char *BN_bn2dec(const BIGNUM *a)` — decimal, allocated by `CRYPTO_malloc`.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_bn2dec(a: *const BigNum) -> *mut c_char {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        match unsafe { as_ref(a) } {
            Some(b) => dup_cstring(&dec_of(b)),
            None => core::ptr::null_mut(),
        }
    })
}

/// Parse `digits` in `radix` into the object `*a` names, allocating when it is
/// null. Answers the number of characters consumed, or `0`, which is the
/// authority's contract and what lets a caller walk a concatenated string.
fn parse_into(a: *mut *mut BigNum, text: &str, radix: u32) -> c_int {
    let bytes = text.as_bytes();
    let neg = bytes.first() == Some(&b'-');
    let mut end = usize::from(neg);
    let start = end;
    while end < bytes.len() && (bytes[end] as char).is_digit(radix) {
        end += 1;
    }
    if end == start {
        return 0;
    }
    let mut d: Vec<Limb> = Vec::new();
    for c in text[start..end].chars() {
        let Some(v) = c.to_digit(radix) else {
            return 0;
        };
        if radix == 16 {
            // Four bits per digit, so the limbs can be filled by a shift rather
            // than by a general multiply-and-add.
            let mut carry = v as u64;
            for limb in d.iter_mut() {
                let t = ((*limb as u128) << 4) | (carry as u128);
                *limb = t as u64;
                carry = (t >> 64) as u64;
            }
            if carry != 0 {
                d.push(carry);
            }
        } else {
            d = limbs::add(&limbs::mul(&d, &[radix as u64]), &[v as u64]);
        }
    }
    // SAFETY: the caller guarantees `a` is a writable out-parameter, which the
    // `# Safety` section of the entry point that calls this states.
    let slot = match unsafe { a.as_mut() } {
        Some(slot) => slot,
        None => return 0,
    };
    if slot.is_null() {
        *slot = new_owned(d, c_int::from(neg));
    } else {
        // SAFETY: `*slot` is a live object the caller owns, so filling it in is
        // the documented "reuse this object" behaviour of `BN_hex2bn`/`BN_dec2bn`.
        let Some(dst) = (unsafe { as_mut(*slot) }) else {
            return 0;
        };
        if !store(Some(dst), d, neg) {
            return 0;
        }
    }
    end as c_int
}

/// `int BN_hex2bn(BIGNUM **a, const char *str)`
///
/// # Safety
///
/// `str` must be a NUL-terminated C string; `a` must point to a writable
/// `*mut BIGNUM` whose current value is null or a live object.
#[no_mangle]
pub unsafe extern "C" fn BN_hex2bn(a: *mut *mut BigNum, str: *const c_char) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller guarantees `str` is a NUL-terminated string.
        match unsafe { from_cstr_lossy(str) } {
            Some(t) => parse_into(a, &t, 16),
            None => 0,
        }
    })
}

/// `int BN_dec2bn(BIGNUM **a, const char *str)`
///
/// # Safety
///
/// As `BN_hex2bn`.
#[no_mangle]
pub unsafe extern "C" fn BN_dec2bn(a: *mut *mut BigNum, str: *const c_char) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller guarantees `str` is a NUL-terminated string.
        match unsafe { from_cstr_lossy(str) } {
            Some(t) => parse_into(a, &t, 10),
            None => 0,
        }
    })
}

/// `int BN_asc2bn(BIGNUM **a, const char *str)`
///
/// Accepts `0x`/`0X` hex or decimal; that prefix is the only difference from the
/// two radix-specific parsers.
///
/// # Safety
///
/// As `BN_hex2bn`.
#[no_mangle]
pub unsafe extern "C" fn BN_asc2bn(a: *mut *mut BigNum, str: *const c_char) -> c_int {
    guard_ffi(0, || {
        // SAFETY: the caller guarantees `str` is a NUL-terminated string.
        let text = match unsafe { from_cstr_lossy(str) } {
            Some(t) => t,
            None => return 0,
        };
        let sign = if text.starts_with('-') { "-" } else { "" };
        let body = text.strip_prefix('-').unwrap_or(&text);
        // The authority tests the first two characters after an optional sign —
        // `p[0] == '0' && (p[1] == 'x' || p[1] == 'X')` — so `"0x"` alone is a hex
        // parse of the empty string, which fails, rather than a decimal parse of
        // `"0x"`. Matching that test rather than a length check keeps the edge
        // cases identical.
        let radix = if body.starts_with("0x") || body.starts_with("0X") {
            16
        } else {
            10
        };
        let parsed = if radix == 16 {
            parse_into(a, &format!("{sign}{}", &body[2..]), 16)
        } else {
            parse_into(a, &text, 10)
        };
        // `BN_asc2bn` answers 1 or 0, unlike `BN_hex2bn`/`BN_dec2bn`, which answer
        // the number of digits consumed. Returning that count is a divergence the
        // court sees on every successful call.
        if parsed == 0 {
            0
        } else {
            1
        }
    })
}

/// The authority's MPI wire form: a four-byte big-endian byte count, the magnitude
/// bytes (with a leading zero byte when the top bit is set), then a sign byte when
/// the value is negative.
fn mpi_encode(b: &BigNum) -> Vec<u8> {
    let bits = limbs::bit_len(&b.d);
    let nbytes = bits.div_ceil(8);
    let pad = usize::from(bits > 0 && bits.is_multiple_of(8));
    let neg = b.neg != 0;
    let mut out = Vec::with_capacity(4 + nbytes + pad + usize::from(neg));
    out.extend_from_slice(&((nbytes + pad) as u32).to_be_bytes());
    out.resize(4 + pad, 0);
    if nbytes > 0 {
        let at = out.len();
        out.resize(at + nbytes, 0);
        to_bytes(&b.d, &mut out[at..], false);
    }
    if neg {
        out.push(0xFF);
    }
    out
}

/// `int BN_bn2mpi(const BIGNUM *a, unsigned char *to)`
///
/// With a null `to` this answers the number of bytes a write would take, which is
/// the authority's size-query protocol.
///
/// # Safety
///
/// `a` must be null or live; `to` must be null or point to at least as many
/// writable bytes as the size query reports.
#[no_mangle]
pub unsafe extern "C" fn BN_bn2mpi(a: *const BigNum, to: *mut u8) -> c_int {
    guard_ffi(-1, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let b = match unsafe { as_ref(a) } {
            Some(b) => b,
            None => return -1,
        };
        let encoded = mpi_encode(b);
        if to.is_null() {
            return encoded.len() as c_int;
        }
        // SAFETY: the caller guarantees `to` covers the size query's answer, which
        // is `encoded.len()`.
        let out = unsafe { core::slice::from_raw_parts_mut(to, encoded.len()) };
        out.copy_from_slice(&encoded);
        encoded.len() as c_int
    })
}

/// `BIGNUM *BN_mpi2bn(const unsigned char *s, int len, BIGNUM *ret)`
///
/// # Safety
///
/// `s` must point to at least `len` readable bytes when `len` is positive; `ret`
/// must be null or live and uniquely owned.
#[no_mangle]
pub unsafe extern "C" fn BN_mpi2bn(s: *const u8, len: c_int, ret: *mut BigNum) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: both arguments' contracts are this function's `# Safety` section.
        let bytes = match unsafe { bytes_arg(s, len) } {
            Some(b) => b,
            None => return core::ptr::null_mut(),
        };
        if bytes.len() < 4 {
            return core::ptr::null_mut();
        }
        let nbytes = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if 4 + nbytes > bytes.len() {
            return core::ptr::null_mut();
        }
        let neg = 4 + nbytes < bytes.len() && bytes[bytes.len() - 1] != 0;
        let fresh = new_owned(Vec::new(), 0);
        // SAFETY: `fresh` is a live object this function owns.
        let Some(dst) = (unsafe { as_mut(fresh) }) else {
            return core::ptr::null_mut();
        };
        if !from_bytes(&bytes[4..4 + nbytes], Some(dst), false) {
            // SAFETY: `fresh` is live and this function is dropping it.
            unsafe { BN_free(fresh) };
            return core::ptr::null_mut();
        }
        if neg && !dst.d.is_empty() {
            dst.neg = 1;
        }
        if ret.is_null() {
            fresh
        } else {
            // SAFETY: `ret` is null or live and uniquely owned per the contract.
            let moved = unsafe { as_mut(ret) };
            let ok = moved.is_some_and(|m| store(Some(m), dst.d.clone(), dst.neg != 0));
            // SAFETY: `fresh` is live and this function is dropping it.
            unsafe { BN_free(fresh) };
            if ok {
                ret
            } else {
                core::ptr::null_mut()
            }
        }
    })
}

/// `BIGNUM *BN_signed_bin2bn(const unsigned char *s, int len, BIGNUM *ret)` — the
/// input is read as a two's-complement big-endian integer.
///
/// # Safety
///
/// As `BN_bin2bn`.
#[no_mangle]
pub unsafe extern "C" fn BN_signed_bin2bn(
    s: *const u8,
    len: c_int,
    ret: *mut BigNum,
) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: both arguments' contracts are this function's `# Safety` section.
        let bytes = match unsafe { bytes_arg(s, len) } {
            Some(b) => b,
            None => return core::ptr::null_mut(),
        };
        let (magnitude, negative) = signed_magnitude(bytes, false);
        // SAFETY: `ret` is null or live and uniquely owned per this function's
        // `# Safety` section.
        unsafe { signed_store(&magnitude, negative, ret) }
    })
}

/// `BIGNUM *BN_signed_lebin2bn(const unsigned char *s, int len, BIGNUM *ret)` — the
/// bytes are a two's-complement integer with the **most significant byte last**.
///
/// # Safety
///
/// As `BN_bin2bn`.
#[no_mangle]
pub unsafe extern "C" fn BN_signed_lebin2bn(
    s: *const u8,
    len: c_int,
    ret: *mut BigNum,
) -> *mut BigNum {
    guard_ffi(core::ptr::null_mut(), || {
        // SAFETY: both arguments' contracts are this function's `# Safety` section.
        let bytes = match unsafe { bytes_arg(s, len) } {
            Some(b) => b,
            None => return core::ptr::null_mut(),
        };
        let (magnitude, negative) = signed_magnitude(bytes, true);
        // SAFETY: `ret` is null or live and uniquely owned per this function's
        // `# Safety` section.
        unsafe { signed_store(&magnitude, negative, ret) }
    })
}

/// `BIGNUM *BN_signed_native2bn(const unsigned char *s, int len, BIGNUM *ret)`
///
/// # Safety
///
/// As `BN_bin2bn`.
#[no_mangle]
pub unsafe extern "C" fn BN_signed_native2bn(
    s: *const u8,
    len: c_int,
    ret: *mut BigNum,
) -> *mut BigNum {
    // SAFETY: `BN_signed_lebin2bn`'s contract is this function's contract on this
    // little-endian target.
    unsafe { BN_signed_lebin2bn(s, len, ret) }
}

/// Write the two's-complement form of `b` into `tolen` bytes, big-endian unless
/// `little`. `None` when the value cannot fit.
///
/// ## The fit rule is not `BN_num_bytes <= tolen`
///
/// A signed representation needs `n + ext` bytes, not `n`, where `n` is the magnitude's
/// byte count and `ext` compensates for the top byte of a two's-complement value being
/// read as a sign. The authority's `bn2binpad` computes it as
///
/// ```c
/// ext = (n * 8 == n8) ? !a->neg : a->neg;
/// ```
///
/// so one extra byte is required when the magnitude occupies its top byte exactly and the
/// value is non-negative (`0x80` cannot be stored in one byte, because `0x80` there means
/// `-128`), or when the magnitude does *not* occupy its top byte exactly and the value is
/// negative (`-1` needs two bytes: `0xff` is refused, `0xffff` accepted). This module
/// used to refuse only when `BN_num_bytes(a) > tolen`, which accepted five destinations
/// the authority refuses — `-1`, `0x80`, `-0x0102`, `0xffff` and each of them one byte
/// short, plus `0` into a zero-length destination. `RT-BN` now sweeps every combination of
/// value and `tolen`, which is what found it.
///
/// # Safety
///
/// `to` must point to at least `tolen` writable bytes when `tolen` is positive.
unsafe fn signed_bytes(b: &BigNum, to: *mut u8, tolen: c_int, little: bool) -> Option<c_int> {
    if tolen < 0 {
        return None;
    }
    let n8 = limbs::bit_len(&b.d);
    let n = n8.div_ceil(8);
    // `n8 == 0` (a zero magnitude) makes `n * 8 == n8` true, so `ext` is 1 and a zero
    // still needs one byte. That is the authority's answer for `tolen == 0` as well.
    let ext = if n * 8 == n8 {
        usize::from(b.neg == 0)
    } else {
        usize::from(b.neg != 0)
    };
    if n + ext > tolen as usize {
        return None;
    }
    if tolen > 0 {
        if to.is_null() {
            return None;
        }
        // SAFETY: the caller guarantees `tolen` writable bytes at `to`.
        let out = unsafe { core::slice::from_raw_parts_mut(to, tolen as usize) };
        to_bytes(&b.d, out, little);
        if b.neg != 0 {
            // Negate in place: invert every byte of the representation, then add
            // one, propagating the carry from the least significant byte.
            for byte in out.iter_mut() {
                *byte = !*byte;
            }
            let order: Vec<usize> = if little {
                (0..out.len()).collect()
            } else {
                (0..out.len()).rev().collect()
            };
            let mut carry = 1u16;
            for i in order {
                let t = out[i] as u16 + carry;
                out[i] = t as u8;
                carry = t >> 8;
            }
        }
    }
    Some(tolen)
}

/// `int BN_signed_bn2bin(const BIGNUM *a, unsigned char *to, int tolen)`
///
/// # Safety
///
/// `a` must be null or live; `to` must point to at least `tolen` writable bytes
/// when `tolen` is positive.
#[no_mangle]
pub unsafe extern "C" fn BN_signed_bn2bin(a: *const BigNum, to: *mut u8, tolen: c_int) -> c_int {
    guard_ffi(-1, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let b = match unsafe { as_ref(a) } {
            Some(b) => b,
            None => return -1,
        };
        // SAFETY: the caller guarantees `tolen` writable bytes at `to`.
        unsafe { signed_bytes(b, to, tolen, false) }.unwrap_or(-1)
    })
}

/// `int BN_signed_bn2lebin(const BIGNUM *a, unsigned char *to, int tolen)`
///
/// # Safety
///
/// As `BN_signed_bn2bin`.
#[no_mangle]
pub unsafe extern "C" fn BN_signed_bn2lebin(a: *const BigNum, to: *mut u8, tolen: c_int) -> c_int {
    guard_ffi(-1, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let b = match unsafe { as_ref(a) } {
            Some(b) => b,
            None => return -1,
        };
        // SAFETY: the caller guarantees `tolen` writable bytes at `to`.
        unsafe { signed_bytes(b, to, tolen, true) }.unwrap_or(-1)
    })
}

/// `int BN_signed_bn2native(const BIGNUM *a, unsigned char *to, int tolen)`
///
/// # Safety
///
/// As `BN_signed_bn2bin`.
#[no_mangle]
pub unsafe extern "C" fn BN_signed_bn2native(a: *const BigNum, to: *mut u8, tolen: c_int) -> c_int {
    // SAFETY: `BN_signed_bn2lebin`'s contract is this function's contract here.
    unsafe { BN_signed_bn2lebin(a, to, tolen) }
}

// ---------------------------------------------------------------------------
// Printing
// ---------------------------------------------------------------------------

/// `int BN_print(BIO *fp, const BIGNUM *a)` — lowercase hex through the BIO layer,
/// so it inherits the BIO's retry and error behaviour rather than writing to a
/// descriptor directly.
///
/// # Safety
///
/// `fp` must be null or a live `BIO`; `a` must be null or a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_print(fp: *mut crate::runtime::bio::Bio, a: *const BigNum) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let b = match unsafe { as_ref(a) } {
            Some(b) => b,
            None => return 0,
        };
        let s = hex_of(b, false);
        // SAFETY: `fp` is null or a live BIO, and `s` outlives the call.
        let n = unsafe { crate::runtime::bio::BIO_write(fp, s.as_ptr().cast(), s.len() as c_int) };
        c_int::from(n == s.len() as c_int)
    })
}

/// `int BN_print_fp(FILE *fp, const BIGNUM *a)`
///
/// # Safety
///
/// `fp` must be null or a live `FILE`; `a` must be null or a live `BIGNUM`.
#[no_mangle]
pub unsafe extern "C" fn BN_print_fp(
    fp: *mut crate::runtime::bio::sys::FILE,
    a: *const BigNum,
) -> c_int {
    guard_ffi(0, || {
        // SAFETY: null-or-live per this function's `# Safety` section.
        let b = match unsafe { as_ref(a) } {
            Some(b) => b,
            None => return 0,
        };
        if fp.is_null() {
            return 0;
        }
        let s = hex_of(b, false);
        // SAFETY: `fp` is non-null and the caller guarantees it is a live `FILE`;
        // `s` outlives the call. The authority writes with `fputs`.
        let n = unsafe { crate::runtime::bio::sys::fwrite(s.as_ptr().cast(), 1, s.len(), fp) };
        c_int::from(n == s.len())
    })
}

/// `char *BN_options(void)` — a build-configuration string. The authority answers
///
/// # Safety
///
/// Takes no pointers.
///
/// a `BN_LLONG`-style description of how it was compiled. This answers the same
/// kind of description of *this* implementation's limb width, because a caller
/// using it to pick a code path must be told the truth about the build in front of
/// it, not about the build it would have been linked against otherwise.
#[no_mangle]
pub unsafe extern "C" fn BN_options() -> *mut c_char {
    guard_ffi(core::ptr::null_mut(), || {
        c"bn(64,64)".as_ptr() as *mut c_char
    })
}

/// `int BN_security_bits(int L, int N)` — the security strength the authority
/// attributes to a modulus of `L` bits with `N`-bit subgroups. These thresholds are
/// contract: a caller uses the answer to decide whether a key is strong enough.
///
/// # Safety
///
/// Takes no pointers.
#[no_mangle]
pub unsafe extern "C" fn BN_security_bits(l: c_int, n: c_int) -> c_int {
    guard_ffi(0, || {
        for (bits, strength) in [
            (15_360, 256),
            (7_680, 192),
            (3_072, 128),
            (2_048, 112),
            (1_024, 80),
        ] {
            if l >= bits {
                return strength;
            }
        }
        match n {
            160 => 80,
            224 => 112,
            256 => 128,
            _ => 0,
        }
    })
}

/// `bn_get_top(a)` — `crypto/bn/bn_local.h`'s macro over `a->top`, the number of limbs the
/// value occupies **including** the padding a fixed-top value carries.
///
/// Its only authority readers on this crate's paths are `dsa_ossl.c`'s `dsa_sign_setup` and
/// `crypto/deterministic_nonce.c`, both of which use it to size a `bn_wexpand` and a
/// `BN_consttime_swap`. In this representation the top *is* `d.len()`, which is the value a
/// fixed-top caller would have seen only after `bn_correct_top`; the difference is stated on
/// [`ossl_bn_mask_bits_fixed_top`] rather than hidden here.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
pub(crate) unsafe fn bn_get_top(a: *const BigNum) -> c_int {
    // SAFETY: null-or-live per this function's `# Safety` section.
    match unsafe { as_ref(a) } {
        Some(b) => c_int::try_from(b.d.len()).unwrap_or(c_int::MAX),
        None => 0,
    }
}

/// `BIGNUM *bn_wexpand(BIGNUM *a, int words)` — `crypto/bn/bn_lib.c:1163-1166`.
///
/// The authority answers `a` when `words <= a->dmax` and grows the limb array otherwise, so a
/// caller's test is "did the room exist or was it made" rather than "did it work". Here the
/// magnitude is a `Vec` whose capacity the allocator grows on demand, so this is a port: it
/// reserves when the request exceeds the current capacity and answers `a`, and it answers NULL
/// only for a NULL object — which is the one answer a caller branches on. **The reserve moves
/// no observable state**: `d.len()`, the value, the sign and the flags are untouched, which is
/// why `dsa_sign_setup`'s two calls are the authority's preallocation and not a computation.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
pub(crate) unsafe fn bn_wexpand(a: *mut BigNum, words: c_int) -> *mut BigNum {
    if a.is_null() {
        return core::ptr::null_mut();
    }
    if words < 0 {
        return a;
    }
    // SAFETY: `a` is live per this function's `# Safety` section.
    if let Some(b) = unsafe { as_mut(a) } {
        let words = words as usize;
        // Capacity-only growth: `reserve_cleansed` allocates separately, copies the
        // live limbs and cleanses the old block before releasing it, and it leaves
        // `d.len()`, the value, the sign and the flags untouched. `Vec::try_reserve`
        // cannot be used here because it may free the old secret block as part of
        // the reservation.
        if words > b.d.capacity() && !limbs::reserve_cleansed(&mut b.d, words) {
            return core::ptr::null_mut();
        }
    }
    a
}

/// `int ossl_bn_mask_bits_fixed_top(BIGNUM *a, int n)` — `crypto/bn/bn_lib.c:863-880`.
///
/// **A port, and the only function in this module that is one.** The authority's body sets
/// `a->top` to `n / BN_BITS2` (or that plus one) *without* correcting it, which is what "fixed
/// top" means and what lets a caller keep operating on a value whose width it knows. This
/// function preserves that width too: it stores the masked magnitude at exactly
/// `ceil(n / 64)` limbs, the authority's fixed top (the loop visits that whole width, so a
/// zeroed top limb is kept rather than trimmed). That makes the stored length the mask's
/// public geometry — required by `CT-EC-NONCE-LENGTH`, 9 limbs for P-521's 521-bit order —
/// instead of a value-derived count. The mask is
/// applied, `BN_FLG_FIXED_TOP` is set, and the answer is 0 exactly when the authority's
/// `w >= a->top` test refuses, i.e. when the requested width starts at or past the value's own
/// top limb.
///
/// The one caller that can tell the two readings apart is `BN_mask_bits`, whose public contract
/// is this function followed by `bn_correct_top`; `src/bn/arith.rs` writes it as the body behind
/// that pair, and its doc comment records the same refusal.
///
/// # Safety
///
/// `a` must be null or point to a live, uniquely-owned `BIGNUM`.
pub(crate) unsafe fn ossl_bn_mask_bits_fixed_top(a: *mut BigNum, n: c_int) -> c_int {
    if n < 0 {
        return 0;
    }
    // SAFETY: null-or-live per this function's `# Safety` section.
    let Some(dst) = (unsafe { as_mut(a) }) else {
        return 0;
    };
    // "if (w >= a->top) return 0;" — the authority tests the word index against the top *limb
    // count*, so a width the value does not have is reported rather than accepted as a no-op.
    if (n as usize) / 64 >= dst.d.len() {
        return 0;
    }
    // These three scratch vectors are crate-only: the authority's mask is applied
    // in place and allocates nothing. A refusal here is recovered by the nonce
    // redraw, so it must not leave `ERR_R_MALLOC_FAILURE` on a successful draw.
    let _quiet = crate::runtime::alloc::quiet_refusals();
    let Some(pow) = limbs::shl_fallible(&[1u64], n as usize) else {
        return 0;
    };
    let Some(mask) = limbs::sub_fallible(&pow, &[1u64]) else {
        return 0;
    };
    // CT-EC-NONCE-LENGTH: keep the masked magnitude at the authority's fixed top,
    // `ceil(n / 64)` limbs, so the stored length is the mask's public geometry rather
    // than a value-derived count. This is 9 for P-521's 521-bit order; using the
    // pre-mask draw width instead would leave a zero limb on the curves whose order is
    // a whole number of words (P-256, P-384) and break `BN_ucmp` against the range.
    // The loop visits that whole width; `and_fallible` normalises and would reintroduce
    // the length channel.
    let width = (n as usize).div_ceil(64);
    let Some(mut masked) = crate::bn::alloc::try_zeroed(width, 0u64) else {
        return 0;
    };
    for (i, slot) in masked.iter_mut().enumerate() {
        *slot = dst.d.get(i).copied().unwrap_or(0) & mask.get(i).copied().unwrap_or(0);
    }
    drop(_quiet);
    let neg = dst.neg != 0;
    if !store_consttime_fixed(Some(dst), masked, neg, width) {
        return 0;
    }
    dst.flags |= BN_FLG_FIXED_TOP;
    1
}

/// `int ossl_bn_is_word_fixed_top(const BIGNUM *a, const BN_ULONG w)` —
/// `crypto/bn/bn_lib.c:1068-1082`.
///
/// Whether a fixed-top value is exactly the word `w`. The authority's loop visits **every**
/// limb, comparing each with `w` through `constant_time_eq_bn` and folding the answer with
/// `constant_time_select_int`, so its running time depends only on the top the caller fixed and
/// not on the value. This is a transcription rather than a port: the same limb walk, the same
/// two constant-time helpers, and the same early answer for a negative or empty value.
///
/// `dsa_ossl.c`'s `dsa_sign_setup` is the caller, and its use is the reason the function is
/// constant-time: it rejects a nonce of zero, and a `BN_is_zero` there would leak which draw
/// was refused.
///
/// # Safety
///
/// `a` must be null or point to a live `BIGNUM`.
pub(crate) unsafe fn ossl_bn_is_word_fixed_top(a: *const BigNum, w: Limb) -> c_int {
    use crate::runtime::constant_time::{constant_time_is_zero_s, constant_time_select};
    // SAFETY: null-or-live per this function's `# Safety` section; `as_ref` reads a null object
    // as the zero value, whose `neg` and empty magnitude both answer 0 below.
    let Some(b) = (unsafe { as_ref(a) }) else {
        return 0;
    };
    if b.neg != 0 || b.d.is_empty() {
        return 0;
    }
    let mut res = constant_time_select(constant_time_is_zero_s((b.d[0] ^ w) as usize), 1, 0);
    for limb in &b.d[1..] {
        res = constant_time_select(constant_time_is_zero_s(*limb as usize), res, 0);
    }
    c_int::try_from(res).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `crypto_abi` bignum declarations drive the same round trip libssl
    /// performs when marshalling SRP values: bytes in (`BN_bin2bn`), bit length
    /// (`BN_num_bits`), bytes out (`BN_bn2bin`), release (`BN_free` on one value,
    /// `BN_clear_free` on the other).
    ///
    /// In the monolithic build the declared `extern "C"` symbol **is** this
    /// module's `#[no_mangle]` definition, so this is a link-and-contract check,
    /// not an independence check: it shows the entry points the SSL tree now
    /// calls resolve and agree with the direct functions. The negative control
    /// (a second value round-trips to different bytes and a different bit length)
    /// keeps the equality assertions from being satisfied by a constant answer.
    #[test]
    fn crypto_abi_bignum_round_trip_matches_direct_functions() {
        let a: [u8; 5] = [0x01, 0x02, 0x03, 0x04, 0x05];
        let b: [u8; 2] = [0x00, 0x7f];
        // SAFETY: each call has a readable byte slice and returns a fresh
        // `BIGNUM` this test owns; each output buffer is sized from the reported
        // bit length.
        unsafe {
            let x =
                crate::crypto_abi::BN_bin2bn(a.as_ptr(), a.len() as c_int, core::ptr::null_mut());
            let y =
                crate::crypto_abi::BN_bin2bn(b.as_ptr(), b.len() as c_int, core::ptr::null_mut());
            assert!(!x.is_null() && !y.is_null());
            assert_eq!(crate::crypto_abi::BN_num_bits(x), 33);
            assert_eq!(crate::crypto_abi::BN_num_bits(x), BN_num_bits(x));
            assert_eq!(crate::crypto_abi::BN_num_bits(y), BN_num_bits(y));

            let len = ((crate::crypto_abi::BN_num_bits(x) + 7) / 8) as usize;
            let mut abi_out = vec![0u8; len];
            let mut direct_out = vec![0u8; len];
            assert_eq!(
                crate::crypto_abi::BN_bn2bin(x, abi_out.as_mut_ptr()),
                len as c_int
            );
            assert_eq!(BN_bn2bin(x, direct_out.as_mut_ptr()), len as c_int);
            assert_eq!(abi_out, a);
            assert_eq!(abi_out, direct_out);

            let y_len = ((crate::crypto_abi::BN_num_bits(y) + 7) / 8) as usize;
            let mut y_out = vec![0u8; y_len];
            assert_eq!(
                crate::crypto_abi::BN_bn2bin(y, y_out.as_mut_ptr()),
                y_len as c_int
            );
            assert_eq!(y_out, [0x7f]);
            assert_ne!(y_out, abi_out);

            let copy = crate::crypto_abi::BN_dup(x);
            assert!(!copy.is_null());
            assert_eq!(crate::crypto_abi::BN_num_bits(copy), 33);
            crate::crypto_abi::BN_free(copy);
            crate::crypto_abi::BN_free(x);
            crate::crypto_abi::BN_clear_free(y);
        }
    }

    /// `ERR_R_MALLOC_FAILURE` packed as `ERR_peek_error` reports it:
    /// `(ERR_LIB_CRYPTO << 23) | (ERR_R_MALLOC_FAILURE & 0x7fffff)`.
    const PACKED_MALLOC_FAILURE: u64 = (15u64 << 23) | (786688u64 & 0x7f_ffff);

    /// A refused `BIGNUM` object box reports `ERR_R_MALLOC_FAILURE`, exactly as
    /// the authority's `OPENSSL_zalloc` does. Mutation: drop `report_refused()`
    /// from `try_boxed`; the queue is then empty and `ERR_peek_error` is 0.
    #[test]
    fn a_refused_bignum_object_reports_malloc_failure() {
        let _g = crate::test_support::lock_global_state();
        crate::runtime::err::ERR_clear_error();
        let guard = crate::runtime::alloc::test_fail::fail_after(0);
        // SAFETY: `BN_new` takes no pointer.
        let b = unsafe { BN_new() };
        drop(guard);
        assert!(b.is_null(), "the refused box must answer NULL");
        assert_eq!(crate::runtime::err::ERR_peek_error(), PACKED_MALLOC_FAILURE);
        crate::runtime::err::ERR_clear_error();
    }

    /// `BN_set_bit`'s limb growth reports `ERR_R_MALLOC_FAILURE` when the growth
    /// is refused, so the caller is not left with a failure and an empty queue.
    /// Mutation: drop `report_refused()` from `try_zeroed`; the queue is empty.
    #[test]
    fn a_refused_set_bit_growth_reports_malloc_failure() {
        use crate::runtime::alloc::test_fail;

        let _g = crate::test_support::lock_global_state();
        // SAFETY: every object below is created, used and released here.
        unsafe {
            // Discover the growth site with a disposable object.
            let probe = BN_new();
            assert!(!probe.is_null());
            let sites = test_fail::sites_reached(|| BN_set_bit(probe, 200) == 1);
            BN_free(probe);
            let Some(growth) = sites.iter().find(|s| s.file().ends_with("bn/limbs.rs")) else {
                unreachable!("the limb growth must reach the fallible allocator")
            };
            let growth = *growth;

            let obj = BN_new();
            assert!(!obj.is_null());
            crate::runtime::err::ERR_clear_error();
            let guard = test_fail::fail_at_site(growth);
            let ok = BN_set_bit(obj, 200);
            drop(guard);
            assert_eq!(ok, 0, "the refused growth must report failure");
            assert_eq!(crate::runtime::err::ERR_peek_error(), PACKED_MALLOC_FAILURE);
            crate::runtime::err::ERR_clear_error();
            BN_free(obj);
        }
    }

    #[test]
    fn hex_and_decimal_round_trip_through_the_parsers() {
        // Verified against an independent bignum: this test's first version
        // asserted a decimal value that was simply typed wrong, and the
        // implementation was right. That is the fourth time in this stratum that
        // the expectation was the suspect rather than the code.
        let hex = "deadbeefcafebabe0123456789abcdef";
        let decimal = "295990755076957304698161171062762229231";
        let mut p: *mut BigNum = core::ptr::null_mut();
        assert_eq!(
            // SAFETY: `p` is a writable slot this test owns, and the string is a
            // NUL-terminated literal.
            unsafe { BN_hex2bn(&mut p, c"deadbeefcafebabe0123456789abcdef".as_ptr()) },
            32
        );
        assert_eq!(
            // SAFETY: `p` is live and `BN_bn2dec` allocates the answer.
            unsafe { std::ffi::CStr::from_ptr(BN_bn2dec(p)) }.to_str(),
            Ok(decimal)
        );
        let mut q: *mut BigNum = core::ptr::null_mut();
        assert_eq!(
            // SAFETY: `q` is a writable slot and the string is NUL-terminated.
            unsafe { BN_dec2bn(&mut q, c"295990755076957304698161171062762229231".as_ptr()) },
            39
        );
        assert!(
            // SAFETY: both objects are live.
            unsafe { same_value(p, q) },
            "the hex and decimal parsers agree on {hex}"
        );
        // SAFETY: both objects are live and were allocated here.
        unsafe {
            BN_free(p);
            BN_free(q);
        }
    }

    /// `BN_copy(a, a)` is a valid call in the authority (`bn_lib.c:341-342` returns `a`
    /// before any write). It must not form aliasing borrows or clear the source.
    #[test]
    fn copying_a_number_onto_itself_preserves_it() {
        let mut p: *mut BigNum = core::ptr::null_mut();
        // SAFETY: `p` is a writable slot and the string is NUL-terminated.
        unsafe { BN_hex2bn(&mut p, c"deadbeefcafebabe".as_ptr()) };
        // SAFETY: `p` is live; the authority's own self-copy case.
        assert_eq!(unsafe { BN_copy(p, p) }, p);
        // SAFETY: `p` is live.
        assert!(unsafe { same_value(p, p) });
        // SAFETY: `p` was allocated by this test and is live.
        unsafe { BN_free(p) };
    }

    /// Test-only equality, so this test does not have to reach for `BN_cmp` in
    /// another module to say what it means.
    ///
    /// # Safety
    ///
    /// Both arguments must be live.
    unsafe fn same_value(a: *const BigNum, b: *const BigNum) -> bool {
        // SAFETY: the caller guarantees both are live.
        match unsafe { (as_ref(a), as_ref(b)) } {
            (Some(x), Some(y)) => x.d == y.d && x.neg == y.neg,
            _ => false,
        }
    }

    #[test]
    fn mpi_encoding_matches_the_documented_layout() {
        let mut p: *mut BigNum = core::ptr::null_mut();
        // SAFETY: `p` is a writable slot and the string is NUL-terminated.
        unsafe { BN_hex2bn(&mut p, c"80".as_ptr()) };
        // SAFETY: `p` is live; a null `to` asks for the size.
        let n = unsafe { BN_bn2mpi(p, core::ptr::null_mut()) };
        assert_eq!(n, 6, "4-byte count + a padding byte + the value byte");
        let mut buf = [0u8; 6];
        // SAFETY: `buf` is exactly the size the query reported.
        unsafe { BN_bn2mpi(p, buf.as_mut_ptr()) };
        assert_eq!(&buf[..4], &[0, 0, 0, 2]);
        assert_eq!(&buf[4..], &[0, 0x80]);
        // SAFETY: `p` is live.
        unsafe { BN_free(p) };
    }

    #[test]
    fn the_fixed_top_helpers_are_the_mask_and_the_word_test() {
        // SAFETY: every object here is allocated by this test and live; each helper's own
        // contract is the one its `# Safety` section states.
        unsafe {
            // `ossl_bn_mask_bits_fixed_top` refuses a negative width and a width that starts at
            // or past the value's own top, and it sets the fixed-top flag when it succeeds.
            let a = BN_new();
            assert_eq!(ossl_bn_mask_bits_fixed_top(a, -1), 0);
            BN_set_word(a, 0xff);
            assert_eq!(
                ossl_bn_mask_bits_fixed_top(a, 64),
                0,
                "64 starts past a 1-limb value"
            );
            assert_eq!(ossl_bn_mask_bits_fixed_top(a, 4), 1);
            assert_eq!(BN_get_word(a), 0x0f);
            assert_eq!(BN_get_flags(a, BN_FLG_FIXED_TOP), BN_FLG_FIXED_TOP);
            // The public twin agrees, and it is the one that is *not* a port: `BN_mask_bits`
            // corrects the top afterwards, which this representation always has corrected.
            assert_eq!(crate::bn::arith::BN_mask_bits(a, 2), 1);
            assert_eq!(BN_get_word(a), 0x03);
            assert_eq!(bn_get_top(a), 1);
            assert!(!bn_wexpand(a, 8).is_null(), "room is made, and `a` answers");
            assert_eq!(BN_get_word(a), 0x03, "reserving moves no value");
            assert!(bn_wexpand(core::ptr::null_mut(), 8).is_null());

            // `ossl_bn_is_word_fixed_top` is a walk over every limb, not a numeric comparison.
            let b = BN_new();
            BN_set_word(b, 0);
            assert_eq!(
                ossl_bn_is_word_fixed_top(b, 0),
                0,
                "an empty magnitude is not the word"
            );
            BN_set_word(b, 7);
            assert_eq!(ossl_bn_is_word_fixed_top(b, 7), 1);
            assert_eq!(ossl_bn_is_word_fixed_top(b, 8), 0);
            BN_set_bit(b, 128);
            assert_eq!(
                ossl_bn_is_word_fixed_top(b, 7),
                0,
                "a higher limb that is not zero"
            );
            BN_clear_bit(b, 128);
            assert_eq!(ossl_bn_is_word_fixed_top(b, 7), 1);
            BN_set_negative(b, 1);
            assert_eq!(
                ossl_bn_is_word_fixed_top(b, 7),
                0,
                "a negative value is never the word"
            );

            BN_free(a);
            BN_free(b);
        }
    }

    /// `CT-EC-NONCE-LENGTH`: masking keeps the magnitude at its **pre-mask** (public
    /// draw) width even when every bit above the mask is cleared, so a P-521 nonce whose
    /// top nine bits are zero is not stored one limb short (the `2^-9` channel).
    #[test]
    fn the_fixed_top_mask_keeps_the_pre_mask_width() {
        // A 9-limb value (bits 530 and 0) whose only bit above 520 is bit 530: masking
        // to 521 bits leaves 1, and the top limb becomes zero. The normalising store
        // this replaced trimmed the magnitude to a single limb instead.
        // SAFETY: the object is allocated here and live for every call.
        unsafe {
            let a = BN_new();
            assert_eq!(BN_set_bit(a, 530), 1);
            assert_eq!(BN_set_bit(a, 0), 1);
            let width = bn_get_top(a);
            assert_eq!(width, 9, "the draw's public width is 9 limbs");
            assert_eq!(ossl_bn_mask_bits_fixed_top(a, 521), 1);
            assert_eq!(
                bn_get_top(a),
                width,
                "the masked magnitude keeps the pre-mask public width"
            );
            assert_eq!(BN_get_word(a), 1, "the value is unchanged");
            assert_eq!(BN_get_flags(a, BN_FLG_FIXED_TOP), BN_FLG_FIXED_TOP);
            BN_free(a);
        }
    }

    #[test]
    fn predicates_and_flags_behave_at_the_boundaries() {
        // SAFETY: every object here is allocated by this test and live.
        unsafe {
            let a = BN_new();
            assert_eq!(BN_is_zero(a), 1);
            assert_eq!(BN_is_negative(a), 0);
            BN_set_negative(a, 1);
            assert_eq!(BN_is_negative(a), 0, "zero is never negative");
            let big = new_owned(limbs::from_u64(1 << 20), 0);
            BN_set_bit(big, 200);
            assert_eq!(BN_num_bits(big), 201);
            assert_eq!(BN_is_bit_set(big, 200), 1);
            assert_eq!(BN_is_bit_set(big, -1), 0, "a negative bit is not an error");
            BN_clear_bit(big, 200);
            assert_eq!(BN_num_bits(big), 21);
            BN_set_flags(big, 0x04);
            assert_eq!(BN_get_flags(big, 0x04), 0x04);
            assert_eq!(BN_get_flags(big, 0x01), 0x01);
            assert_eq!(BN_get_word(big), 1 << 20);
            assert_eq!(BN_security_bits(2048, 0), 112);
            assert_eq!(BN_security_bits(256, 0), 0);
            BN_free(a);
            BN_free(big);
        }
    }

    /// The word predicates compare the *value*, not the limb count. A fixed-width
    /// scalar (`d.len() == 4`, leading zero limbs) must answer exactly as the
    /// normalised value, and both must match the authority for the values it
    /// defines.
    ///
    /// Mutation for each new assertion (put back the `top`-based test it replaces):
    /// `BN_is_one` → `b.d.len() == 1 && b.d[0] == 1`, which fails `value = 1`
    /// because the fixed representation has length four; `BN_is_word` /
    /// `BN_abs_is_word` → `b.d == limbs::from_u64(w as Limb)`, which fails because
    /// `Vec` equality compares lengths; `BN_get_word` → `b.d.len() > 1 →
    /// c_ulong::MAX`, which returns the sentinel for a word-sized value. The
    /// `BN_is_word` mutation is demonstrated in the post-fix note of
    /// `evidence/frc3/ADJUDICATION-1d3aac93.md` §14.5.1.
    #[test]
    fn the_word_predicates_compare_the_value_not_the_limb_count() {
        // `(magnitude, expected word)`; `None` means the value does not fit a word.
        let cases: &[(&[Limb], Option<c_ulong>)] = &[
            (&[1], Some(1)),
            (&[2], Some(2)),
            (&[c_ulong::MAX as Limb], Some(c_ulong::MAX)),
            (&[], Some(0)),
            (
                &[
                    0x0123_4567_89ab_cdef,
                    0xfedc_ba98_7654_3210,
                    0x0f1e_2d3c_4b5a_6978,
                    0x8877_6655_4433_2211,
                ],
                None,
            ),
        ];
        let probe_words = [0, 1, 2, 3, c_ulong::MAX];

        // SAFETY: every object is created by this test, is live while it is used,
        // and is released exactly once by the `BN_free` at the end of its case.
        unsafe {
            for &(mag, expected) in cases {
                let fixed = try_new_owned_fixed_top(mag.to_vec(), 0, 4);
                let Some(fixed) = fixed else {
                    unreachable!("a four-limb fixed width fits the values below")
                };
                let norm = new_owned(mag.to_vec(), 0);
                assert_eq!(
                    (*fixed).d.len(),
                    4,
                    "the fixed representation keeps four limbs"
                );
                assert_eq!(
                    (*norm).d.len(),
                    mag.len(),
                    "the normalised representation trims leading zeros"
                );

                // The same answer for the two representations.
                assert_eq!(BN_is_zero(fixed), BN_is_zero(norm));
                assert_eq!(BN_is_one(fixed), BN_is_one(norm));
                assert_eq!(BN_get_word(fixed), BN_get_word(norm));
                assert_eq!(BN_num_bits(fixed), BN_num_bits(norm));
                assert_eq!(BN_is_odd(fixed), BN_is_odd(norm));
                assert_eq!(BN_is_negative(fixed), BN_is_negative(norm));
                for bit in [0, 63, 64, 200] {
                    assert_eq!(
                        BN_is_bit_set(fixed, bit),
                        BN_is_bit_set(norm, bit),
                        "bit {bit} on {mag:?}"
                    );
                }
                for &w in &probe_words {
                    assert_eq!(
                        BN_is_word(fixed, w),
                        BN_is_word(norm, w),
                        "is_word({w}) on {mag:?}"
                    );
                    assert_eq!(
                        BN_abs_is_word(fixed, w),
                        BN_abs_is_word(norm, w),
                        "abs_is_word({w}) on {mag:?}"
                    );
                }

                // The authority's answer for the value.
                match expected {
                    Some(w) => {
                        assert_eq!(BN_get_word(fixed), w, "get_word on {mag:?}");
                        assert_eq!(BN_is_word(fixed, w), 1, "is_word({w}) on {mag:?}");
                        assert_eq!(BN_abs_is_word(fixed, w), 1, "abs_is_word({w}) on {mag:?}");
                        assert_eq!(BN_is_zero(fixed), c_int::from(w == 0));
                        assert_eq!(BN_is_one(fixed), c_int::from(w == 1));
                        assert_eq!(BN_is_odd(fixed), c_int::from(w & 1 == 1));
                        assert_eq!(
                            BN_num_bits(fixed),
                            (64 - (w as Limb).leading_zeros()) as c_int,
                            "num_bits on {mag:?}"
                        );
                    }
                    None => {
                        assert_eq!(
                            BN_get_word(fixed),
                            c_ulong::MAX,
                            "a value wider than one limb is the sentinel"
                        );
                        for &w in &probe_words {
                            assert_eq!(BN_is_word(fixed, w), 0, "is_word({w}) on a two-limb value");
                            assert_eq!(BN_abs_is_word(fixed, w), 0);
                        }
                        assert_eq!(BN_is_zero(fixed), 0);
                        assert_eq!(BN_is_one(fixed), 0);
                        assert_eq!(BN_num_bits(fixed), 256);
                    }
                }

                BN_free(fixed);
                BN_free(norm);
            }
        }
    }

    /// The word predicates reproduce the authority's **sign** rule, measured on the
    /// pinned OpenSSL 3.6.4 production prefix. The authority's exact answers for the
    /// cases below (from `court/frc4/signpred/probe.c`) are quoted on each arm:
    ///
    /// ```text
    /// zero        is_one=0 is_word(0)=1 is_word(1)=0 abs_is_word(1)=0 get_word=0
    /// one         is_one=1 is_word(0)=0 is_word(1)=1 abs_is_word(1)=1 get_word=1
    /// neg-one     is_one=0 is_word(0)=0 is_word(1)=0 abs_is_word(1)=1 get_word=1
    /// two         is_one=0 is_word(2)=1 abs_is_word(2)=1 get_word=2
    /// neg-two     is_one=0 is_word(2)=0 abs_is_word(2)=1 get_word=2
    /// (-2^64)     is_word(1)=0 is_word(2)=0 get_word=ULONG_MAX
    /// ```
    ///
    /// `BN_set_negative(a, 1)` on a zero magnitude is the authority's no-op too, so a
    /// negative zero is not constructible through either API; `BN_is_word(-0, 0)` is
    /// pinned anyway because the authority's `w == 0` arm ignores the sign.
    ///
    /// Mutations: dropping `&& b.neg == 0` makes `is_one(-1)` and `is_word(-1, 1)`
    /// answer `1`; dropping the `(w == 0 || ...)` guard makes `is_word(-1, 0)`
    /// answer `0` where the authority answers `1`; delegating `BN_abs_is_word` to
    /// the sign-aware `BN_is_word` makes `abs_is_word(-1, 1)` answer `0`.
    #[test]
    fn the_word_predicates_apply_the_authority_sign_rule() {
        // SAFETY: every object is created by this test, live while used, and freed once.
        unsafe {
            // zero
            let a = BN_new();
            assert_eq!(BN_is_one(a), 0);
            assert_eq!(BN_is_word(a, 0), 1, "the zero word ignores the sign");
            assert_eq!(BN_is_word(a, 1), 0);
            assert_eq!(BN_abs_is_word(a, 1), 0);
            assert_eq!(BN_get_word(a), 0);
            BN_set_negative(a, 1);
            assert_eq!(BN_is_negative(a), 0, "zero never becomes negative");
            assert_eq!(
                BN_is_word(a, 0),
                1,
                "the authority's w == 0 arm ignores neg"
            );
            BN_free(a);

            // one / neg-one
            let a = BN_new();
            BN_set_word(a, 1);
            assert_eq!(BN_is_one(a), 1);
            assert_eq!(BN_is_word(a, 1), 1);
            assert_eq!(BN_abs_is_word(a, 1), 1);
            assert_eq!(BN_get_word(a), 1);
            BN_set_negative(a, 1);
            assert_eq!(BN_is_negative(a), 1);
            assert_eq!(BN_is_one(a), 0, "authority: is_one(-1) == 0");
            assert_eq!(BN_is_word(a, 1), 0, "authority: is_word(-1, 1) == 0");
            assert_eq!(BN_is_word(a, 0), 0);
            assert_eq!(
                BN_abs_is_word(a, 1),
                1,
                "authority: abs_is_word(-1, 1) == 1"
            );
            assert_eq!(BN_get_word(a), 1, "authority: get_word(-1) == 1");
            BN_free(a);

            // two / neg-two
            let a = BN_new();
            BN_set_word(a, 2);
            assert_eq!(BN_is_word(a, 2), 1);
            assert_eq!(BN_abs_is_word(a, 2), 1);
            assert_eq!(BN_get_word(a), 2);
            BN_set_negative(a, 1);
            assert_eq!(BN_is_word(a, 2), 0, "authority: is_word(-2, 2) == 0");
            assert_eq!(
                BN_abs_is_word(a, 2),
                1,
                "authority: abs_is_word(-2, 2) == 1"
            );
            assert_eq!(BN_get_word(a), 2, "authority: get_word(-2) == 2");
            BN_free(a);

            // A fixed-width magnitude with leading zero limbs follows the same rule.
            let fixed = try_new_owned_fixed_top(vec![1], 1, 4);
            let Some(fixed) = fixed else {
                unreachable!("a one-limb magnitude fits the four-limb width")
            };
            assert_eq!((*fixed).d.len(), 4);
            assert_eq!(
                BN_is_one(fixed),
                0,
                "fixed-width [1,0,0,0] with neg is not one"
            );
            assert_eq!(BN_is_word(fixed, 1), 0);
            assert_eq!(BN_abs_is_word(fixed, 1), 1);
            assert_eq!(BN_get_word(fixed), 1);
            BN_free(fixed);

            // A value wider than a word: `get_word` is the sentinel for both signs.
            let wide = new_owned(vec![0, 1], 0);
            assert_eq!(BN_get_word(wide), c_ulong::MAX);
            assert_eq!(BN_is_word(wide, 1), 0);
            BN_set_negative(wide, 1);
            assert_eq!(
                BN_get_word(wide),
                c_ulong::MAX,
                "authority: get_word(-2^64) == MAX"
            );
            assert_eq!(BN_abs_is_word(wide, 1), 0);
            BN_free(wide);
        }
    }

    /// `BN_clear` must wipe the whole limb allocation, not just drop `len`. The
    /// authority cleanses `dmax` limbs; `Vec::capacity()` is that extent here, and the
    /// spare capacity can still hold limbs from a larger earlier value.
    #[test]
    fn bn_clear_cleanses_the_whole_limb_allocation() {
        const SENTINEL: Limb = 0xDEAD_BEEF_CAFE_BABE;
        // SAFETY: every pointer is an object this test created and keeps live until its
        // `BN_free`; the raw inspection stays inside the allocation's capacity.
        unsafe {
            let a = new_owned(vec![SENTINEL; 8], 1);
            assert_eq!(bn_get_top(a), 8, "the sentinel value occupies eight limbs");
            BN_set_flags(a, BN_FLG_CONSTTIME);
            (*a).flags |= BN_FLG_FIXED_TOP;

            BN_clear(a);

            assert_eq!(BN_is_zero(a), 1, "the public value is zero");
            assert_eq!((*a).neg, 0, "a cleared value is never negative");
            assert_eq!(
                BN_get_flags(a, BN_FLG_FIXED_TOP),
                0,
                "BN_clear drops the fixed-top marker, as bn_lib.c:400 does"
            );
            assert_eq!(
                BN_get_flags(a, BN_FLG_CONSTTIME),
                BN_FLG_CONSTTIME,
                "flags other than fixed-top survive"
            );

            let cap = (*a).d.capacity();
            assert!(cap >= 8, "the allocation is retained across BN_clear");
            for i in 0..cap {
                // SAFETY: the cleanse wrote every element up to `capacity`, so these
                // reads are initialised; `i < cap` is inside the allocation.
                assert_eq!(
                    core::ptr::read_volatile((*a).d.as_ptr().add(i)),
                    0,
                    "limb {i} of {cap} survived BN_clear"
                );
            }
            // SAFETY: `a` is live and owned by this test.
            BN_free(a);
        }
    }

    /// Growth must never hand the allocator an old block before it is cleansed.
    ///
    /// The staging capacity is deliberately too small, so `try_assign_limbs` must
    /// relocate. The deallocation observer reads the old block at the release
    /// point. This fails against the previous in-place `try_reserve_exact` order:
    /// that freed the old block during the reservation, so the observer never saw
    /// it at all.
    #[test]
    fn a_forced_growth_cleanses_the_old_block_before_release() {
        const SECRET: Limb = 0xDEAD_BEEF_CAFE_BABE;
        let mut dst: Vec<Limb> = Vec::new();
        dst.try_reserve_exact(2)
            .unwrap_or_else(|_| unreachable!("a two-limb staging allocation succeeds"));
        dst.resize(2, SECRET);
        let old_capacity = dst.capacity();
        let old_ptr = dst.as_ptr();
        assert_eq!(
            old_capacity, 2,
            "capacity must be exactly the staged length"
        );
        let src = [SECRET ^ 1, SECRET ^ 2, SECRET ^ 3, SECRET ^ 4];
        assert!(old_capacity < src.len(), "growth must relocate");

        limbs::realloc_probe::arm(old_ptr);
        assert!(try_assign_limbs(&mut dst, &src));

        let Some(obs) = limbs::realloc_probe::take() else {
            unreachable!("the old allocation must be observed at release")
        };
        assert_eq!(obs.ptr, old_ptr as usize, "observed a different allocation");
        assert_eq!(obs.capacity, old_capacity);
        assert_eq!(
            obs.nonzero_limbs, 0,
            "the old block was released uncleansed"
        );
        assert_eq!(&dst[..], &src[..], "the replacement is intact");
    }

    /// Negative control for the forced-move test: the observer must see a block
    /// released without cleansing, otherwise `nonzero_limbs == 0` proves nothing.
    #[test]
    fn the_reallocation_control_detects_an_uncleansed_block() {
        const SECRET: Limb = 0xDEAD_BEEF_CAFE_BABE;
        let mut storage: Vec<Limb> = Vec::new();
        storage
            .try_reserve_exact(2)
            .unwrap_or_else(|_| unreachable!("a two-limb staging allocation succeeds"));
        storage.resize(2, SECRET);
        let ptr = storage.as_ptr();
        limbs::realloc_probe::arm(ptr);
        limbs::release_cleansed(storage);
        let Some(obs) = limbs::realloc_probe::take() else {
            unreachable!("the observer must see the armed allocation")
        };
        assert_eq!(obs.ptr, ptr as usize);
        assert_eq!(obs.nonzero_limbs, 2, "the control block was not cleansed");
    }

    /// Negative control for the test above: the pre-repair reset (`Vec::clear` alone)
    /// leaves the sentinel in the allocation. The inspection used above must see it, so
    /// the positive test is not vacuous.
    #[test]
    fn the_cleansing_control_detects_an_uncleansed_reset() {
        const SENTINEL: Limb = 0xDEAD_BEEF_CAFE_BABE;
        // SAFETY: `a` is an object this test created and owns; element 0 was initialised
        // by `new_owned` and remains inside the retained allocation after `clear`.
        unsafe {
            let a = new_owned(vec![SENTINEL; 4], 0);
            assert!(bn_get_top(a) == 4);
            (*a).d.clear();
            assert_eq!(
                core::ptr::read_volatile((*a).d.as_ptr()),
                SENTINEL,
                "the detector must see the residue an uncleansed reset leaves behind"
            );
            // Do not leave the canary's own residue in the freed block.
            cleanse_storage(&mut (*a).d);
            // SAFETY: `a` is live and owned by this test.
            BN_free(a);
        }
    }

    /// A store into `BN_FLG_SECURE` storage cleanses the magnitude it replaces;
    /// a store into ordinary storage does not. The flag is the only difference
    /// between the two destinations, and both stores are otherwise identical.
    #[test]
    fn a_secure_store_cleanses_the_magnitude_it_replaces() {
        let mut secure = BigNum {
            d: vec![0xDEAD_BEEF_0000_0001; 4],
            neg: 0,
            flags: BN_FLG_SECURE,
        };
        let mut plain = BigNum {
            d: vec![0xDEAD_BEEF_0000_0001; 4],
            neg: 0,
            flags: 0,
        };

        replace_probe::arm();
        assert!(store(Some(&mut secure), vec![5], false));
        assert!(store(Some(&mut plain), vec![5], false));
        assert_eq!(
            replace_probe::disarm(),
            1,
            "only the BN_FLG_SECURE replacement is cleansed"
        );
        assert_eq!(secure.d, vec![5]);
        assert_eq!(plain.d, vec![5]);
    }

    /// The constant-time store carries the same obligation: it is the path the
    /// ECDSA nonce inversion writes through, so replacing `k`'s storage releases
    /// the nonce and must cleanse it first.
    #[test]
    fn a_secure_store_consttime_cleanses_the_magnitude_it_replaces() {
        let mut secure = BigNum {
            d: vec![0xDEAD_BEEF_0000_0001; 4],
            neg: 0,
            flags: BN_FLG_SECURE,
        };
        let mut plain = BigNum {
            d: vec![0xDEAD_BEEF_0000_0001; 4],
            neg: 0,
            flags: 0,
        };

        replace_probe::arm();
        assert!(store_consttime(Some(&mut secure), vec![5], false, 4));
        assert!(store_consttime(Some(&mut plain), vec![5], false, 4));
        assert_eq!(
            replace_probe::disarm(),
            1,
            "only the BN_FLG_SECURE replacement is cleansed"
        );
        assert_eq!(secure.d, vec![5]);
        assert_eq!(plain.d, vec![5]);
    }

    /// `BN_secure_new` carries `BN_FLG_SECURE`, which is what makes a plain `BN_free`
    /// cleanse the magnitude (the authority's `bn_free_d` secure arm).
    #[test]
    fn secure_bignums_carry_the_secure_flag() {
        // SAFETY: `s` is an object this test created and owns.
        unsafe {
            let s = BN_secure_new();
            assert_eq!(BN_get_flags(s, BN_FLG_SECURE), BN_FLG_SECURE);
            assert_eq!(BN_get_flags(s, BN_FLG_MALLOCED), BN_FLG_MALLOCED);
            // SAFETY: `s` is live; `BN_free` is the secure-aware release path.
            BN_free(s);
        }
    }

    /// T8: results of different bit lengths under the same public width are
    /// trimmed with the identical fixed pattern.
    ///
    /// The stored `BIGNUM`s keep their normalised lengths (1 and 4 limbs), which
    /// is the residual this batch records: a caller can still read them. What the
    /// probe proves is that the **store** does not turn that length into work or
    /// a branch — both scans visit exactly the four declared public limbs.
    #[test]
    fn store_consttime_trims_different_result_lengths_in_the_same_pattern() {
        let width = 4usize;
        let mut kept = Vec::new();
        let mut patterns = Vec::new();
        for d in [
            // Normalised length 1: the top three public limbs are zero.
            vec![0x8000_0000_0000_0000u64, 0, 0, 0],
            // Full public width.
            vec![0x1234, 0x5678, 0x9abc, 0x8000_0000_0000_0000],
        ] {
            let mut dst = BigNum {
                d: Vec::new(),
                neg: 0,
                flags: 0,
            };
            crate::bn::limbs::trim_probe::arm();
            assert!(store_consttime(Some(&mut dst), d, false, width));
            patterns.push(crate::bn::limbs::trim_probe::disarm());
            kept.push(dst.d.len());
        }
        assert_eq!(
            patterns[0], patterns[1],
            "the same public width, the same work"
        );
        assert_eq!(patterns[0], (width, width));
        assert_eq!(kept, vec![1, width], "the result lengths remain visible");
    }

    /// `zero_extend_storage` initialises every limb it admits, so the fixed-width
    /// copy never reads spare capacity left by an earlier, shorter value.
    ///
    /// The allocation's spare capacity is filled with a sentinel (every byte
    /// written, so the inspection is defined). Mutation: replace
    /// `grow_cleansed`'s `resize(new_len, 0)` with `unsafe { set_len(new_len) }`;
    /// the sentinel then survives and the assertion below fails.
    #[test]
    fn zero_extend_storage_initialises_the_whole_public_width() {
        const SENTINEL: Limb = 0xDEAD_BEEF_CAFE_BABE;
        let width = 4usize;
        let mut d: Vec<Limb> = Vec::new();
        d.try_reserve_exact(width)
            .unwrap_or_else(|_| unreachable!("a four-limb allocation succeeds"));
        d.push(0x0123_4567_89ab_cdef);
        // Poison the spare capacity exactly as a vector that once held a wider
        // value would: an implementation that grows the length without writing is
        // then observable.
        for i in d.len()..width {
            // SAFETY: `i < width <= capacity`, and the allocation is owned by `d`;
            // writing `Limb` (Copy, no destructor) initialises the slot.
            unsafe { core::ptr::write(d.as_mut_ptr().add(i), SENTINEL) };
        }
        let mut dst = BigNum {
            d,
            neg: 0,
            flags: 0,
        };
        let view = zero_extend_storage(Some(&mut dst), width)
            .unwrap_or_else(|| unreachable!("capacity covers the public width"));
        assert_eq!(view.stored_len(), 1, "the normalised length is unchanged");
        assert_eq!(view.limbs().len(), width);
        assert_eq!(view.limbs()[0], 0x0123_4567_89ab_cdef);
        assert!(
            view.limbs()[1..].iter().all(|&limb| limb == 0),
            "the extension must zero every admitted limb, not expose poisoned capacity"
        );
        assert_eq!(
            dst.d,
            vec![0x0123_4567_89ab_cdef],
            "the value and normalised length are unchanged"
        );
    }

    /// The mutable extension keeps the public width, initialises the admitted
    /// limbs, and leaves the remainder writable for a fixed-width routine. The
    /// value's low limbs are preserved; only the length and the zero fill change.
    #[test]
    fn zero_extend_storage_mut_exposes_the_whole_public_width() {
        const WIDTH: usize = 4;
        let mut dst = BigNum {
            d: vec![0x0123_4567_89ab_cdef],
            neg: 0,
            flags: 0,
        };
        let buf = zero_extend_storage_mut(Some(&mut dst), WIDTH)
            .unwrap_or_else(|| unreachable!("the extension cannot fail here"));
        assert_eq!(buf.len(), WIDTH);
        assert_eq!(buf[0], 0x0123_4567_89ab_cdef);
        assert!(buf[1..].iter().all(|&limb| limb == 0));
        for slot in buf.iter_mut() {
            *slot = 7;
        }
        assert_eq!(dst.d.len(), WIDTH);
        assert!(dst.d.iter().all(|&limb| limb == 7));

        let mut wider = BigNum {
            d: vec![1, 2, 3, 4, 5],
            neg: 0,
            flags: 0,
        };
        assert!(zero_extend_storage_mut(Some(&mut wider), WIDTH).is_none());
        assert!(zero_extend_storage_mut(None, WIDTH).is_none());
    }

    /// A public-width scalar is stored at exactly the public width from
    /// construction: the low limbs keep the caller's value, every higher limb is
    /// zero, and the recorded length is the width, not the source's length. This
    /// is the property that keeps the ladder's later length reads public.
    #[test]
    fn public_width_scalar_stores_at_the_public_length() {
        let src = BigNum {
            d: vec![0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00],
            neg: 1,
            flags: 0,
        };
        let staged = PublicWidthScalar::from_bn(&src, 5)
            .unwrap_or_else(|_| unreachable!("two limbs fit in five"));
        let mut dst = BigNum {
            d: vec![9, 9, 9],
            neg: 0,
            flags: crate::bn::bignum::BN_FLG_MALLOCED,
        };
        staged.install(&mut dst);
        assert_eq!(dst.d.len(), 5, "the length is the public width");
        assert_eq!(dst.d[..2], src.d[..], "the value is preserved");
        assert!(dst.d[2..].iter().all(|&limb| limb == 0));
        assert_eq!(dst.neg, 1, "the sign is preserved");
        assert_eq!(
            dst.flags,
            crate::bn::bignum::BN_FLG_MALLOCED,
            "install keeps the destination's own flags"
        );

        let wider = BigNum {
            d: vec![1, 2, 3, 4, 5, 6],
            neg: 0,
            flags: 0,
        };
        assert!(
            matches!(
                PublicWidthScalar::from_bn(&wider, 5),
                Err(StageError::TooWide)
            ),
            "a magnitude wider than the width is refused"
        );
    }

    /// The copy masks by the stored length, so residue beyond the normalised
    /// length cannot leak into the result. This is the property that lets the
    /// copy stay branch-free and the reason the mask reads `stored_len` at all.
    #[test]
    fn fixed_width_copy_masks_spare_capacity_by_the_stored_length() {
        const RESIDUE: Limb = 0xDEAD_BEEF_CAFE_BABE;
        let storage = [
            0x1122_3344_5566_7788,
            0x99aa_bbcc_ddee_ff00,
            RESIDUE,
            RESIDUE,
        ];
        let view = FixedWidth {
            limbs: &storage,
            stored_len: 2,
        };
        let mut out = [RESIDUE; 4];
        assert!(copy_magnitude_fixed_width(&mut out, &view));
        assert_eq!(
            &out,
            &[0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00, 0, 0],
            "limbs at or beyond the stored length contribute zero"
        );
    }

    /// `store_consttime_fixed` keeps the destination at the public width and the
    /// view's fast path borrows exactly that initialised slice, with no grow or
    /// trim. The mutation it pins: a normalised store (`store_consttime`) trims to
    /// the value, `from_stored` refuses the width, and the fallback would have to
    /// extend again — so a regression to the trimmed store is observable here as a
    /// differing length, not merely a slower path.
    #[test]
    fn store_consttime_fixed_keeps_the_public_width_for_a_direct_view() {
        const WIDTH: usize = 4;
        let mut dst = BigNum {
            d: Vec::new(),
            neg: 0,
            flags: 0,
        };
        assert!(store_consttime_fixed(
            Some(&mut dst),
            vec![0x0123_4567_89ab_cdef],
            true,
            WIDTH
        ));
        assert_eq!(dst.d.len(), WIDTH, "the store keeps the public width");
        assert_eq!(
            dst.d,
            vec![0x0123_4567_89ab_cdef, 0, 0, 0],
            "the shorter value is zero-extended"
        );
        assert_eq!(dst.neg, 1, "a non-zero value keeps its sign");

        let view = zero_extend_storage(Some(&mut dst), WIDTH)
            .unwrap_or_else(|| unreachable!("a fixed-width magnitude yields a view"));
        assert_eq!(view.limbs().len(), WIDTH);
        assert_eq!(view.stored_len(), WIDTH);
        let mut out = [0u64; WIDTH];
        assert!(copy_magnitude_fixed_width(&mut out, &view));
        assert_eq!(out, [0x0123_4567_89ab_cdef, 0, 0, 0]);
    }

    /// The width-fixed writer emits exactly the requested bytes, walking the whole
    /// public limb width, and agrees with the padding writer on a width that leaves
    /// the top limb partly outside the buffer. Big- and little-endian are both
    /// covered; the emitted bytes must be identical, only the branch structure
    /// differs.
    #[test]
    fn to_bytes_fixed_matches_the_padding_writer_across_a_partial_top_limb() {
        // 13 bytes = 104 bits: limb 1 contributes only bit 64, so the value fits.
        let limbs = [0x1122_3344_5566_7788u64, 0x0000_0000_0000_00a5];
        let mut fixed = [0u8; 13];
        to_bytes_fixed(&limbs, &mut fixed, false);
        let mut reference = [0u8; 13];
        to_bytes(&limbs, &mut reference, false);
        assert_eq!(
            fixed, reference,
            "big-endian bytes agree with the padding writer"
        );
        assert_eq!(fixed[4], 0xa5, "the partial top limb's low byte is emitted");
        assert_eq!(fixed[12], 0x88, "the low limb's last byte is emitted");

        let mut fixed_le = [0u8; 13];
        to_bytes_fixed(&limbs, &mut fixed_le, true);
        let mut reference_le = [0u8; 13];
        to_bytes(&limbs, &mut reference_le, true);
        assert_eq!(fixed_le, reference_le, "little-endian bytes agree");
        assert_eq!(fixed_le[0], 0x88);
        assert_eq!(fixed_le[8], 0xa5);
        assert_eq!(fixed_le[12], 0, "the unused top byte is zero padding");
    }

    /// One xorshift64 step; the fixed-width storage properties are deterministic
    /// and need no external dependency.
    fn fixed_width_next(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    /// The mask that keeps exactly the `top_bits` low bits of the top limb.
    fn fixed_width_fit_mask(top_bits: usize) -> Limb {
        if top_bits >= 64 {
            Limb::MAX
        } else {
            (1u64 << top_bits) - 1
        }
    }

    /// Build a `width`-limb magnitude that fits `nbytes` big-endian bytes.
    ///
    /// `shape` selects the storage boundary: 0 zero, 1 a single leading zero
    /// limb, 2 several leading zero limbs, 3 a partial top limb, 4 a top limb that
    /// exactly fills its byte boundary, 5 an ordinary full value.
    fn fixed_width_case(state: &mut u64, width: usize, nbytes: usize, shape: usize) -> Vec<Limb> {
        let top_bits = nbytes * 8 - (width - 1) * 64;
        let mask = fixed_width_fit_mask(top_bits);
        let mut limbs: Vec<Limb> = (0..width).map(|_| fixed_width_next(state)).collect();
        if width > 0 {
            limbs[width - 1] &= mask;
        }
        match shape {
            0 => limbs.fill(0),
            1 if width >= 2 => {
                limbs[width - 1] = 0;
                limbs[width - 2] |= 1;
            }
            2 if width >= 3 => {
                limbs[width - 1] = 0;
                limbs[width - 2] = 0;
                limbs[width - 3] |= 1;
            }
            3 if !nbytes.is_multiple_of(8) => {
                // Keep at most the low `nbytes % 8` bytes of the top limb, and
                // clear the highest allowed bit so the case is genuinely partial.
                limbs[width - 1] &= mask >> 1;
            }
            3 if width > 0 => {
                limbs[width - 1] = 0x00ff_00ff_00ff_00ff;
            }
            4 if width > 0 => {
                // Every bit the byte count can hold is set: the top limb exactly
                // fills its boundary (and the whole value is maximal for `nbytes`).
                limbs[width - 1] = mask;
            }
            _ => {}
        }
        limbs
    }

    /// Table coverage for `store_consttime_fixed`: the destination keeps the
    /// public width for a zero value, one or several leading zero limbs, a
    /// partial top limb, a top limb filled exactly, and both `width == d.len()`
    /// and `width > d.len()`. The sign is preserved only for a non-zero value.
    #[test]
    fn store_consttime_fixed_table_covers_the_storage_boundaries() {
        type Case = (Vec<Limb>, usize, bool, Vec<Limb>, bool);
        let cases: Vec<Case> = vec![
            // Zero value: an empty magnitude and an explicit all-zero one.
            (vec![], 4, true, vec![0, 0, 0, 0], false),
            (vec![0, 0, 0], 3, true, vec![0, 0, 0], false),
            // One leading zero limb, with the destination at the value's width.
            (vec![0xabc, 0], 2, true, vec![0xabc, 0], true),
            // Several leading zero limbs at the public width.
            (vec![0xabc, 0, 0, 0], 4, true, vec![0xabc, 0, 0, 0], true),
            // `width > value width`: the shorter value is zero-extended.
            (vec![0xabc], 3, true, vec![0xabc, 0, 0], true),
            // `width == value width`, with no spare limb.
            (vec![0xabc, 0xdef], 2, true, vec![0xabc, 0xdef], true),
            // The top limb is fully used.
            (vec![0xabc, u64::MAX], 2, true, vec![0xabc, u64::MAX], true),
            // The top limb is partial (high bits clear).
            (vec![0xabc, 0x00ff], 2, true, vec![0xabc, 0x00ff], true),
            // Width one and width zero.
            (vec![0xabc], 1, false, vec![0xabc], false),
            (vec![], 0, true, vec![], false),
        ];
        for (input, width, neg, want, want_neg) in cases {
            let mut dst = BigNum {
                d: Vec::new(),
                neg: 0,
                flags: 0,
            };
            assert!(
                store_consttime_fixed(Some(&mut dst), input, neg, width),
                "width={width}"
            );
            assert_eq!(dst.d, want, "width={width}");
            assert_eq!(dst.d.len(), width, "the public width is kept");
            assert_eq!(dst.neg != 0, want_neg, "width={width}");
        }
    }

    /// A magnitude wider than the public width is refused, never truncated, and
    /// the destination keeps its previous value. `from_stored` refuses a
    /// magnitude not left at exactly the requested width, which is what makes a
    /// normalised result take the growing path instead.
    #[test]
    fn fixed_width_storage_refuses_a_wider_magnitude_and_a_mismatched_view() {
        let mut dst = BigNum {
            d: vec![7, 8],
            neg: 1,
            flags: 0,
        };
        assert!(!store_consttime_fixed(
            Some(&mut dst),
            vec![1, 2, 3],
            false,
            2
        ));
        assert_eq!(
            dst.d,
            vec![7, 8],
            "a refusal must not truncate into the destination"
        );
        assert_eq!(dst.neg, 1);
        assert!(!store_consttime_fixed(None, vec![1], false, 4));

        let stored = BigNum {
            d: vec![1, 0, 0],
            neg: 0,
            flags: 0,
        };
        let view = FixedWidth::from_stored(&stored, 3)
            .unwrap_or_else(|| unreachable!("the magnitude is stored at three limbs"));
        assert_eq!(view.limbs(), &[1, 0, 0]);
        assert_eq!(view.stored_len(), 3);
        assert!(FixedWidth::from_stored(&stored, 4).is_none());
        assert!(FixedWidth::from_stored(&stored, 2).is_none());
        let normalised = BigNum {
            d: vec![1],
            neg: 0,
            flags: 0,
        };
        assert!(
            FixedWidth::from_stored(&normalised, 3).is_none(),
            "a normalised magnitude must not be read past its length"
        );
        let zero = BigNum {
            d: vec![0; 3],
            neg: 0,
            flags: 0,
        };
        assert!(FixedWidth::from_stored(&zero, 3).is_some());
    }

    /// Round-trip property: for every generated fitting case, `store_consttime_fixed`
    /// keeps the public width, `FixedWidth::from_stored` borrows exactly that
    /// initialised slice, and `to_bytes_fixed` equals both the authority's
    /// `BN_bn2binpad` and the padding writer. The shapes cover a zero value, one
    /// and several leading zero limbs, a partial top limb and a filled top limb.
    #[test]
    fn fixed_width_storage_round_trips_to_the_authoritative_encoding() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut checked = 0usize;
        for nbytes in 1..=33usize {
            let width = nbytes.div_ceil(8);
            for shape in 0..6usize {
                if (shape == 1 && width < 2) || (shape == 2 && width < 3) {
                    continue;
                }
                let limbs = fixed_width_case(&mut state, width, nbytes, shape);
                let mut dst = BigNum {
                    d: Vec::new(),
                    neg: 0,
                    flags: 0,
                };
                assert!(
                    store_consttime_fixed(Some(&mut dst), limbs.clone(), shape % 2 == 0, width),
                    "nbytes={nbytes} shape={shape}"
                );
                assert_eq!(dst.d.len(), width);
                let view = FixedWidth::from_stored(&dst, width).unwrap_or_else(|| {
                    unreachable!("the store left the magnitude at the public width")
                });
                assert_eq!(view.stored_len(), width);

                let mut out = vec![0u8; nbytes];
                to_bytes_fixed(view.limbs(), &mut out, false);

                let mut direct = vec![0u8; nbytes];
                to_bytes(&dst.d, &mut direct, false);
                assert_eq!(out, direct, "nbytes={nbytes} shape={shape}");

                let mut reference = vec![0xAAu8; nbytes];
                // SAFETY: `dst` is a live `BigNum` and `reference` is `nbytes`
                // writable bytes; the value was generated to fit that count.
                let rc = unsafe { BN_bn2binpad(&dst, reference.as_mut_ptr(), nbytes as c_int) };
                assert_eq!(rc, nbytes as c_int, "nbytes={nbytes} shape={shape}");
                assert_eq!(out, reference, "nbytes={nbytes} shape={shape}");

                let mut fixed_le = vec![0u8; nbytes];
                to_bytes_fixed(view.limbs(), &mut fixed_le, true);
                let mut reference_le = vec![0u8; nbytes];
                // SAFETY: as above; little-endian padding of the same live value.
                let rc_le =
                    unsafe { BN_bn2lebinpad(&dst, reference_le.as_mut_ptr(), nbytes as c_int) };
                assert_eq!(rc_le, nbytes as c_int);
                assert_eq!(fixed_le, reference_le, "nbytes={nbytes} shape={shape}");

                let mut copied = vec![0u64; width];
                assert!(copy_magnitude_fixed_width(&mut copied, &view));
                assert_eq!(copied, limbs, "stored_len == width copies every limb");
                checked += 1;
            }
        }
        assert!(checked >= 150, "the sweep must cover the boundary shapes");
    }

    /// The growing path preserves the value and zero-fills the extension at every
    /// width, and both the shared and mutable views agree with the authority's
    /// encoding. A destination already wider than the requested width is refused.
    #[test]
    fn zero_extend_storage_views_agree_with_the_stored_value() {
        let mut state = 0x0123_4567_89ab_cdefu64;
        for width in 0..=5usize {
            for len in 0..=width {
                let mut value: Vec<Limb> = (0..len).map(|_| fixed_width_next(&mut state)).collect();
                if len > 0 {
                    value[len - 1] |= 1;
                }
                let mut dst = BigNum {
                    d: value.clone(),
                    neg: 0,
                    flags: 0,
                };
                let view = zero_extend_storage(Some(&mut dst), width)
                    .unwrap_or_else(|| unreachable!("a narrower magnitude admits the extension"));
                assert_eq!(view.limbs().len(), width, "width={width} len={len}");
                assert!(view.stored_len() <= width);

                let mut out = vec![0u8; width * 8];
                to_bytes_fixed(view.limbs(), &mut out, false);
                let mut reference = vec![0xAAu8; width * 8];
                // SAFETY: `dst` is live and `reference` holds `width * 8` bytes.
                let rc =
                    unsafe { BN_bn2binpad(&dst, reference.as_mut_ptr(), (width * 8) as c_int) };
                assert_eq!(rc, (width * 8) as c_int, "width={width} len={len}");
                assert_eq!(out, reference, "width={width} len={len}");

                let mut dst_mut = BigNum {
                    d: value.clone(),
                    neg: 0,
                    flags: 0,
                };
                let buf = zero_extend_storage_mut(Some(&mut dst_mut), width)
                    .unwrap_or_else(|| unreachable!("the mutable extension cannot fail here"));
                assert_eq!(buf.len(), width);
                assert_eq!(&buf[..len], &value[..], "the low limbs are preserved");
                assert!(
                    buf[len..].iter().all(|&limb| limb == 0),
                    "the extension is zeroed"
                );
            }
        }

        let mut wider = BigNum {
            d: vec![1, 2, 3],
            neg: 0,
            flags: 0,
        };
        assert!(zero_extend_storage(Some(&mut wider), 2).is_none());
        assert!(zero_extend_storage(None, 2).is_none());
        assert!(zero_extend_storage_mut(Some(&mut wider), 2).is_none());
        assert!(zero_extend_storage_mut(None, 2).is_none());
    }

    /// The fallible growth path is reachable from these helpers through the
    /// test allocation seam: a refused extension answers `None`/`false` rather
    /// than aborting, and the destination is unchanged.
    #[test]
    fn fixed_width_allocation_failure_is_reported_and_the_destination_is_unchanged() {
        let mut dst = BigNum {
            d: Vec::new(),
            neg: 0,
            flags: 0,
        };
        {
            let _guard = crate::bn::alloc::test_fail::fail_after(0);
            assert!(!store_consttime_fixed(
                Some(&mut dst),
                vec![0x1234],
                false,
                4
            ));
        }
        assert!(
            dst.d.is_empty(),
            "a refused store leaves the destination untouched"
        );

        let mut shared = BigNum {
            d: vec![0x1234],
            neg: 0,
            flags: 0,
        };
        {
            let _guard = crate::bn::alloc::test_fail::fail_after(0);
            assert!(zero_extend_storage(Some(&mut shared), 4).is_none());
        }
        assert_eq!(shared.d, vec![0x1234]);

        let mut mutable = BigNum {
            d: vec![0x1234],
            neg: 0,
            flags: 0,
        };
        {
            let _guard = crate::bn::alloc::test_fail::fail_after(0);
            assert!(zero_extend_storage_mut(Some(&mut mutable), 4).is_none());
        }
        assert_eq!(mutable.d, vec![0x1234]);
    }

    /// Alias contract: `FixedWidth` holds a shared borrow of the magnitude for
    /// its whole lifetime, so the borrow checker rejects forming the `&mut`
    /// destination over the same storage. Overlapping source and destination is
    /// therefore refused by the type system, not checked at run time; this test
    /// exercises the only form safe code admits, disjoint buffers.
    #[test]
    fn fixed_width_copy_requires_disjoint_source_and_destination() {
        let storage = [0x1111_2222_3333_4444u64, 0x5555_6666_7777_8888];
        let view = FixedWidth {
            limbs: &storage,
            stored_len: 2,
        };
        let mut out = [0u64; 2];
        assert!(copy_magnitude_fixed_width(&mut out, &view));
        assert_eq!(out, storage);
        // The view still borrows the source after the copy: no `&mut storage` can
        // exist here, which is exactly the overlap the type system forbids.
        assert_eq!(view.limbs(), &storage);
    }

    /// ctgrind case for T8: the constant-time store's trim must not branch on the
    /// secret-derived result length.
    ///
    /// A magnitude of the public width whose limbs — and therefore the
    /// significant length and the top limb's value — are secret is marked
    /// undefined. The store must run the fixed-width scan without a conditional
    /// jump or secret-derived address. The resulting `BIGNUM` is never inspected
    /// here (its length is the declassified residual), only the public "store
    /// succeeded" answer is. `CTGRIND_CONTROL=1` branches on a marked limb as the
    /// negative control.
    ///
    /// Gate: `valgrind --tool=memcheck --error-exitcode=99 <test-bin> --exact
    /// bn::bignum::tests::ctgrind_store_consttime_result_length --nocapture`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ctgrind_store_consttime_result_length() {
        let width = 4usize;
        let mut d = vec![
            0x0123_4567_89ab_cdefu64,
            0x1122_3344_5566_7788,
            0x99aa_bbcc_ddee_ff00,
            0x0fed_cba9_8765_4321,
        ];
        // SAFETY: `d` is a live, uniquely borrowed buffer and the client-request
        // sequence only marks its bytes' definedness.
        unsafe {
            valgrind_make_mem_undefined(d.as_mut_ptr().cast::<u8>(), d.len() * 8);
        }
        if std::env::var_os("CTGRIND_CONTROL").is_some() {
            // Negative control: an address derived from a marked limb. Memcheck
            // must report it. A branch on the same limb is not enough in the
            // release profile: the optimiser is free to flatten `if` into a
            // select, and memcheck tracks data flow, not source branches.
            let haystack = [0u8; 8];
            let index = (d[0] & 1) as usize;
            // SAFETY: `index` is 0 or 1, inside `haystack`.
            let byte = unsafe { core::ptr::read_volatile(haystack.as_ptr().add(index)) };
            core::hint::black_box(byte);
        }
        let mut dst = BigNum {
            d: Vec::new(),
            neg: 0,
            flags: 0,
        };
        // Only the public answer is asserted; `dst`'s length is secret-derived and
        // deliberately not read here.
        assert!(store_consttime(Some(&mut dst), d, false, width));
        core::hint::black_box(&dst);
    }

    /// `VALGRIND_MAKE_MEM_UNDEFINED` as the amd64 client request (the same sequence
    /// as `bn::arith`'s test helper). Outside valgrind it is a few harmless register
    /// rotations, so the test also runs in the ordinary suite.
    #[cfg(target_arch = "x86_64")]
    unsafe fn valgrind_make_mem_undefined(addr: *mut u8, len: usize) {
        let args: [usize; 6] = [0x4D43_0001, addr as usize, len, 0, 0, 0];
        let _result: usize;
        // SAFETY: the sequence is the documented valgrind client-request pattern;
        // `args` lives for the duration of the asm and is only read.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => _result,
                out("rdi") _,
                options(nostack),
            );
        }
    }
}
