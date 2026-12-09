//! The reference-count protocol shared by the crate's `CRYPTO_REF_COUNT` gates.
//!
//! The authority's `include/internal/refcount.h` moves `CRYPTO_REF_COUNT` with relaxed
//! fetch-add and release fetch-sub operations and does not distinguish "the count reached
//! zero" from "the object is being torn down". That is sufficient for well-behaved C
//! reference counting, but `SSL_free`, `SSL_CTX_free`, `SSL_SESSION_free` and
//! `X509_STORE_free` all invoke application callbacks from inside the destructor body,
//! after the count reached zero. A callback can re-enter the same `*_free`; with the
//! authority's protocol the re-entrant call observes zero (or a negative count), mistakes
//! itself for the last reference and runs the destructor a second time.
//!
//! This module reserves the otherwise impossible count [`REF_DESTROYING`] (`i32::MIN`)
//! and lets the last releaser claim it with a compare-and-swap before running the body.
//! A re-entrant `*_free` observes the sentinel and returns without teardown, and
//! `*_up_ref` refuses to resurrect a zero or destroying object. The sentinel lives in the
//! existing atomic count, so no field, `#[repr(C)]` layout or exported signature changes.
//!
//! ## Divergence from the authority (§17)
//!
//! An over-free in the authority drives the count negative (the atomic arithmetic itself is
//! defined two's-complement, but the `REF_ASSERT_ISNT(i < 0)` diagnostic is compiled out
//! under `NDEBUG`), and the resulting second teardown is undefined behaviour. Its
//! `CRYPTO_UP_REF` on a zero count increments to one and then reports failure. This
//! protocol deliberately does not reproduce either defect: a `*_free` that
//! observes zero or [`REF_DESTROYING`] while the object's storage is still live is a
//! defined no-op, and `*_up_ref` reports failure without changing the count. At
//! `i32::MAX` the authority's atomic `CRYPTO_UP_REF` wraps the signed count to `i32::MIN`
//! and leaves it there: C11 defines signed atomic fetch-add as two's-complement
//! wraparound, so the atomic profile's result is defined rather than UB, and the public
//! wrapper reports failure because the new value is not greater than one. This
//! implementation uses a checked add: it reports the same public failure (`0`) but leaves
//! the count unchanged instead of wrapping it into this module's destroying sentinel or a
//! negative live count. On a live object with a positive count both operations preserve
//! the authority's observable answer and ordering.

use core::ffi::c_int;
use core::sync::atomic::{AtomicI32, Ordering};

/// The atomic operations the protocol below relies on.
///
/// This is a crate-private seam so the `cfg(loom)` harness can run the *same*
/// protocol over modelled atomics. Every product and ordinary-test build has
/// exactly one implementor, [`core::sync::atomic::AtomicI32`], and the generic
/// instantiation compiles to the same load/compare-exchange calls as a direct
/// call would. It is test instrumentation, not an extension point.
pub(crate) trait RefAtomic {
    /// Atomically read the count with `order`.
    fn load_ref(&self, order: Ordering) -> i32;

    /// Atomically replace `current` with `new` when the count still equals
    /// `current`, answering the observed value.
    fn compare_exchange_ref(
        &self,
        current: i32,
        new: i32,
        success: Ordering,
        failure: Ordering,
    ) -> Result<i32, i32>;
}

impl RefAtomic for AtomicI32 {
    fn load_ref(&self, order: Ordering) -> i32 {
        self.load(order)
    }

    fn compare_exchange_ref(
        &self,
        current: i32,
        new: i32,
        success: Ordering,
        failure: Ordering,
    ) -> Result<i32, i32> {
        self.compare_exchange(current, new, success, failure)
    }
}

/// The reserved count that marks an object whose destructor body is running.
///
/// A legitimate reference count is always positive, so `i32::MIN` can never collide with
/// a live count. It is stored in the object's existing `AtomicI32` and keeps the C layout
/// (same size and alignment as the authority's `int`).
pub(crate) const REF_DESTROYING: i32 = i32::MIN;

/// The result of releasing one reference with [`down_ref`].
pub(crate) enum DownRef {
    /// The caller released a non-final reference; the object still has at least one owner.
    Remaining,
    /// The caller won the last reference (the count moved `1 -> REF_DESTROYING`) and is the
    /// only caller permitted to run the destructor body.
    Last,
    /// The count already reached zero, or another caller is destroying the object. The call
    /// is a defined no-op: no destructor body may run.
    Retired,
}

/// `CRYPTO_DOWN_REF` with a destroying state: release one reference.
///
/// The down-ref is a release operation, exactly as the authority's `fetch_sub(1, Release)`.
/// The caller that claims the last reference does so with an `AcqRel`
/// compare-and-swap, which supplies both the release of its own reference and the acquire
/// ordering the authority obtains from `fence(Acquire)` when the count reaches zero.
///
/// # Safety
///
/// The caller must own exactly one reference to the object whose count `refs` is, and must
/// establish all of the following:
///
/// - the object's storage (and therefore `refs`) is live, and remains live until this call
///   returns;
/// - no other caller releases this same reference (each reference is released exactly once);
/// - if the result is [`DownRef::Last`], this caller is the unique destructor runner: it may
///   run the destructor body exactly once and must not use the object afterwards, except
///   that the storage stays readable until the body has finished and is released.
///
/// `DownRef::Retired` covers a re-entrant release of an already-retired object; it is not a
/// licence to call this function on an object the caller does not own.
pub(crate) unsafe fn down_ref<A: RefAtomic>(refs: &A) -> DownRef {
    loop {
        let n = refs.load_ref(Ordering::Acquire);
        // A zero or negative count means the object is already retired; `REF_DESTROYING`
        // is the explicit state installed by the last reference. Neither may be released
        // again.
        if n == REF_DESTROYING || n <= 0 {
            return DownRef::Retired;
        }
        if n == 1 {
            match refs.compare_exchange_ref(1, REF_DESTROYING, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return DownRef::Last,
                // Another thread changed the count between the load and the swap; re-read
                // and retry so the racing reference is accounted for.
                Err(_) => continue,
            }
        }
        match refs.compare_exchange_ref(n, n - 1, Ordering::Release, Ordering::Acquire) {
            Ok(_) => return DownRef::Remaining,
            Err(_) => continue,
        }
    }
}

/// `CRYPTO_UP_REF` that refuses a zero, negative or destroying count.
///
/// A live object always has a positive count, for which this returns the authority's
/// answer (`1`, because the new count is greater than one) and uses the authority's
/// relaxed ordering. Zero and [`REF_DESTROYING`] are never incremented: the call reports
/// failure (`0`) without resurrecting an object that is being, or has been, retired.
///
/// # Safety
///
/// The caller must establish all of the following:
///
/// - a published positive count exists: the object's constructor has published a count of
///   at least one, and that publication is visible to this call (a count still being
///   initialised, or one already retired, is not a live object);
/// - the caller holds a reference, or acts on behalf of an owner whose reference will not
///   be released for the duration of the call (as `SSL_dup` does for its caller);
/// - the object's storage (and therefore `refs`) is live for the duration of the call.
///
/// On success the caller owns exactly one new reference and is responsible for releasing it
/// exactly once through [`down_ref`] or the object's `*_free` path. On refusal the caller
/// acquires nothing, so it owes no release.
pub(crate) unsafe fn up_ref<A: RefAtomic>(refs: &A) -> c_int {
    loop {
        let n = refs.load_ref(Ordering::Relaxed);
        if n == REF_DESTROYING || n <= 0 {
            return 0;
        }
        // A live count at `i32::MAX` cannot be incremented by this crate: the authority's
        // C11/GNU atomic path wraps it to `i32::MIN` (defined two's-complement behaviour,
        // C11 7.17.7.5), and its non-atomic fallback's `n + 1` may overflow (undefined
        // behaviour in C). Here a wrap would fabricate the destroying sentinel, so the
        // checked add refuses without modifying the count, matching the zero and destroying
        // answers.
        let Some(next) = n.checked_add(1) else {
            return 0;
        };
        match refs.compare_exchange_ref(n, next, Ordering::Relaxed, Ordering::Relaxed) {
            // `compare_exchange` answers the *previous* value. A positive `n` makes the new
            // count greater than one, which is the authority's `1` answer.
            Ok(_) => return 1,
            Err(_) => continue,
        }
    }
}
