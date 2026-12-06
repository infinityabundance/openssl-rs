//! The process-global panic counter owned by the crypto artifact's `ffi` module.
//!
//! [`crate::ffi_guard::guard_ffi`] is the stateless unwind boundary itself (it
//! always catches and never resumes; see that module's documentation for the
//! invariant). The one piece of state the boundary touches is the process-global
//! `PANICS_CAUGHT` counter defined here, which exists so tests can prove the
//! boundary actually caught a panic rather than merely returning a default.
//!
//! ## Why the counter lives here
//!
//! The counter is a process-global that the two artifacts would otherwise each
//! define. Rather than duplicate it, this module owns it and exports a single
//! bump entry point, `openssl_rs_ffi_panic_recorded`, declared in
//! [`crate::crypto_abi`] and listed in `forensics/tools/internal_exports.py`.
//! The stateless `ffi_guard` leaf calls that entry point, so libssl records a
//! caught panic in libcrypto's single counter without compiling this module.
//! This is the same single-owner accessor pattern used for the `ERR` setter and
//! the thread-local bridge.
//!
//! ## Behaviour preserved
//!
//! The increment point, ordering, observable value and `stderr` behaviour are
//! unchanged from the pre-split `guard_ffi`: the counter is bumped first, then
//! the fixed diagnostic is written, and the documented failure value is
//! returned. Nothing here changes the catch/resume or error-code semantics of
//! the boundary.

use std::sync::atomic::{AtomicUsize, Ordering};

/// Number of panics caught at the FFI boundary since process start.
static PANICS_CAUGHT: AtomicUsize = AtomicUsize::new(0);

/// The stateless boundary, re-exported so the existing `crate::ffi::guard_ffi`
/// paths keep resolving while SSL callers name `crate::ffi_guard::guard_ffi`.
pub use crate::ffi_guard::guard_ffi;

/// `void openssl_rs_ffi_panic_recorded(void)` — bump the caught-panic counter.
///
/// One owner, one increment. The stateless boundary calls this instead of
/// touching [`PANICS_CAUGHT`] directly, so the SSL artifact reaches the counter
/// through the crypto ABI rather than through this module's state.
#[no_mangle]
pub extern "C" fn openssl_rs_ffi_panic_recorded() {
    PANICS_CAUGHT.fetch_add(1, Ordering::Relaxed);
}

/// Number of panics caught at the FFI boundary since process start.
///
/// This exists so that tests can prove the boundary actually caught a panic
/// rather than merely returning a default, without the boundary having to
/// change behaviour for the test's benefit.
pub fn panics_caught() -> usize {
    PANICS_CAUGHT.load(Ordering::Relaxed)
}

/// Rust-only helper: propagate a panic instead of catching it.
///
/// **Never call this from an `extern "C"` function.** It exists so that tests of
/// *Rust* call paths can observe the original panic payload, which
/// [`crate::ffi_guard::guard_ffi`] deliberately discards. Test-only by
/// construction.
#[cfg(test)]
pub(crate) fn propagate_for_test<T, F>(f: F) -> T
where
    F: FnOnce() -> T,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

#[cfg(test)]
// `unwrap_used` is denied crate-wide for product code, where it is a real hazard
// on the FFI path. In tests an `unwrap()` that fails is the desired loud
// failure, so the lint is allowed here rather than weakened globally.
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Takes the crate-wide global-state lock. `PANICS_CAUGHT` is a
    /// process-global counter that *any* `guard_ffi` call in any test can
    /// increment, so two tests asserting on it here must not run concurrently
    /// with each other or with any other panicking path:
    /// [`crate::test_support::lock_global_state`] is the one lock every
    /// global-touching test shares, not a lock local to this module.
    fn lock() -> crate::test_support::GlobalStateGuard {
        crate::test_support::lock_global_state()
    }

    #[test]
    fn returns_value_when_no_panic() {
        assert_eq!(guard_ffi(-1, || 42), 42);
    }

    #[test]
    #[allow(clippy::panic)] // deliberately provoking a panic on the FFI path
    fn boundary_catches_and_returns_the_documented_failure_value() {
        let _guard = lock();
        let before = panics_caught();
        // The critical assertion: this call RETURNS. If the boundary resumed,
        // this line would unwind and the test would fail.
        let value = guard_ffi(-1, || panic!("boom"));
        assert_eq!(value, -1, "the documented failure value must be returned");
        assert_eq!(
            panics_caught(),
            before + 1,
            "the boundary must record that it caught a panic"
        );
    }

    #[test]
    #[allow(clippy::panic)]
    fn boundary_neutralises_the_panic_in_every_configuration() {
        let _guard = lock();
        // Directly encode the invariant: catching happens, and the panic does
        // NOT escape this call, regardless of build configuration.
        let outer = std::panic::catch_unwind(|| guard_ffi(0, || panic!("boom")));
        assert!(outer.is_ok(), "guard_ffi must never let a panic escape");
        assert_eq!(outer.unwrap(), 0);
    }

    #[test]
    #[allow(clippy::panic)]
    fn test_helper_still_propagates_for_rust_call_paths() {
        // The test-only helper exists precisely so payload-level assertions
        // remain possible without weakening the ABI boundary.
        let result = std::panic::catch_unwind(|| propagate_for_test(|| panic!("boom")));
        assert!(result.is_err());
    }
}
