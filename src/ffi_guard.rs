//! FFI boundary: the invariant that no Rust panic may unwind into C.
//!
//! `docs/RELEASE_GATES.md` §6 and `docs/UNSAFE.md` §3 make this a hard rule:
//! every exported `extern "C"` function establishes an unwind boundary or
//! otherwise guarantees non-unwinding behaviour.
//!
//! ## The invariant is absolute
//!
//! [`guard_ffi`] **always** catches and **never** resumes. Its behaviour does not
//! depend on `debug_assertions`, on the build profile, on an environment
//! variable, or on whether a test is running. That is deliberate:
//!
//! > A boundary whose unwind behaviour varies by configuration is not a boundary.
//!
//! An earlier design resumed the panic in debug builds so that a defect would
//! fail tests loudly. That is a good property to want and a bad way to get it: it
//! meant the control-flow edge "unwind into C" existed in one configuration and
//! not another, so the invariant held only where it was least needed. The edge is
//! now absent from every configuration.
//!
//! ## Getting loud failures without a conditional boundary
//!
//! Instead of propagating, the boundary:
//!
//! * bumps a process-wide counter that tests assert on. The counter is owned by
//!   the crypto artifact's `ffi` module and reached through
//!   [`crate::crypto_abi::openssl_rs_ffi_panic_recorded`], so this module names
//!   the boundary, not the state;
//! * writes a fixed diagnostic to `stderr` (a write, never an unwind).
//!
//! Tests therefore still fail loudly — they assert that the counter moved and the
//! documented failure value was returned — while the ABI boundary itself is
//! unconditional.
//!
//! ## Stateless leaf
//!
//! This module exists so the SSL artifact can reach the panic boundary without
//! compiling the stateful `ffi` module. It carries **no** `static`, no
//! `thread_local!`, no once-cell and no allocator/error-queue item. The only
//! state the boundary touches is the process-global counter, which lives with
//! its single owner (libcrypto) behind the internal-ABI bump function. The
//! `stderr` handle is the standard library's, not module state.
//!
//! ## Residual: the panic payload is dropped
//!
//! The payload is not surfaced, because the standard panic payload is not
//! ABI-stable and cannot cross into C. The diagnostic names the condition but
//! not the payload. This is recorded as an obligation rather than hidden; see
//! `forensics/atlas/phase1-completeness.json`.

use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// The fixed diagnostic written on the panic path. A byte slice, so the write
/// cannot allocate and cannot itself panic through formatting.
const PANIC_DIAGNOSTIC: &[u8] =
    b"openssl-rs: panic caught at the FFI boundary (defect); returning the documented failure value\n";

/// Run `f` across an FFI boundary, returning `on_panic` if it panics.
///
/// This is the **only** sanctioned way to call fallible Rust from an exported
/// `extern "C"` function:
///
/// ```ignore
/// #[no_mangle]
/// pub extern "C" fn SOME_OpenSSL_function(arg: *mut Foo) -> c_int {
///     guard_ffi(-1, || {
///         // ... may panic; must never unwind into C ...
///         0
///     })
/// }
/// ```
///
/// The closure is not required to be `UnwindSafe`. This is deliberate and sound
/// here: an FFI entry point makes no promise that its *state* is consistent after
/// a panic — it promises only not to unwind. State left inconsistent by a
/// panicking FFI call is itself the defect to fix, not something this boundary
/// can repair.
#[inline]
pub fn guard_ffi<T, F>(on_panic: T, f: F) -> T
where
    F: FnOnce() -> T,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(_payload) => {
            // The payload is dropped deliberately: it is not ABI-stable and
            // cannot cross into C. Record the event with its single owner
            // (libcrypto), then report to `stderr`.
            crate::crypto_abi::openssl_rs_ffi_panic_recorded();
            let _ = std::io::stderr().write_all(PANIC_DIAGNOSTIC);
            on_panic
        }
    }
}
