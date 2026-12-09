//! Stateless error raising and peeking over the crypto artifact's exported
//! `ERR_*` ABI.
//!
//! The SSL artifact must raise and inspect errors without compiling
//! `runtime::err`'s per-thread queue. This module deliberately carries **no
//! state**: no statics, no `thread_local!`, no `OnceLock`. Every function below
//! reaches libcrypto's single error state through an exported symbol, so the SSL
//! DSO owns no queue of its own.

use crate::crypto_abi;
use core::ffi::{c_char, c_int, c_ulong};

/// `ERR_LIB_SYS`, the one library whose errors are packed as system codes.
const ERR_LIB_SYS: c_int = 2;

/// `ERR_SYSTEM_MASK` (`err.h`): the low bits of a system error.
const ERR_SYSTEM_MASK: c_ulong = 0x7FFF_FFFF;

/// `ERR_SYSTEM_FLAG`.
const ERR_SYSTEM_FLAG: c_ulong = 0x8000_0000;

/// `ERR_LIB_OFFSET` / `ERR_LIB_MASK` — the packed library field.
const ERR_LIB_OFFSET: c_ulong = 23;
const ERR_LIB_MASK: c_ulong = 0xFF;

/// `ERR_REASON_MASK` — the packed reason field.
const ERR_REASON_MASK: c_ulong = 0x7FFFFF;

/// The empty C string stored in place of NULL, exactly as the authority does.
const EMPTY_C: *const c_char = c"".as_ptr();

/// `ERR_GET_LIB`.
fn get_lib(e: c_ulong) -> c_ulong {
    if (e & ERR_SYSTEM_FLAG) != 0 {
        ERR_LIB_SYS as c_ulong
    } else {
        (e >> ERR_LIB_OFFSET) & ERR_LIB_MASK
    }
}

/// `ERR_GET_REASON`.
fn get_reason(e: c_ulong) -> c_ulong {
    if (e & ERR_SYSTEM_FLAG) != 0 {
        e & ERR_SYSTEM_MASK
    } else {
        e & ERR_REASON_MASK
    }
}

/// `ERR_GET_REASON(ERR_peek_last_error())` — the reason of the queue's last
/// entry, read through the exported call.
///
/// # Safety
///
/// There is no precondition: the function takes no arguments and touches only
/// the calling thread's own queue.
pub(crate) fn peek_last_reason() -> c_ulong {
    let e = crypto_abi::ERR_peek_last_error();
    if e == 0 {
        0
    } else {
        get_reason(e)
    }
}

/// `ERR_GET_LIB(ERR_peek_last_error())` — the library of the queue's last
/// entry, read through the exported call.
///
/// # Safety
///
/// There is no precondition: the function takes no arguments and touches only
/// the calling thread's own queue.
pub(crate) fn peek_last_lib() -> c_ulong {
    let e = crypto_abi::ERR_peek_last_error();
    if e == 0 {
        0
    } else {
        get_lib(e)
    }
}

/// `ERR_raise(lib, reason)` at explicit coordinates, without compiling the
/// error module's state.
///
/// # Safety
/// `file` must be NULL or a NUL-terminated C string.
pub(crate) unsafe fn raise_with(lib: c_int, reason: c_int, file: *const c_char, line: c_int) {
    // `ERR_new()` claims and clears the slot, `ERR_set_debug()` installs the
    // coordinates, and `ERR_set_error(.., NULL)` records the library and reason.
    crypto_abi::ERR_new();
    // SAFETY: `file` is NULL or NUL-terminated per this function's contract; `EMPTY_C` is the
    // authority's empty function name (stored as NULL).
    unsafe { crypto_abi::ERR_set_debug(file, line, EMPTY_C) };
    // SAFETY: a NULL message is exactly `ERR_set_error(lib, reason, NULL)`, which clears data.
    unsafe { crypto_abi::openssl_rs_err_set_error(lib, reason, core::ptr::null()) };
}
