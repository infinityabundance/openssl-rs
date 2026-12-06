//! Shared scalar leaf for the authority's `time_t`.
//!
//! [`TimeT`] is a pure type alias for `long` on the admitted `x86_64-linux`
//! profile, with no invariant or state. It lives here so the shared X.509 leaf
//! can name the `time_t check_time` field without reaching the gated `runtime`
//! tree; `runtime::time` re-exports it for the existing crypto-tree paths.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_long;

/// `time_t` on the admitted profile — `long`, 64-bit on x86-64.
pub type TimeT = c_long;

// Pin the moved alias's layout to its pre-move value: exactly a `c_long`.
const _: () = {
    assert!(core::mem::size_of::<TimeT>() == core::mem::size_of::<c_long>());
    assert!(core::mem::align_of::<TimeT>() == core::mem::align_of::<c_long>());
};
