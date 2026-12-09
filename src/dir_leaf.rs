//! The stateless part of the directory walk (`runtime::dir`) that both artifacts
//! compile.
//!
//! `OpenSslDirCtx` is the authority's `struct LP_dir_context_st` as far as its
//! size and its `entry_name` interior pointer are concerned: one opaque `DIR *`
//! and `char entry_name[PATH_MAX + 1]`. The type reaches no
//! `static`/`thread_local!`/`OnceLock`; the allocator calls, the `errno`
//! handling and the two exported entry points stay in the crypto-only
//! `crate::runtime::dir`, which re-exports this type for the existing paths.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_void};

/// `LP_ENTRY_SIZE` — `PATH_MAX` on the admitted profile.
pub(crate) const LP_ENTRY_SIZE: usize = 4096;

/// `struct LP_dir_context_st`, as far as its size and its `entry_name` interior
/// pointer are concerned. The `DIR *` is kept as an opaque `*mut c_void` because
/// only the C shim ever dereferences it.
#[repr(C)]
pub struct OpenSslDirCtx {
    /// The platform's `DIR *`, from `openssl_rs_dir_open`.
    pub(crate) dir: *mut c_void,
    /// `char entry_name[LP_ENTRY_SIZE + 1]`.
    pub(crate) entry_name: [c_char; LP_ENTRY_SIZE + 1],
}

// Pin the moved struct's layout: the pointer, then the whole entry buffer.
const _: () = {
    const P: usize = core::mem::size_of::<*const ()>();
    assert!(core::mem::align_of::<OpenSslDirCtx>() == core::mem::align_of::<*const ()>());
    assert!(core::mem::offset_of!(OpenSslDirCtx, dir) == 0);
    assert!(core::mem::offset_of!(OpenSslDirCtx, entry_name) == P);
    assert!(core::mem::size_of::<OpenSslDirCtx>() == (P + LP_ENTRY_SIZE + 1).div_ceil(P) * P);
};
