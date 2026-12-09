//! Handle-typed exported definitions of the `ASYNC_WAIT_CTX_*` ABI the SSL tree
//! calls.
//!
//! `crypto_abi` declares the three entry points with the opaque
//! [`AsyncWaitCtx`] handle from `async_leaf`. The definitions here are the
//! exported symbols those declarations bind to: each names the same handle type,
//! so the declaration and the definition agree under
//! `forensics/tools/abi_signature_manifest.py`, and casts to the concrete
//! `crate::crypto_async::async_wait::AsyncWaitCtx` only inside the boundary. A pointer
//! cast carries no pointee layout obligation.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_int;

use crate::async_leaf::{AsyncWaitCtx, OsslAsyncFd};

/// `int ASYNC_WAIT_CTX_get_all_fds(ASYNC_WAIT_CTX *ctx, OSSL_ASYNC_FD *fd,
/// size_t *numfds)`.
///
/// # Safety
/// `ctx` must be live; `numfds` writable; `fd` NULL or a buffer with room for
/// every live entry.
#[no_mangle]
pub(crate) unsafe extern "C" fn ASYNC_WAIT_CTX_get_all_fds(
    ctx: *mut AsyncWaitCtx,
    fd: *mut OsslAsyncFd,
    numfds: *mut usize,
) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe {
        crate::crypto_async::async_wait::async_wait_ctx_get_all_fds(
            ctx.cast::<crate::crypto_async::async_wait::AsyncWaitCtx>(),
            fd,
            numfds,
        )
    }
}

/// `int ASYNC_WAIT_CTX_get_changed_fds(ASYNC_WAIT_CTX *ctx, OSSL_ASYNC_FD *addfd,
/// size_t *numaddfds, OSSL_ASYNC_FD *delfd, size_t *numdelfds)`.
///
/// # Safety
/// `ctx` must be live; `numaddfds`/`numdelfds` writable; `addfd`/`delfd` NULL or
/// buffers with room for every changed entry.
#[no_mangle]
pub(crate) unsafe extern "C" fn ASYNC_WAIT_CTX_get_changed_fds(
    ctx: *mut AsyncWaitCtx,
    addfd: *mut OsslAsyncFd,
    numaddfds: *mut usize,
    delfd: *mut OsslAsyncFd,
    numdelfds: *mut usize,
) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe {
        crate::crypto_async::async_wait::async_wait_ctx_get_changed_fds(
            ctx.cast::<crate::crypto_async::async_wait::AsyncWaitCtx>(),
            addfd,
            numaddfds,
            delfd,
            numdelfds,
        )
    }
}

/// `int ASYNC_WAIT_CTX_get_status(ASYNC_WAIT_CTX *ctx)`.
///
/// # Safety
/// `ctx` must be live.
#[no_mangle]
pub(crate) unsafe extern "C" fn ASYNC_WAIT_CTX_get_status(ctx: *mut AsyncWaitCtx) -> c_int {
    // SAFETY: the caller's contract; a pointer cast asserts no pointee layout.
    unsafe { crate::crypto_async::async_wait::async_wait_ctx_get_status(ctx.cast()) }
}
