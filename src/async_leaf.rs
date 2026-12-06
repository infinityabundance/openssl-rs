//! The opaque async-wait handle and the platform `OSSL_ASYNC_FD` spelling that
//! both artifacts compile.
//!
//! `ASYNC_WAIT_CTX` is a concrete, stateful structure; the SSL tree only stores
//! and forwards its pointer, so the layout stays in the crypto-only
//! `async::async_wait` tree and this leaf names the handle. `OSSL_ASYNC_FD` is a
//! plain `int` on the admitted profile.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_int;

/// `OSSL_ASYNC_FD` — `include/openssl/types.h`; `int` on the admitted profile.
pub(crate) type OsslAsyncFd = c_int;

/// Opaque `ASYNC_WAIT_CTX *` as the SSL artifact names it.
#[repr(C)]
pub struct AsyncWaitCtx {
    _opaque: [u8; 0],
}

const _: () = {
    assert!(core::mem::size_of::<AsyncWaitCtx>() == 0);
    assert!(core::mem::align_of::<AsyncWaitCtx>() == 1);
};
