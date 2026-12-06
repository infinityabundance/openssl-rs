//! The opaque `CTLOG_STORE` handle that both artifacts compile.
//!
//! The SSL tree stores, loads into and releases a certificate-transparency log
//! store, but never inspects one: the concrete, stateful `CtlogStore` layout
//! stays in the crypto-only `ct::ct_log` tree and this leaf names the handle.
//!
//! SPDX-License-Identifier: Apache-2.0

/// Opaque `CTLOG_STORE *` as the SSL artifact names it.
#[repr(C)]
pub struct CtlogStoreHandle {
    _opaque: [u8; 0],
}

const _: () = {
    assert!(core::mem::size_of::<CtlogStoreHandle>() == 0);
    assert!(core::mem::align_of::<CtlogStoreHandle>() == 1);
};
