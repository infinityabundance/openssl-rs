//! Opaque `CRYPTO_RWLOCK *` handle shared by both artifacts.
//!
//! `typedef void CRYPTO_RWLOCK` is an opaque handle: consumers only ever hold a
//! `*mut CryptoRwlock` and pass it to the exported `CRYPTO_THREAD_*` functions.
//! The handle has no layout (`[u8; 0]`), so it carries no state and both
//! artifacts compile it; the concrete lock lives in the gated
//! `crate::runtime::thread` and is reached only behind the ABI boundary.
//!
//! SPDX-License-Identifier: Apache-2.0

/// Opaque handle matching the C `CRYPTO_RWLOCK *` (`typedef void CRYPTO_RWLOCK`).
#[repr(C)]
pub struct CryptoRwlock {
    _private: [u8; 0],
}
