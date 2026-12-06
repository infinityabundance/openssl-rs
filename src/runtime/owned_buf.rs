//! Compatibility re-export of the shared allocator-seam byte-buffer owner.
//!
//! [`OwnedBuf`] moved to the stateless [`crate::owned_leaf::owned_buf`] leaf so
//! both artifacts compile it; its release calls the exported `CRYPTO_*` ABI
//! rather than the implementing `runtime::mem` module. This file preserves the
//! established `crate::runtime::owned_buf::OwnedBuf` path for the crypto tree.

pub(crate) use crate::owned_leaf::OwnedBuf;
