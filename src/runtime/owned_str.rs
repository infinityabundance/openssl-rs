//! Compatibility re-export of the shared allocator-seam C-string owners.
//!
//! [`OwnedStr`] and [`OwnedCStr`] moved to the stateless
//! [`crate::owned_leaf::owned_str`] leaf so both artifacts compile them; their
//! release calls the exported `CRYPTO_*` ABI rather than the implementing
//! `runtime::mem` module. This file preserves the established
//! `crate::runtime::owned_str::*` paths for the crypto tree.

pub(crate) use crate::owned_leaf::{OwnedCStr, OwnedStr};
