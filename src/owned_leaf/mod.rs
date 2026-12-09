//! Shared, stateless leaf for the crate's allocator-seam owner types and the
//! volatile cleansing primitive.
//!
//! These owners (`OwnedBuf`, `OwnedStr`/`OwnedCStr`, `SecretArray`) release or
//! cleanse storage they own, but the storage itself is allocated through the
//! exported `CRYPTO_*` / `OPENSSL_cleanse` ABI. Each type reaches that ABI
//! through the [`crate::crypto_abi`] declarations rather than the implementing
//! `runtime` module, so both artifacts can compile the owner logic: in the
//! monolithic build the declaration and the `#[no_mangle]` definition are the
//! same function, and in a split build the SSL artifact resolves the symbol from
//! the crypto artifact that owns it.
//!
//! The types themselves hold no process-global state (the test-only drop probes
//! are `cfg(test)`), so this leaf is stateless and is compiled into both
//! artifacts. `crate::runtime::{owned_buf, owned_str, secret, mem}` re-export
//! these items, preserving every existing crypto-tree path. See
//! `forensics/rt-split/ARCHIVE-SPLIT-BREAKDOWN-2.md`.

pub(crate) mod owned_buf;
pub(crate) mod owned_str;
pub(crate) mod secret;

pub(crate) use owned_buf::OwnedBuf;
pub(crate) use owned_str::{OwnedCStr, OwnedStr};
pub(crate) use secret::SecretArray;

// Layout pins for the moved types. None is `#[repr(C)]` and none appears in an
// exported signature (they are `pub(crate)` opaque Rust types), so their layout
// is not an ABI contract; these assertions only prevent accidental drift from
// the pre-move definitions, which were moved verbatim (no field or attribute
// change). The sizes are the values the pre-move definitions had.
const _: () = {
    assert!(core::mem::size_of::<OwnedBuf>() == 32);
    assert!(core::mem::align_of::<OwnedBuf>() == 8);
    assert!(core::mem::size_of::<OwnedStr>() == 24);
    assert!(core::mem::align_of::<OwnedStr>() == 8);
    assert!(core::mem::size_of::<OwnedCStr>() == 24);
    assert!(core::mem::align_of::<OwnedCStr>() == 8);
    // `SecretArray<N>` is `[u8; N]`; pin one concrete width and the alignment.
    assert!(core::mem::size_of::<SecretArray<32>>() == 32);
    assert!(core::mem::align_of::<SecretArray<32>>() == 1);
    assert!(core::mem::size_of::<secret::SecretRef<'static, u8>>() == 16);
    assert!(core::mem::align_of::<secret::SecretRef<'static, u8>>() == 8);
};
