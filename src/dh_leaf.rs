//! The opaque `DH` handle the SSL tree names in the legacy temp-DH callback
//! type.
//!
//! The callback is stored and never invoked by this reduction, and the
//! authority's `DH` object is opaque at the ABI (`DH *`). The concrete
//! `crate::dh::Dh` layout therefore stays in the crypto-only `dh` tree; the SSL
//! artifact names only this handle.
//!
//! SPDX-License-Identifier: Apache-2.0

/// Opaque `DH *` as the SSL artifact names it.
#[repr(C)]
pub struct DhHandle {
    _opaque: [u8; 0],
}

const _: () = {
    assert!(core::mem::size_of::<DhHandle>() == 0);
    assert!(core::mem::align_of::<DhHandle>() == 1);
};
