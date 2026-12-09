//! The stateless SRP row layout that both artifacts compile.
//!
//! `SrpGN` is the authority's `struct SRP_gN_st` — an id string and the
//! generator/modulus it borrows. The type reaches no
//! `static`/`thread_local!`/`OnceLock`; the RFC 5054 table and the exported
//! `SRP_*` entry points stay in the crypto-only `crate::srp` tree, which
//! re-exports this type for the existing paths.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_char;

use crate::evp_leaf::BigNum;

/// `struct SRP_gN_st` — `include/openssl/srp.h.in:99-103`. One known RFC 5054 group: its
/// id string and the generator and modulus it borrows.
#[repr(C)]
pub(crate) struct SrpGN {
    /// `char *id` — the group's id, a process-lifetime string constant.
    pub(crate) id: *mut c_char,
    /// `const BIGNUM *g` — the generator, borrowed from [`crate::bn::bn_srp`].
    pub(crate) g: *const BigNum,
    /// `const BIGNUM *N` — the modulus, borrowed from [`crate::bn::bn_srp`].
    pub(crate) n: *const BigNum,
}

// Pin the moved struct's layout: three pointers in the authority's order.
const _: () = {
    const P: usize = core::mem::size_of::<*const ()>();
    assert!(core::mem::align_of::<SrpGN>() == core::mem::align_of::<*const ()>());
    assert!(core::mem::offset_of!(SrpGN, id) == 0);
    assert!(core::mem::offset_of!(SrpGN, g) == P);
    assert!(core::mem::offset_of!(SrpGN, n) == 2 * P);
    assert!(core::mem::size_of::<SrpGN>() == 3 * P);
};
