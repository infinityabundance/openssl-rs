//! The opaque `OSSL_PARAM_BLD` handle the SSL tree passes between the
//! `OSSL_PARAM_BLD_*` entry points.
//!
//! The SSL tree never inspects a builder: it creates one, pushes parameters
//! through it, converts it to an `OSSL_PARAM` array and frees it. The concrete
//! builder layout therefore stays private to the crypto-only `params::build`
//! tree, and the exported wrappers (`params_bld_abi`) cast at the boundary.
//!
//! SPDX-License-Identifier: Apache-2.0

/// Opaque `OSSL_PARAM_BLD *` as the SSL artifact names it.
#[repr(C)]
pub(crate) struct ParamBldHandle {
    _opaque: [u8; 0],
}

const _: () = {
    assert!(core::mem::size_of::<ParamBldHandle>() == 0);
    assert!(core::mem::align_of::<ParamBldHandle>() == 1);
};
