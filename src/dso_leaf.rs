//! Opaque handles for the `runtime::dso_shared` accessors that both artifacts
//! compile.
//!
//! The SSL tree never dereferences a stored configuration command: it receives
//! one from the accessor and hands it straight back to `conf_ssl_get_cmd`. The
//! handle therefore has no pointee-layout requirement, and the concrete
//! `SslConfCmd` layout stays private to the crypto-only `runtime::conf` tree.
//!
//! SPDX-License-Identifier: Apache-2.0

/// Opaque `const SSL_CONF_CMD *` as the SSL artifact names it.
#[repr(C)]
pub(crate) struct SslConfCmdHandle {
    _opaque: [u8; 0],
}

const _: () = {
    assert!(core::mem::size_of::<SslConfCmdHandle>() == 0);
    assert!(core::mem::align_of::<SslConfCmdHandle>() == 1);
};
