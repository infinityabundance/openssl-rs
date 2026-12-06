//! `OPENSSL_INIT_SETTINGS` — a dependency-free layout leaf.
//!
//! The struct is caller-allocated (`OPENSSL_INIT_new` returns a pointer to it), so
//! its field order and size are the ABI of the internal `struct
//! ossl_init_settings_st` (`include/crypto/types.h`). It lives here, rather than in
//! `crate::runtime::conf::init_settings`, so an artifact that only needs to *name*
//! the type — the SSL artifact declares `OPENSSL_init_crypto` — does not thereby
//! depend on the `runtime::conf` tree.
//!
//! The type stays reachable through the re-export in
//! `crate::runtime::conf::init_settings`, so every established
//! `runtime::{conf::init_settings,init}::OpenSslInitSettings` path keeps working.
//! Moving the definition changes no field order, size or offset.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::{c_char, c_ulong};

/// The C `struct ossl_init_settings_st`, private to the library.
#[repr(C)]
pub struct OpenSslInitSettings {
    /// The configuration file to load, or NULL for the default.
    pub(crate) filename: *mut c_char,
    /// The application name whose section is used, or NULL.
    pub(crate) appname: *mut c_char,
    /// The `CONF_MFLAGS_*` word the loader is called with.
    pub(crate) flags: c_ulong,
}

// The `OPENSSL_INIT_*` option bits the SSL artifact names. They live here so an
// artifact that only declares `OPENSSL_init_crypto` does not depend on
// `runtime::init`; `runtime::init` re-exports them for existing paths. Numeric
// values are the authority's (`crypto.h`).
/// `OPENSSL_INIT_ADD_ALL_CIPHERS`
pub(crate) const OPENSSL_INIT_ADD_ALL_CIPHERS: u64 = 0x0000_0004;
/// `OPENSSL_INIT_ADD_ALL_DIGESTS`
pub(crate) const OPENSSL_INIT_ADD_ALL_DIGESTS: u64 = 0x0000_0008;
/// `OPENSSL_INIT_LOAD_CONFIG`
pub(crate) const OPENSSL_INIT_LOAD_CONFIG: u64 = 0x0000_0040;
