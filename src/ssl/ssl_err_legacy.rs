//! Phase 14.10 — `ssl/ssl_err_legacy.c`: the legacy error-string loader.
//!
//! The whole of the unit: `ERR_load_SSL_strings`, the deprecated spelling of the
//! `OPENSSL_INIT_LOAD_SSL_STRINGS` initialisation. The authority's `#ifndef
//! OPENSSL_NO_DEPRECATED_3_0` arm is taken (the profile admits the deprecated API), so the
//! function is not the `NON_EMPTY_TRANSLATION_UNIT` alternative.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::ffi::c_int;

use crate::crypto_abi::openssl_rs_init_crypto_default;

/// `OPENSSL_INIT_LOAD_SSL_STRINGS` — `ssl.h:2827`.
const OPENSSL_INIT_LOAD_SSL_STRINGS: u64 = 0x0020_0000;

/// `int ERR_load_SSL_strings(void)` — `ssl/ssl_err_legacy.c:15-18`.
///
/// The authority's body is `OPENSSL_init_crypto(OPENSSL_INIT_LOAD_SSL_STRINGS, 0)`. The flag is
/// claimed by the initialiser's `RUN_ONCE_ALT` partnership, so a second call answers the recorded
/// success without reloading, which is the "absence of a duplicate load" 14.10's plan names.
/// The call is routed through libcrypto's exported `OPENSSL_init_crypto` so it observes the
/// same init/`stopped` state as `OPENSSL_init_ssl` after `OPENSSL_cleanup`.
///
/// The dependency is the documented boundary `openssl_rs_init_crypto_default` (the
/// internal-ABI accessor for `dso_shared::openssl_init_crypto_default`), whose
/// null-settings case carries no precondition; this site therefore holds no `unsafe` obligation.
#[no_mangle]
pub extern "C" fn ERR_load_SSL_strings() -> c_int {
    openssl_rs_init_crypto_default(OPENSSL_INIT_LOAD_SSL_STRINGS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The authority's option is a `RUN_ONCE_ALT` partnership: the first call loads the SSL
    /// reason strings and records success, and a second call answers that recorded success
    /// without reloading. The test drives the safe boundary twice and pins that idempotence (the
    /// strings themselves live in libcrypto's table, so asserting their content would test
    /// libcrypto, not this unit).
    #[test]
    fn err_load_ssl_strings_is_idempotent_through_the_boundary() {
        let _guard = crate::test_support::lock_global_state();
        assert_eq!(ERR_load_SSL_strings(), 1, "the first load must succeed");
        assert_eq!(
            ERR_load_SSL_strings(),
            1,
            "the second call must answer the recorded success without reloading"
        );
    }
}
