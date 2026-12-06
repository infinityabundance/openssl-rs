"""Project-internal symbols exported across the libssl/libcrypto DSO boundary.

These are *not* OpenSSL authority symbols.  The RT archive split reaches state
that must live only in libcrypto through `crypto_abi` foreign declarations, so
the definitions have to appear in libcrypto's dynamic symbol table even though
the authority never exports them.

`phase2_shell.generate_version_script` emits this list in its own version node
(`INTERNAL_EXPORT_NODE`) so the linker exports the symbols without touching any
authority node.  `phase2_courts.court_abi_symbol` requires exactly these names
as `FUNC/GLOBAL` in that node and still fails on any exported symbol that is
neither an authority symbol nor declared here; `court_abi_version` admits the
declared node and rejects any other unexpected node.  A newly promoted symbol
therefore needs an entry in this file; promoting it to `#[no_mangle] extern "C"`
alone leaves it local (`nm` type `t`).

The four thread-bridge accessors carry the per-thread key and the thread-event
register that `threads_common`/`thread_events` otherwise keep per DSO: libcrypto
exports them, libssl resolves them through `dso_shared`, and the same-object
guard keeps libcrypto's own calls local (see `RT-RNG-DRBG-SPLIT` and
`RT-THREAD-EVENT-SPLIT`).

`openssl_rs_ffi_panic_recorded` is the single-owner bump for the process-global
`PANICS_CAUGHT` counter. The stateless `ffi_guard` leaf, compiled into both
artifacts, calls it on the panic path; libcrypto owns the counter in `ffi`, so
the SSL artifact records a caught panic in libcrypto's one counter rather than
defining a second copy. See `ARCHIVE-SPLIT-BREAKDOWN-2.md` (2026-12-06).

`openssl_rs_tls_group_tls_name` (defined in `provider::capabilities`) is the
stateless accessor for the provider's `tls_group_tls_name` lookup; the SSL
tree calls it through `crypto_abi` so the `PARAM_GROUP_LIST`/`GROUP_LIST` tables
stay in libcrypto (see `ARCHIVE-SPLIT-BREAKDOWN-2.md`, 2026-12-06).

`openssl_rs_err_set_error` (defined in `runtime::err`) and
`openssl_rs_evp_pkey_q_keygen` (defined in `evp::pkey`) are the crate's own
entry points, not authority names. Both are declared as foreign calls in
`crate::crypto_abi` and called from `src/ssl/`, so both must be exported or the
linker makes them LOCAL and the two-DSO link leaves libssl unresolved. They were
found LOCAL by `readelf` on 2026-12-06; `internal_export_check.py` is the gate
that makes that omission detectable without a manual `readelf` audit.

SPDX-License-Identifier: Apache-2.0
"""

INTERNAL_EXPORTS = {
    "libcrypto": (
        "openssl_rs_err_set_error",
        "openssl_rs_evp_pkey_q_keygen",
        "openssl_rs_ffi_panic_recorded",
        "openssl_rs_thread_local_get_ex",
        "openssl_rs_thread_local_set_ex",
        "openssl_rs_thread_event_key",
        "openssl_rs_thread_event_register",
        "openssl_rs_tls_group_tls_name",
        "openssl_rs_init_crypto",
        "openssl_rs_init_crypto_default",
        "openssl_rs_conf_ssl_name_find",
        "openssl_rs_conf_ssl_get",
        "openssl_rs_conf_ssl_get_cmd",
        "openssl_rs_alloc_report_refused",
    ),
    "libssl": (),
}

# A crate-specific node, deliberately outside the authority's namespace.  It
# keeps `OPENSSL_3.0.0` (and every other authority node) exactly the authority's
# surface.  ABI-VERSION admits this one node on top of the authority set and
# rejects any other unexpected node, so the contract is explicit rather than
# indistinguishable from upstream compatibility.
INTERNAL_EXPORT_NODE = "OPENSSL_RS_INTERNAL_1.0"
