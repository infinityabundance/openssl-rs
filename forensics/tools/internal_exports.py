"""Project-internal symbols exported across the libssl/libcrypto DSO boundary.

These are *not* OpenSSL authority symbols.  The RT archive split reaches state
that must live only in libcrypto through `crypto_abi` foreign declarations, so
the definitions have to appear in libcrypto's dynamic symbol table even though
the authority never exports them.

`phase2_shell.generate_version_script` appends this list to the base version
node so the linker exports the symbols.  `phase2_courts.court_abi_symbol` treats
exactly these names as *declared* rather than as unexpected extras, while still
failing on any exported symbol that is neither an authority symbol nor declared
here.  A newly promoted symbol therefore needs an entry in this file; promoting
it to `#[no_mangle] extern "C"` alone leaves it local (`nm` type `t`).

The four thread-bridge accessors carry the per-thread key and the thread-event
register that `threads_common`/`thread_events` otherwise keep per DSO: libcrypto
exports them, libssl resolves them through `dso_shared`, and the same-object
guard keeps libcrypto's own calls local (see `RT-RNG-DRBG-SPLIT` and
`RT-THREAD-EVENT-SPLIT`).

SPDX-License-Identifier: Apache-2.0
"""

INTERNAL_EXPORTS = {
    "libcrypto": (
        "openssl_rs_thread_local_get_ex",
        "openssl_rs_thread_local_set_ex",
        "openssl_rs_thread_event_key",
        "openssl_rs_thread_event_register",
    ),
    "libssl": (),
}

# Must name a node the authority already defines: ABI-VERSION compares the set
# of version-definition names exactly, so a new node is not permitted.
INTERNAL_EXPORT_NODE = "OPENSSL_3.0.0"
