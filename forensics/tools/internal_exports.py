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
"""

INTERNAL_EXPORTS = {
    "libcrypto": ("openssl_rs_err_raise_with",),
    "libssl": (),
}

# Must name a node the authority already defines: ABI-VERSION compares the set
# of version-definition names exactly, so a new node is not permitted.
INTERNAL_EXPORT_NODE = "OPENSSL_3.0.0"
