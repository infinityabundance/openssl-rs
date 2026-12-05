# Install prefix — candidate `7f8821ce` (libcrypto) / `774e912d` (libssl)

A consumer-shaped install prefix built from the canonical deployment pair
produced by `forensics/tools/frc_canonical_build.sh` (release profile,
`debug = 2`, remapped paths, `SOURCE_DATE_EPOCH`), frozen at source
`5aea05098433d1ee98ebeb21e817e391227c5d87` (tree `1321d2434e77c5f2d3765e223f0b67a60762c49f`), crate version `0.0.54`. It does not touch the
historical `artifacts/phase2/install` tree or the predecessor prefix
`artifacts/install-2ec587d7-adc238f3` (`2ec587d7`/`adc238f3`).

```text
artifacts/install-7f8821ce-774e912d/
├── include/openssl/*.h      # 142 tracked OpenSSL 3.6.4 headers (+ PROVENANCE-NOTICE)
├── lib/
│   ├── libcrypto.so.3       # 7f8821ce…, build-id 84c54b3d…, SONAME libcrypto.so.3
│   ├── libcrypto.so -> libcrypto.so.3
│   ├── libssl.so.3          # 774e912d…, build-id cad16ac5…, SONAME libssl.so.3
│   ├── libssl.so -> libssl.so.3
│   └── pkgconfig/{libcrypto,libssl,openssl}.pc
└── INSTALL-IDENTITY.json    # hashes, build-ids, SONAMEs, exports, link line, manifest root
```

Both DSOs are the **stripped deployment** artefacts from
`court/phase20-refreeze/build-a/candidate/`, copied byte-for-byte (only the file
name changes). The pair reproduced byte-identically from a second build root
(`court/phase20-refreeze/build-b/`): libcrypto 10 checks / 0 mismatches, libssl
5 checks / 0 mismatches, pair `IDENTICAL`. `libssl.so.3` carries
`NEEDED libcrypto.so.3`, resolved from the same `lib/`.

Exports match the authority exactly (`readelf --dyn-syms`, GLOBAL & defined):
libcrypto 5906 / 5896 and libssl 608 / 603.

It is a **new candidate, not a promotion**: it authorises no release and no
`SAFE_COMPATIBLE` claim. See `evidence/candidate/7f8821ce/FREEZE.md`.

**What a consumer links against.** TLS consumers: `-L<prefix>/lib -lssl -lcrypto`
(NEEDED `libssl.so.3` → `libcrypto.so.3`). libcrypto-only consumers (OpenSSH):
`-L<prefix>/lib -lcrypto`. Headers: `-I<prefix>/include`. Runtime: rpath or
`LD_LIBRARY_PATH=<prefix>/lib`. pkg-config:
`PKG_CONFIG_PATH=<prefix>/lib/pkgconfig`.

In the court container the prefix is `/work/artifacts/install-7f8821ce-774e912d`;
the `.pc` files record that path.
