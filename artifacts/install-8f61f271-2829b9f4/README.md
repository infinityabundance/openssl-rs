# Install prefix — candidate `8f61f271` (libcrypto) / `2829b9f4` (libssl)

A consumer-shaped install prefix built from the canonical deployment pair
produced by `forensics/tools/frc_canonical_build.sh` (release profile,
`debug = 2`, remapped paths, `SOURCE_DATE_EPOCH`), without touching the
historical `artifacts/phase2/install` tree (`6188dbdc`) or the predecessor
prefix `artifacts/install-2ec587d7-adc238f3` (`2ec587d7`/`adc238f3`).

```text
artifacts/install-8f61f271-2829b9f4/
├── include/openssl/*.h      # 142 tracked OpenSSL 3.6.4 headers (+ PROVENANCE-NOTICE)
├── lib/
│   ├── libcrypto.so.3       # 8f61f271…, build-id bf7e87b4…, SONAME libcrypto.so.3
│   ├── libcrypto.so -> libcrypto.so.3
│   ├── libssl.so.3          # 2829b9f4…, build-id 96492a80…, SONAME libssl.so.3
│   ├── libssl.so -> libssl.so.3
│   └── pkgconfig/{libcrypto,libssl,openssl}.pc
└── INSTALL-IDENTITY.json    # hashes, build-ids, SONAMEs, exports, link line, manifest root
```

Both DSOs are the **stripped deployment** artefacts from
`court/freeze-f9c7/build-a/candidate/`, copied byte-for-byte (only the file name
changes). The pair reproduced byte-identically from a second build root
(`court/freeze-f9c7/build-b/`). `libssl.so.3` carries `NEEDED libcrypto.so.3`,
resolved from the same `lib/`.

This candidate carries the five source changes that landed after the
`2ec587d7` pair: the shared allocator table and shared init/`stopped` state
(`df7c6387e`), the shared default lib ctx / DRBG / provider store
(`bf41336d6`, `a9010ac71`), the `x509::v3_asid` `unwrap_unchecked` removal
(`aa9498acb`), and the EC comb unsafe reduction (`621495b5a`). It is a **new
candidate, not a promotion**: it authorises no release and no `SAFE_COMPATIBLE`
claim. See `evidence/candidate/8f61f271/FREEZE.md`.

**What a consumer links against.** TLS consumers: `-L<prefix>/lib -lssl -lcrypto`
(NEEDED `libssl.so.3` → `libcrypto.so.3`). libcrypto-only consumers (OpenSSH):
`-L<prefix>/lib -lcrypto`. Headers: `-I<prefix>/include`. Runtime: rpath or
`LD_LIBRARY_PATH=<prefix>/lib`. pkg-config:
`PKG_CONFIG_PATH=<prefix>/lib/pkgconfig`.

In the court container the prefix is `/work/artifacts/install-8f61f271-2829b9f4`;
the `.pc` files record that path, matching the `build_phase2.sh` convention.
