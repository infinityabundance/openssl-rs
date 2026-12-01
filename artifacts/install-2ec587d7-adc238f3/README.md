# Install prefix — frozen pair `2ec587d7` (libcrypto) / `adc238f3` (libssl)

A consumer-shaped install prefix built only from the frozen FRC-4 deployment
pair, without rebuilding and without touching the historical
`artifacts/phase2/install` tree (`6188dbdc`).

```text
artifacts/install-2ec587d7-adc238f3/
├── include/openssl/*.h      # 143 tracked OpenSSL 3.6.4 headers
├── lib/
│   ├── libcrypto.so.3       # 2ec587d7…, build-id 9ec9249d…, SONAME libcrypto.so.3
│   ├── libcrypto.so -> libcrypto.so.3
│   ├── libssl.so.3          # adc238f3…, build-id 9d99245e…, SONAME libssl.so.3
│   ├── libssl.so -> libssl.so.3
│   └── pkgconfig/{libcrypto,libssl,openssl}.pc
└── INSTALL-IDENTITY.json    # hashes, build-ids, SONAMEs, link line, tree root
```

Both DSOs are the **stripped deployment** artefacts from
`court/frc4/pair-a/candidate/`, copied byte-for-byte (only the file name
changes). `libssl.so.3` carries `NEEDED libcrypto.so.3`, resolved from the same
`lib/`.

**What a consumer links against.** TLS consumers: `-L<prefix>/lib -lssl -lcrypto`
(NEEDED `libssl.so.3` → `libcrypto.so.3`). libcrypto-only consumers (OpenSSH):
`-L<prefix>/lib -lcrypto`. Headers: `-I<prefix>/include`. Runtime: rpath or
`LD_LIBRARY_PATH=<prefix>/lib`. pkg-config:
`PKG_CONFIG_PATH=<prefix>/lib/pkgconfig`.

In the court container the prefix is `/work/artifacts/install-2ec587d7-adc238f3`;
the `.pc` files record that path, matching the `build_phase2.sh` convention.
