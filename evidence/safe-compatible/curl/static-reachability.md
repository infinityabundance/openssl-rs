# curl 8.22.0 — static reachability (consumer source)

Consumer: unmodified curl 8.22.0, tarball sha256 `d54dd598…`; executed binary
sha256 `946e17ac…` (`linked-identity.txt`). Citations are from the extracted
tree `/court/curl/curl-8.22.0`.

curl is a **libssl client**: the TLS handshake and record layer run in libssl;
curl itself calls libssl for the connection and libcrypto for CA loading,
certificate inspection and a few utilities.

| mechanism | imported entry point(s) | consumer source | reachability |
|---|---|---|---|
| TLS client handshake | `SSL_CTX_new(_ex)`, `SSL_set_bio`, `SSL_connect` | `lib/vtls/openssl.c:3739,3741,4055,4064` and the connect-step state machine | **statically reachable** |
| CA store loading | `X509_STORE_load_file/path/locations`, `SSL_CTX_get_cert_store` | `lib/vtls/openssl.c:2279,3031,3044,3059` | **statically reachable** |
| certificate inspection / display | `X509_*`, `X509_NAME_print_ex`, `X509V3_EXT_print`, `ASN1_*`, `BIO_*` | `lib/vtls/openssl.c` (certinfo) | **statically reachable** |
| session (de)serialisation | `i2d_SSL_SESSION`, `d2i_SSL_SESSION` | `lib/vtls/openssl.c:2649,2661,3347` | **statically reachable** |
| randomness (entropy callback) | `RAND_bytes` | `lib/vtls/openssl.c:5476` | **statically reachable** |
| SHA-256 / SHA-512-256 | `EVP_DigestInit_ex`, `EVP_DigestFinal_ex`, `EVP_sha256`, `EVP_sha512_256` | `lib/sha256.c:68`, `lib/curl_sha512_256.c:119,171,177` | **statically reachable** |
| socket BIO | `BIO_new`, `BIO_s_mem`, `BIO_meth_*` | `lib/vtls/openssl.c:242,396,908,942` | **statically reachable** |

## What is *not* on this consumer's path

- **No ECDSA / EC_KEY / signing.** curl imports no `ECDSA*` and no `EC_KEY*`
  symbol, and has no signing call site. `RSA_flags`/`RSA_free` are imported for
  key introspection only (`imported-crypto-symbols.txt`).
- **No `BN_CTX`.** curl imports no `BN_CTX_*` symbol.
- **No `i2d_/d2i_ECDSA_SIG`.** curl imports `i2d_X509_PUBKEY`, `i2d_SSL_SESSION`,
  `d2i_X509_bio`, `d2i_SSL_SESSION`, etc., but not the ECDSA signature encoder.
- The **ECDSA verification of a server certificate is not a curl call site**: it
  is performed inside libssl's own verification code.

## The important static fact

`libssl.so.3` (`adc238f3`) has **zero** undefined dynamic symbols in every
crypto family — `EVP_`, `BN_`, `EC_`, `RSA`, `RAND_`, `AES_`, `X509`, `BIO_`,
`SSL_` (total undefined 261, all non-crypto/system). Its `NEEDED` set still names
`libcrypto.so.3`, but its crypto/X509/EVP code is an **embedded static copy**
(the recorded whole-archive divergence). Consequently, the handshake and chain
verification that run inside libssl do **not** call the frozen `2ec587d7` DSO;
they run libssl's embedded copy. This is confirmed dynamically in
`dynamic-reachability.md`.
