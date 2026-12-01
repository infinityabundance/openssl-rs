# curl 8.22.0 — dynamic execution witness

Functional witness: `run-witness.txt` — live TLS 1.3 fetch from the **authority**
`openssl s_server` (3.6.4), `http_code=200`, `ssl_verify_result=0`,
`curl_exit=0`; unrelated-CA negative control `curl_exit=60`,
`ssl_verify_result=20`; 16/16 concurrent verified fetches; 2 s wall.

`readelf -d` reports `BIND_NOW: no` for the curl binary, so `LD_DEBUG=bindings`
reflects **lazy, first-use** resolution — i.e. actual calls. (For OpenSSH,
`BIND_NOW` makes `LD_DEBUG` load-time; see `../openssh/dynamic-reachability.md`.)

## Trace

Command: start the authority `s_server` on 127.0.0.1:8451 with the probe's
certs, then
`LD_DEBUG=bindings /court/curl/curl-8.22.0/src/curl --cacert ca.crt --tlsv1.3 --tls-max 1.3 https://127.0.0.1:8451/`.
Artifacts: `call-witness/curl.dyn-to-libssl.txt` (33 symbols),
`call-witness/curl.dyn-to-libcrypto.txt` (62 symbols),
`call-witness/libssl.dyn-to-libcrypto.txt` (5 symbols),
`call-witness/curl-dyn.stdout`.

| edge | count | what it is |
|---|---|---|
| curl → libcrypto | 62 | CA store load (`X509_STORE_load_file/path`, `X509_STORE_set_flags`), certificate inspection (`X509_get_*`, `X509_NAME_print_ex`, `X509V3_EXT_print`, `ASN1_*`), BIO/ERR plumbing, `RAND_status`, `EVP_PKEY_get_bn_param/get_id/free`, `BN_clear_free/num_bits/print`, `OPENSSL_sk_*`, `OpenSSL_version`, `PEM_write_bio_X509`, `i2a/i2t_ASN1_OBJECT` |
| curl → libssl | 33 | handshake control: `SSL_CTX_new`, `SSL_CTX_ctrl`, `SSL_CTX_set_options`, `SSL_CTX_set_verify`, `SSL_connect`, `SSL_get_*`, `SSL_free`, … |
| libssl → libcrypto | 5 | `CRYPTO_malloc`, `CRYPTO_free`, `ERR_get_state`, `OPENSSL_init_crypto`, `conf_ssl_name_find` — **no** EVP/BN/EC/RSA/AES/X509/BIO/SSL |

## The decisive observation

The TLS 1.3 handshake's crypto primitives (ECDHE key agreement, certificate
signature verification, AES-GCM record protection, the HMAC) are **not** bound
into the frozen `libcrypto.so.3`. Only five non-primitive symbols cross from
libssl to libcrypto. `libssl.so.3` (`adc238f3`) has zero undefined
`EVP_/BN_/EC_/RSA/AES_/RAND_/X509/BIO_/SSL_` symbols, so those primitives are an
**embedded static copy inside libssl** (the recorded whole-archive divergence,
`evidence/frc4/l7-2ec587d7/RECEIPT.json`).

Therefore, for curl:

- **dynamically executed from the frozen `2ec587d7` DSO**: the X509/BIO/ERR/
  ASN.1/utility surface curl calls directly (CA loading, cert display,
  introspection) — 62 entry points.
- **dynamically executed, but from libssl's embedded copy, not the `2ec587d7`
  DSO**: the handshake and certificate-verification primitives. These are part
  of the frozen pair (libssl `adc238f3`, same source `d6b0c395`) but are **not
  the libcrypto DSO under which the safety evidence was generated**.

This is exactly why the four columns must not be collapsed: curl *links* the
frozen libcrypto, and *imports* `EVP_PKEY_*`/`RAND_bytes`, but its handshake
primitives neither import nor execute the `2ec587d7` libcrypto.

## Imported but not executed in this fetch (do not infer)

- `RAND_bytes` — imported (`lib/vtls/openssl.c:5476`); the trace bound only
  `RAND_status`, so `RAND_bytes` did **not** execute on this path.
- `EVP_Digest*` / `EVP_sha*` — imported (`lib/sha256.c:68`,
  `lib/curl_sha512_256.c`); not bound during a plain GET, so not executed here.
- `i2d_SSL_SESSION` / `d2i_SSL_SESSION` — imported; not bound on a fresh
  (non-resumed) connection, so not executed here.
- No `ECDSA*`, `EC_KEY*`, `BN_CTX*` binding appears; none is imported except
  `RSA_flags`/`RSA_free` (introspection) and `BN_clear_free/num_bits/print`.

The negative control (`unrelated CA` rejected, exit 60 / verify result 20) is a
real verification execution, alongside the positive fetch.
