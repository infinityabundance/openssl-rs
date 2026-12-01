# libssl error-queue classification — two measured divergences closed

Follow-up record to `LIBSSL-EMBEDDED-COPY.md` §9 and
`tools/libssl-errq-probe-output.txt`. It does **not** rewrite those records:
they correctly describe the frozen candidate `adc238f3`. This note records the
source fix on `staging` HEAD `6bb345baf` and the re-measured rows against a DSO
built from that tree.

Authority throughout is the pinned source at
`forensics/authorities/src/openssl-3.6.4` and the prefix
`forensics/authorities/prefix/openssl-3.6.4-production`
(libssl `c25b910e51116973`, libcrypto `611e511db4273c4b`).

## 1. `SSL_CTX_set_cipher_list` / `SSL_set_cipher_list` — missing raise

**Authority contract** (`ssl/ssl_lib.c`):

```c
sk = ssl_create_cipher_list(...);
if (sk == NULL)
    return 0;                                   /* no raise */
if (ctx->method->num_ciphers() > 0 && cipher_list_tls12_num(sk) == 0) {
    ERR_raise(ERR_LIB_SSL, SSL_R_NO_CIPHER_MATCH);   /* ssl_lib.c:3384 */
    return 0;
}
return 1;
```

`SSL_set_cipher_list` has the same body with the raise at `ssl_lib.c:3408`.
The crate models only methods whose `num_ciphers()` is non-zero (the comment at
`src/ssl/ssl_lib.rs:11285` records this), so the `> 0` guard is implied.

**What the crate did.** `SSL_CTX_set_cipher_list` (`ssl_lib.rs:11287-11289`) and
`SSL_set_cipher_list` (`:11332-11334`) returned 0 on an empty TLS1.2 list and
pushed nothing — the `// SSL_R_NO_CIPHER_MATCH` at the site was a marker, not a
raise. Consumer-visible through `curl --ciphers`.

**What it does now.** Both setters call
`raise_ssl(SSL_R_NO_CIPHER_MATCH, 3384 | 3408)` before returning 0. Reason 185
already maps to `"no cipher match"` in `src/runtime/err_strings.rs:828`, so only
the raise was missing. `sk == NULL` still returns 0 without raising, matching
the authority.

## 2. Early `Certificate` — protocol violation, not a retry

**Authority contract** (`ssl/statem/statem_clnt.c`):

```c
if (SSL_CONNECTION_IS_TLS13(s)) {
    if (!ossl_statem_client13_read_transition(s, mt))
        goto err;                 /* statem_clnt.c:238-241 */
    return 1;
}
...
err:
    SSLfatal(s, SSL3_AD_UNEXPECTED_MESSAGE,     /* alert 10 */
             SSL_R_UNEXPECTED_MESSAGE);         /* reason 244 */
    return 0;
```

The read state machine calls the transition from `READ_STATE_HEADER` as soon as
`tls_get_message_header` parses the **four-byte header**, before the body is
assembled. At `TLS_ST_CW_CLNT_HELLO` only `SSL3_MT_SERVER_HELLO` is allowed, so a
`Certificate` (type 11) is rejected as an unexpected message even when its
declared body has not arrived. `SSLfatal` queues reason 244 and sends fatal
alert 10.

**What the crate did.** The reduced client driver
(`tls13_client_drive`, `statem_clnt.rs`) assembles a *whole* handshake message
before dispatching. For the probe's record — a Certificate declaring a 3-byte
body but carrying only one — `tls13_next_handshake_message` returned "need
more", the driver took `client_wait`, and `SSL_connect` answered
`SSL_ERROR_WANT_READ` with an empty queue. A *complete* non-ServerHello first
message instead reached `process_server_hello_dispatch` and was raised as
`ERR_R_INTERNAL_ERROR`. Neither matched the authority.

**What it does now.** The `TLS_ST_CW_CLNT_HELLO | TLS_ST_CR_SRVR_HELLO` read arm:

* consults the new `rec_layer_s3::tls13_buffered_handshake_type`, which returns
  the message type once a complete four-byte header is buffered, and raises
  `ossl_statem_fatal(s, SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE)`
  for any type other than `SSL3_MT_SERVER_HELLO` — this is exactly the
  authority's header-time check (`goto err`);
* likewise rejects a **complete** non-ServerHello message as an unexpected
  message instead of a decode failure.

`ossl_statem_fatal` is the crate's established fatal path: it queues reason 244
and sends alert 10. The crate's reduced state-machine helper names
`ssl/statem/statem.c:170` as the raise site for every fatal (a pre-existing,
crate-wide reduction); the observable reason code and alert are the authority's.

**Scope.** The fix is bounded to the first read transition, where the recorded
divergence lives. The reduced driver still dispatches later read states per arm;
that structure was not rewritten, so no half-changed state table is introduced.

## 3. Regression tests

* `ssl::statem::statem_srvr::tls12_group_tests::cipher_list_selecting_no_tls12_suite_returns_zero`
  (extended): each of `SSL_CTX_set_cipher_list` and `SSL_set_cipher_list` with
  `"!aNULL"` and `"NOT-A-CIPHER"` must return 0 **and** leave exactly reason 185
  on the queue.
* `ssl::statem::statem_clnt::dhe_tests::early_certificate_is_an_unexpected_message`
  (new): feeds the probe's exact record, then asserts `SSL_connect == -1`,
  `SSL_get_error == SSL_ERROR_SSL`, queue `[244]`, and write-BIO alert `(2, 10)`.

Both tests were confirmed to **fail against the pre-fix code** by temporarily
reverting only the implementation (the tests and helper stayed in place):

```text
early_certificate_is_an_unexpected_message: assertion failed: left: 2, right: 1
  ("a protocol violation is SSL_ERROR_SSL" — the old SSL_ERROR_WANT_READ)
cipher_list_selecting_no_tls12_suite_returns_zero: left: [], right: [185]
  ("SSL_CTX_set_cipher_list must raise NO_CIPHER_MATCH")
```

## 4. New DSO and probe rows

Built from `6bb345baf`: `cargo build --release`, shells linked with the
`artifacts/phase2` version scripts and the same `cc -shared` recipe as
`forensics/tools/build_phase2.sh`.

| object | sha256 | short | SONAME |
|---|---|---|---|
| libcrypto.so.3 | `b240aa41430be975fdc3925b6026c1e8c053ce22912d81717d87491dee04f6f4` | `b240aa41` | libcrypto.so.3 |
| libssl.so.3 | `b39683917b6f5fcfe5259ed91258ca866204e9781509eb29d9bd7ea0a06fea11` | `b3968391` | libssl.so.3 |

Install prefix: `artifacts/install-b240aa41-b3968391/` (untracked).

Error-queue probe (`tools/libssl_errq_probe.c`, linked `-lssl -lcrypto` with the
prefix rpath) — full output in `tools/libssl-errq-fix-probe-output.txt`:

| case | candidate `b3968391` | authority `c25b910e` |
|---|---|---|
| `HANDSHAKE_EARLY_CERT` | `SSL_connect=-1 ssl_err=1`, peek `0xa0000f4 lib=20 reason=unexpected message` | identical |

Cipher-list rows (`tools/libssl_copy_probe.c` via
`tools/run_libssl_copy_probe.sh`) — full output in
`tools/libssl-copy-probe-fix-output.txt` (candidate) and the authority run:

| case | candidate `b3968391` | authority `c25b910e` |
|---|---|---|
| `ERRTEST` | `set_cipher_list=0 peek=0xa0000b9 lib=20 reason=no cipher match` | identical |
| `MIXED` | `ssl_set_cipher=0` (the record is now queued) | identical |

## 5. Gate

* `cargo fmt --all -- --check` — pass.
* `cargo clippy --all-targets -- -D warnings` — pass.
* `cargo test --lib -- --test-threads=4` — **2678 passed, 0 failed, 56 ignored**
  (floor 2677/0/56; net +1 test, net +0 ignored).
* Memory: host available 12 GiB before every heavy command; cap
  `min(4g, available-8g) = 4g`, floor met. The court was already capped at
  exactly 4 GiB with `oom_kill=0`.
