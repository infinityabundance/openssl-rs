# First split-link attempt — 2026-12-06

Source `0a2f4508c` (staging). This is an experiment receipt; read the verdict
section before quoting any number from it.

## Why it was attempted

The SSL tree had reached zero gated-compilation errors with all 71 crypto-only
modules excluded, but that is a source-coupling result only. The emitted
`libssl.so.3` was still produced from one monolithic compilation, so it carried
its own copies of the cryptographic implementations. Until one of those copies
is actually absent from the binary, the split has not happened.

## How the current build works (established first)

- `cargo build --release` produces `libopenssl_rs.a`.
- **One** monolithic archive feeds both DSOs:
  `cc -shared -Wl,--whole-archive libopenssl_rs.a -Wl,--no-whole-archive shell.o -Wl,--version-script=<lib>.ld -Wl,-soname,<lib>.so.3`,
  with libssl additionally getting `-Wl,--allow-multiple-definition -Wl,--no-as-needed -lcrypto`.
- The two export sets are therefore distinguished **only** by the version
  script — `libssl.ld` lists 603 authorities plus `local: *`. There is no
  separate object selection and no `--gc-sections`. Both DSOs contain every
  implementation; `local: *` merely hides libcrypto's from libssl's dynamic
  table.

That is the mechanism the campaign has been measuring against, and it explains
why a zero source-coupling residual did not by itself change either binary.

## What was attempted

A scratch tree (`git archive HEAD`) with `not(ossl_rs_artifact_ssl)` applied to
the 71 crypto-only modules, plus one additional scratch-only gate on `apps`
(the SSL build otherwise includes 615 `apps` errors; `src/ssl` was 0), then:

```
RUSTFLAGS="--cfg ossl_rs_artifact_ssl" cargo build --release
cc -shared -o libssl.so.3 -Wl,--whole-archive libopenssl_rs.a -Wl,--no-whole-archive \
   libssl.shell.o -Wl,--version-script=libssl.ld -Wl,-soname,libssl.so.3 \
   -Wl,--allow-multiple-definition -Wl,--no-as-needed -L... -lcrypto
```

## Result — SPLIT LINKED, but not a clean split

| measurement | value |
|---|---|
| output | `libssl.so.3`, **7,005,552 B** (monolithic: 17,068,744 B) |
| `DT_NEEDED` | **`libcrypto.so.3`** (plus libgcc_s, libc, ld-linux) |
| undefined / resolved | 530 undefined; **335 resolve against libcrypto** (325 authority + 10 of the 14 internal); 195 are libc/system; **7 unresolved** |
| cryptographic implementations still defined in libssl | `SHA256`/`SHA384`/`SHA512`/`HMAC`/`HKDF`/`AES_*`/`RSA_*`/`EC_*`/`CRYPTO_*`/`EVP` digest impl = **0** |
| still defined (duplicate adapters) | **11** libcrypto-exported symbols, local `t`: `BIO_{printf,snprintf,vprintf,vsnprintf}`, `ERR_{add_error_data,add_error_vdata,set_error,vset_error}`, `EVP_PKEY_Q_keygen`, `OSSL_STORE_{ctrl,vctrl}` |
| load | `RTLD_LAZY` OK; `TLS_method`/`SSL_CTX_new`/`SSL_new`/`SSL_free` dlsym OK; **`RTLD_NOW` FAILS** |

The 7 unresolved symbols are
`openssl_rs_{err_take_data,err_add_data,err_realloc,err_finish_data,dopr_snprintf,dopr_vprintf,store_vctrl}`.

Both residues have one root cause: `build.rs` compiles a set of C-variadic
adapter files unconditionally (`src/runtime/err_variadic.c`,
`src/runtime/bio/bio_variadic.c`, `src/runtime/bio/bio_va.c`,
`src/runtime/dir_posix.c`, `src/evp/pkey_q_keygen_variadic.c`,
`src/store/store_lib_variadic.c`, `src/async/arch/async_ucontext.c`). Rust
`#[cfg]` gates cannot reach them, so they are defined into the SSL artifact and
their `openssl_rs_*` helpers are imported from nobody.

## What this establishes

- A crypto-gated compilation of the SSL side **links** against the existing
  libcrypto with the correct `DT_NEEDED`, at 41% of the monolithic size.
- It defines **no** cryptographic implementation: no hash, MAC, KDF, cipher,
  RSA, EC or EVP-digest body is present in the new libssl.
- The mechanism standing between this and a functional two-DSO product is
  narrow and named: per-artifact gating of the `.c` adapters in `build.rs`, and
  exporting the seven internal helpers.

## What this does not establish

- **Not a functional product.** The link succeeded only by leaving seven
  symbols undefined; `RTLD_NOW` loading fails.
- **Not a clean split.** Eleven duplicate ABI adapters are still defined inside
  libssl; a libssl that still defines crypto-side symbols is not split, however
  well it links.
- **No behaviour was exercised.** The `dlsym` hits are symbol presence through
  the dependency closure, not SSL behaviour. No handshake, no test, no
  consumer ran against this pair.
- Nothing here is a memory-safety, constant-time or `SAFE_COMPATIBLE` result.

## Next step, named

Gate the `.c` adapter compilation per artifact in `build.rs` so the SSL artifact
*imports* `BIO_*`, `ERR_*`, `EVP_PKEY_Q_keygen` and `OSSL_STORE_*` instead of
defining them, and add the seven `openssl_rs_*` helpers to
`INTERNAL_EXPORTS["libcrypto"]`. Then re-attempt `RTLD_NOW` and only then
attempt a functional check.
