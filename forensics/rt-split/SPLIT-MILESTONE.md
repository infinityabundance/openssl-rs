# Split milestone — 2026-12-06 — libssl links and loads with no crypto implementation

Source `795f7586f` plus the two committed build changes described below.

## Result

**CLEAN SPLIT LINKED.**

| measurement | split libssl | default (monolithic) libssl |
|---|---|---|
| size | **6,999,760 B** | 17,065,872 B |
| `DT_NEEDED` | **`libcrypto.so.3`**, libgcc_s, libc, ld-linux | (same pair) |
| undefined symbols | 519; 334 resolve against libcrypto; 185 libc/system; **0 unresolved** | n/a |
| previously-duplicated symbols still defined | **0 of 14** (`BIO_{printf,snprintf,vprintf,vsnprintf}`, `ERR_{add_error_data,add_error_vdata,set_error,vset_error}`, `EVP_PKEY_Q_keygen`, `OSSL_STORE_{ctrl,vctrl}`) | 14 |
| cryptographic implementations defined | **0** — no `SHA256`, `HMAC`, `HKDF` body | present |
| `RTLD_NOW` load | **OK** | n/a |
| `dlsym` `TLS_method`, `SSL_CTX_new`, `SSL_new`, `SSL_free` | **all OK** | n/a |
| smoke | `openssl version` via the split pair OK; `TLS_method`→`SSL_CTX_new`→`SSL_new`→`SSL_free` OK | n/a |

## What made it clean

Two committed build changes, both inert unless the artifact cfg is set:

1. `build.rs` — under `ossl_rs_artifact_ssl`, skip compiling six C-variadic
   adapter files (`err_variadic.c`, `bio_variadic.c`, `bio_va.c`,
   `pkey_q_keygen_variadic.c`, `store_lib_variadic.c`, `dir_posix.c`) so the
   SSL artifact **imports** those symbols instead of defining them.
   `async_ucontext.c` is deliberately **kept**: it defines none of the 18
   symbols and `async/arch/async_posix.rs`, which is not crypto-only, calls it.
2. `src/lib.rs` — `apps` is now included only under
   `all(not(ossl_rs_artifact_crypto), not(ossl_rs_artifact_ssl))`.

The build script learns the cfg through `CARGO_CFG_OSSL_RS_ARTIFACT_SSL`
(observed on cargo 1.98.1, not assumed; `CARGO_ENCODED_RUSTFLAGS` carried
`--cfg ossl_rs_artifact_ssl` and plain `RUSTFLAGS` was absent).

No `INTERNAL_EXPORTS` additions were needed: all seven `openssl_rs_*` helpers
are defined in crypto-only Rust and were referenced only by the adapters now
confined to libcrypto, so they are same-DSO-internal rather than
cross-artifact — the split link confirms 0 unresolved.

## Default build is unaffected

`cargo fmt --check` 0, clippy `-D warnings` 0 errors, suite **2833 passed /
0 failed / 56 ignored**, `docs_consistency` 0, `internal_export_check` 0
(14 declared internal), `build_phase2.sh` → `all_pass=True`, libcrypto
17,352,848 B / libssl 17,065,872 B — the same sizes as before the change.

## The gap that must close before this is evidence

**The 71 module gates are still a scratch-only transformation.** They are
applied by rewriting module declarations in a throwaway copy of the tree
(`court/rt-split-scratch-…`, gitignored). The committed source does not contain
them, so the split build above is **not reproducible from a clean checkout**.

Until the gating is a committed, declarative build mode — for example
`#[cfg(not(ossl_rs_artifact_ssl))]` on the 71 crypto-only `mod` declarations in
`src/lib.rs`, which is inert in every default build — this milestone is a
demonstration, not evidence. The next dispatch must close that gap and then
re-run this measurement from a clean tree.

## What this does not establish

- **Not a functional product.** `openssl version` and TLS object construction
  exercise symbol resolution and basic allocation, not protocol behaviour. No
  handshake, test suite, or downstream consumer ran against the split pair.
- **Not a safety, constant-time, or compatibility result.** Nothing here
  discharges an ownership obligation, and no cryptographic evidence transfers
  to the split artifact's execution identity.
- **Not `SAFE_COMPATIBLE`.** Two consumers being functionally rebound to the
  monolithic 0.0.65 pair says nothing about a split pair.
