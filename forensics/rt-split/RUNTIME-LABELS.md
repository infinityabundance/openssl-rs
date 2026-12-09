# Stateful runtime items — split label per item

Source: `RUNTIME-CLASSIFICATION.md` (base `66d69a0dc`), the STATEFUL rows.
There are **24 distinct STATEFUL items** carrying **94 reference occurrences**
(the "STATEFUL 94" total counts references, not items). Each item is labelled
exactly once.

Labels: `EXPORTED-C` = `#[no_mangle]` + `extern "C"` (or `pub extern "C"` with a
symbol); `CRATE-PRIVATE-FN` = Rust function below `pub extern "C"`, no exported
symbol; `MACRO-OR-TYPE` = `macro_rules!` / struct / type / const / static (a
non-function item); `UNRESOLVED` = cannot tell within budget.

## Counts

| label | items | reference occurrences |
|---|---:|---:|
| `EXPORTED-C` | 16 | 51 |
| `CRATE-PRIVATE-FN` | 6 | 38 |
| `MACRO-OR-TYPE` | 2 | 5 |
| `UNRESOLVED` | 0 | 0 |
| **total** | **24** | **94** |

## Full labelled table

| refs | item | label | definition | note |
|---:|---|---|---|---|
| 32 | `raise_with` | `CRATE-PRIVATE-FN` | `src/runtime/err.rs:1166` | core ERR setter; NOT a wrapper of a same-named export |
| 14 | `BIO_new` | `EXPORTED-C` | `src/runtime/bio/mod.rs:1086` | `#[no_mangle] pub unsafe extern "C"` |
| 8 | `BIO_free` | `EXPORTED-C` | `src/runtime/bio/mod.rs:1140` | `#[no_mangle] pub unsafe extern "C"` |
| 7 | `CRYPTO_get_ex_new_index` | `EXPORTED-C` | `src/runtime/ex_data.rs:279` | `#[no_mangle] pub extern "C"` |
| 3 | `CONF_parse_list` | `EXPORTED-C` | `src/runtime/conf/modparse.rs:171` | `#[no_mangle] pub unsafe extern "C"` |
| 3 | `OBJ_nid2sn` | `EXPORTED-C` | `src/runtime/obj.rs:1270` | `#[no_mangle] pub extern "C"` |
| 3 | `zero_state_sweep` | `MACRO-OR-TYPE` | `src/runtime/bio/zero_state.rs:36` | `macro_rules!` (test macro) |
| 2 | `CRYPTO_dup_ex_data` | `EXPORTED-C` | `src/runtime/ex_data.rs:543` | `#[no_mangle] pub unsafe extern "C"` |
| 2 | `CRYPTO_free_ex_data` | `EXPORTED-C` | `src/runtime/ex_data.rs:485` | `#[no_mangle] pub unsafe extern "C"` |
| 2 | `CRYPTO_new_ex_data` | `EXPORTED-C` | `src/runtime/ex_data.rs:438` | `#[no_mangle] pub unsafe extern "C"` |
| 2 | `OBJ_nid2ln` | `EXPORTED-C` | `src/runtime/obj.rs:1284` | `#[no_mangle] pub extern "C"` |
| 2 | `events` | `CRATE-PRIVATE-FN` | `src/runtime/secret.rs:479` | `pub(crate) fn`; thread-local test hook |
| 2 | `free_probe` | `MACRO-OR-TYPE` | `src/runtime/mem.rs:550` | `#[cfg(test)] pub(crate) mod`; non-function item |
| 2 | `openssl_rs_err_set_error` | `EXPORTED-C` | `src/runtime/err.rs:1354` | `#[no_mangle] pub unsafe extern "C"` |
| 1 | `CRYPTO_free` | `EXPORTED-C` | `src/runtime/mem.rs:998` | `#[no_mangle] pub unsafe extern "C"` |
| 1 | `CRYPTO_malloc` | `EXPORTED-C` | `src/runtime/mem.rs:662` | `#[no_mangle] pub unsafe extern "C"` |
| 1 | `CRYPTO_set_mem_functions` | `EXPORTED-C` | `src/runtime/mem.rs:1210` | `#[no_mangle] pub unsafe extern "C"` |
| 1 | `CRYPTO_zalloc` | `EXPORTED-C` | `src/runtime/mem.rs:679` | `#[no_mangle] pub unsafe extern "C"` |
| 1 | `OBJ_txt2nid` | `EXPORTED-C` | `src/runtime/obj.rs:1437` | `#[no_mangle] pub unsafe extern "C"` |
| 1 | `OPENSSL_init_crypto` | `EXPORTED-C` | `src/runtime/init.rs:739` | `#[no_mangle] pub unsafe extern "C"` |
| 1 | `openssl_init_crypto` | `CRATE-PRIVATE-FN` | `src/runtime/dso_shared.rs:447` | `pub(crate) unsafe fn`; shares `init_crypto_impl` with the export |
| 1 | `peek_last_lib` | `CRATE-PRIVATE-FN` | `src/runtime/err.rs:589` | `pub(crate) fn`; reads via exported `ERR_peek_last_error` |
| 1 | `peek_last_reason` | `CRATE-PRIVATE-FN` | `src/runtime/err.rs:569` | `pub(crate) fn`; reads via exported `ERR_peek_last_error` |
| 1 | `reset` | `CRATE-PRIVATE-FN` | `src/runtime/secret.rs:474` | `pub(crate) fn`; thread-local test hook |

## EXPORTED-C items (usable by the boundary today)

| item | refs | definition |
|---|---:|---|
| `BIO_new` | 14 | `src/runtime/bio/mod.rs:1086` |
| `BIO_free` | 8 | `src/runtime/bio/mod.rs:1140` |
| `CRYPTO_get_ex_new_index` | 7 | `src/runtime/ex_data.rs:279` |
| `CONF_parse_list` | 3 | `src/runtime/conf/modparse.rs:171` |
| `OBJ_nid2sn` | 3 | `src/runtime/obj.rs:1270` |
| `CRYPTO_dup_ex_data` | 2 | `src/runtime/ex_data.rs:543` |
| `CRYPTO_free_ex_data` | 2 | `src/runtime/ex_data.rs:485` |
| `CRYPTO_new_ex_data` | 2 | `src/runtime/ex_data.rs:438` |
| `OBJ_nid2ln` | 2 | `src/runtime/obj.rs:1284` |
| `openssl_rs_err_set_error` | 2 | `src/runtime/err.rs:1354` |
| `CRYPTO_free` | 1 | `src/runtime/mem.rs:998` |
| `CRYPTO_malloc` | 1 | `src/runtime/mem.rs:662` |
| `CRYPTO_set_mem_functions` | 1 | `src/runtime/mem.rs:1210` |
| `CRYPTO_zalloc` | 1 | `src/runtime/mem.rs:679` |
| `OBJ_txt2nid` | 1 | `src/runtime/obj.rs:1437` |
| `OPENSSL_init_crypto` | 1 | `src/runtime/init.rs:739` |

## CRATE-PRIVATE-FN items, grouped by module

Thin-wrapper check: **none** is a thin wrapper over a same-named `EXPORTED-C`
function. Two behaviours are close to that and cheap to repoint, not promote:

- `openssl_init_crypto` and `OPENSSL_init_crypto` both drive the same
  `init_crypto_impl`, so the private bridge can be repointed at the exported
  entry without adding a new symbol.
- `peek_last_lib` / `peek_last_reason` call the exported `ERR_peek_last_error`
  and only mask the result, so they are near-wrappers of an existing export.

### `runtime::err`
| item | refs | wrapper? |
|---|---:|---|
| `raise_with` | 32 | no — core ERR mutation, called by the exported `openssl_rs_err_set_error` |
| `peek_last_lib` | 1 | near-wrapper of exported `ERR_peek_last_error` |
| `peek_last_reason` | 1 | near-wrapper of exported `ERR_peek_last_error` |

### `runtime::secret`
| item | refs | wrapper? |
|---|---:|---|
| `events` | 2 | no — test-only thread-local read |
| `reset` | 1 | no — test-only thread-local clear |

### `runtime::dso_shared`
| item | refs | wrapper? |
|---|---:|---|
| `openssl_init_crypto` | 1 | near-wrapper — shares `init_crypto_impl` with the exported `OPENSSL_init_crypto` |

## Non-function STATEFUL items

| item | refs | kind |
|---|---:|---|
| `zero_state_sweep` | 3 | `macro_rules!` test macro over the zero-state registry |
| `free_probe` | 2 | `#[cfg(test)]` module; process allocator-hook probe state |
