# Split libssl — static exported-ABI comparison

**Scope: static export-surface comparison only.** This is `nm`/`readelf` over
existing artifacts. It is **not** a functional, behavioural, link-resolution or
runtime result, and it does not by itself establish `SAFE_COMPATIBLE`.

| field | value |
|---|---|
| repository HEAD | `afe32ac2f612ec7315bd41319316d51809af26ad` ("docs: sync the ledger markdown to the JSON") |
| tree state | clean (0 modified/untracked entries) |
| extraction | `forensics/tools/atlas_common.read_dynsyms`, same `candidate_export` filter the ABI-SYMBOL court uses (defined, `GLOBAL`/`WEAK`, non-`ABS`) |
| authority source | `forensics/atlas/openssl-3.6.4-production/symbols-libssl.json` (`body.records` with `dso.present`) |

## Artifacts measured (sha256)

| artifact | sha256 | size |
|---|---|---|
| split `court/split-link/libssl.so.3` | `3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a` | 6,999,760 |
| split copy `court/clean-split/libssl.so.3` (identical) | `3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a` | — |
| monolithic `artifacts/phase2/libssl.so.3` | `0b1f22b8728c232fff0a27b0dd15a4256946e3032692daa139613c42ee893ee1` | 17,071,224 |
| authority symbol list `symbols-libssl.json` | `3e4ff935edc852001e0c7d26d0ba318fab10ac15147c9fff99b7fa6a0d55e634` | — |

Authority libssl exported set: **603** symbols
(`OPENSSL_3.0.0` 517, `OPENSSL_3.2.0` 57, `OPENSSL_3.3.0` 6, `OPENSSL_3.4.0` 4,
`OPENSSL_3.5.0` 19).

## Exported-symbol comparison

| measure | split | monolithic |
|---|---|---|
| dynamic exported function/object symbols | **603** | **603** |
| in authority set | **603** | **603** |
| authority members missing | **0** | **0** |
| extra symbols (not in authority set) | **0** | **0** |
| crypto-implementation extras | **0** | **0** |

Neither artifact exports any name outside the authority set, so there is no
`SHA256*` / `HMAC*` / `EVP_Encrypt*` / `CRYPTO_*` implementation to report.
Two names match an `OPENSSL_`-prefixed pattern (`OPENSSL_cipher_name`,
`OPENSSL_init_ssl`), but both are ordinary authority libssl API symbols, not
crypto implementations.

## Split vs monolithic export sets

| relation | count |
|---|---|
| added in split (not in monolithic) | **0** |
| removed from split (monolithic-only) | **0** |
| unchanged (in both) | **603** |

The two defined export sets are identical; there is no removal to classify, and
in particular no non-crypto removal.

## Dynamic section

Both artifacts:

- `SONAME`: `libssl.so.3`
- `DT_NEEDED`: `libcrypto.so.3`, `libgcc_s.so.1`, `libc.so.6`,
  `ld-linux-x86-64.so.2`

Defined exports by version node (identical for split and monolithic):

| node | symbols |
|---|---|
| `OPENSSL_3.0.0` | 517 |
| `OPENSSL_3.2.0` | 57 |
| `OPENSSL_3.3.0` | 6 |
| `OPENSSL_3.4.0` | 4 |
| `OPENSSL_3.5.0` | 19 |
| **total** | **603** |

Version-definition nodes in both files: `OPENSSL_3.0.0`, `OPENSSL_3.2.0`,
`OPENSSL_3.3.0`, `OPENSSL_3.4.0`, `OPENSSL_3.5.0`.

Structural note (imports, not exports): the split libssl has 9 undefined
`GLOBAL FUNC` imports under `OPENSSL_RS_INTERNAL_1.0` (e.g.
`openssl_rs_init_crypto`, `openssl_rs_conf_ssl_get`, `openssl_rs_err_set_error`)
resolved from `libcrypto.so.3`. These are undefined references, so they do not
enter the 603-symbol export count. No `libssl` symbol is declared as an internal
export (`INTERNAL_EXPORTS["libssl"]` is empty).

## Verdict

**SPLIT EXPORTS MATCH AUTHORITY (603/603, no extras).** The split artifact also
matches the monolithic artifact's defined export set exactly (0 added, 0
removed, 603 unchanged).

Per-field comparison of the 603 common symbols against the authority shows zero
mismatches for ELF `type`, `bind`, `visibility` and `version` in both artifacts
(verified with the same `read_dynsyms` extraction; 0 mismatches on each of the
four fields for split and monolithic alike).

## What this does and does not establish

A matching export surface establishes that, at the static symbol-table level, the
split `libssl.so.3` presents exactly the authority's exported API names, ELF
types, bindings, visibilities and version nodes, with no leaked crypto
implementation and no missing entry point. It is a necessary compatibility
condition.

It does **not** establish that any symbol behaves correctly, that calling
conventions or struct layouts agree, that the dynamic linker resolves every
versioned symbol to the intended definition, that the artifact loads or runs, or
that a consumer (curl etc.) works against it. Those are L4/L7 and behavioural
questions and must be evidenced separately.
