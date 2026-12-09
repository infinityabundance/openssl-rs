# RT-SPLIT-1 — falsified premise (increment **not** implemented)

Status: **FALSIFIED / NOT IMPLEMENTED**. No source, ledger, or export change
was made. `RT-SPLIT-1` remains `OPEN`.

Checked against `staging` HEAD `bb66dd5b0` and
`artifacts/phase2/libssl.so.3` (sha256 `fadb2322f087…`). The last source commit
touches none of `ssl_err_legacy.rs`, `ssl_init.rs`, `ssl/mod.rs`, or
`libssl.ld`, so the artifact reflects the current relevant source.

## 1. Premise check

The checkpoint (`docs/CHECKPOINT.json` → `long_run_obligation.first_increment.
increment_1`) states `new_abi: 1 … export ERR_load_SSL_strings … emits one
libssl export`.

| premise | observed | verdict |
|---|---|---|
| `ERR_load_SSL_strings` is a **new** export | already exported by `libssl.so.3` as `T ERR_load_SSL_strings@@OPENSSL_3.0.0`; listed in `artifacts/phase2/libssl.ld:28`; defined once at `src/ssl/ssl_err_legacy.rs:29` | **FALSE (already present)** |
| `external_items: 1` | `split_surface.py`: `src/ssl/ssl_err_legacy.rs` → `external_items 1`, `internal_deps 0`; the item is `crate::runtime::dso_shared::openssl_init_crypto` (`class EXPORTABLE`, `pub(crate)`, `c_abi_entry_point`) | **TRUE** |
| `class: EXPORTABLE` (of the item) | same tool output, reason "Rust-ABI function; needs a C ABI entry point" | **TRUE** |
| `new_abi: 1` as a delta from today's libssl | defined-symbol set is **608**, and the symbol is already in it | **FALSE** |

The export is not merely present in a stale artifact: the source at HEAD carries
`#[no_mangle] pub extern "C" fn ERR_load_SSL_strings`, and `libssl.ld` maps it.
It landed in `da414654e` (2026-10-03) and was reworked in `df7c6387e`
(2026-12-01) — both before the checkpoint was written (`source_commit
9df025985`). The checkpoint counted the file's `#[no_mangle]` as a *new* ABI
symbol without checking the monolithic export set.

Exactly-once is already true today: one definition in `libssl.so.3`, **zero** in
`libcrypto.so.3` (5906 defined symbols).

## 2. The real dependency

`ssl_err_legacy.rs:31` makes a direct `unsafe` **call** to
`crate::runtime::dso_shared::openssl_init_crypto` — a `pub(crate) unsafe fn`
(`src/runtime/dso_shared.rs:424`), not a static or an init hook. It resolves the
authority's exported `OPENSSL_init_crypto` via `OPENSSL_INIT_CRYPTO.resolve` and
falls back to `crate::runtime::init::OPENSSL_init_crypto`.
`ssl_init.rs:76` calls the same function, so it is not unique to this file.

## 3. Real (still valid) work, re-scoped

The substantive crossing remains undone and is independent of the export count:

- `pub mod ssl_err_legacy;` (`src/ssl/mod.rs:629`) is **unconditional**. Under
  `--cfg ossl_rs_artifact_crypto` the module is still compiled, so a future
  crypto artifact would emit a **duplicate** `ERR_load_SSL_strings`. (No
  crypto DSO exists yet — the cfg build still fails with the 19 increment-0
  unresolved imports — so the duplicate is latent, not observed.)
- The `openssl_init_crypto` reach crosses the crate root implicitly.

Recommended re-scope of the checkpoint entry before any implementation:

```
new_abi: 0            # already exported in the monolithic libssl
class: EXPORTABLE     # unchanged: the boundary item openssl_init_crypto
purpose: gate the existing single emitter to the SSL artifact
         (#[cfg(not(ossl_rs_artifact_crypto))]) and route
         openssl_init_crypto through an explicit documented boundary,
         proving both artifact builds define it at most once
```

The acceptance test would then be: monolithic `libssl.so.3` defined set is
608 = 608 (empty diff, **not** +1); `ERR_load_SSL_strings` appears in the SSL
artifact and is absent from the crypto artifact; a test pins idempotence
(the authority's `RUN_ONCE_ALT` arm returns the recorded success on a second
call — the authority has **no** per-reason string table of its own; the strings
come from libcrypto's table via `OPENSSL_INIT_LOAD_SSL_STRINGS`, so an
"expected reason strings" assertion would test libcrypto, not this unit).

## 4. Why this is a STOP, not a "make it +1"

Emitting a second definition to manufacture a `+1` export diff would create the
exact duplicate-emitter defect increment 1 is meant to prevent, and would
contradict AGENTS.md §1/§22 (a claim may not exceed its evidence). The premise
must be corrected in the checkpoint first.

## 5. Resource notes

- `free -g` before work: 28 GiB available, 10 GiB swap available; no heavy
  command was run because the increment stopped at the premise check.
- `split_surface.py` was executed read-only (exit 0) and the tracked
  `evidence/safe-compatible/SPLIT-SURFACE.json` was restored with
  `git checkout --`; working tree is clean.
