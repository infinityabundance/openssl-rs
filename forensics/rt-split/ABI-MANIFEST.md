# ABI signature manifest — source-level parity for `crypto_abi.rs`

Status: **TOOL + TESTS + DOC ADDED; no commit or push.** Observed on working
tree `985c138e0`. This narrows the open `SSL-ABI-SIGNATURE-PARITY` obligation;
it does not discharge it.

Base: `src/crypto_abi.rs` declares the exported C ABI of the crypto artifact.
The definition-side `const _: fn(...) = crate::...;` coercions are gated to the
crypto configuration (`#[cfg(not(ossl_rs_artifact_ssl))]`), so in the SSL
artifact the declarations are checked only to parse. The compiler coercion is
still the authoritative signature check in the crypto build.

## 1. What the tool checks

`forensics/tools/abi_signature_manifest.py` (stdlib only; no `rustc`, no
`cargo`) reads the two sides from source text:

1. every `extern "C"` / `unsafe extern "C"` declaration in `src/crypto_abi.rs`,
   including multi-line signatures;
2. every definition-side coercion `const _: ... = crate::a::b::SYMBOL;`, resolving
   `crate::a::b::SYMBOL` to `src/a/b.rs` (or `src/a/b/mod.rs`) and extracting the
   parameter and return types of `fn SYMBOL`.

Types are normalised: comments removed, module qualifiers reduced to the final
path segment (`crate::evp_leaf::EvpCipher` → `EvpCipher`), whitespace collapsed,
trailing commas in argument lists dropped, and local `type Alias = ...;`
definitions expanded on both sides.

It emits a sorted JSON manifest:

```json
{"SYMBOL": {"declaration": "(...)", "definition": "(...)", "status": "agree"}}
```

`status` is `agree`, `disagree` or `unresolved`. `--check` prints each
`disagree` and exits non-zero. `unresolved` is printed in the summary but does
**not** fail `--check`: it means the resolver could not locate the definition
(macro-generated, re-exported through `pub use`, or outside the crate), which is
a tool limitation and never a pass.

Tests: `forensics/tools/tests/test_abi_signature_manifest.py` (6 tests) pins
matching/alias-expanded `agree`, changed-argument `disagree`, missing-definition
`unresolved`, and the `--check` exit semantics.

## 2. How this closes part of the obligation

This is a source-level check that **both** artifacts can run, independent of the
configuration that gates the definition-side coercions. A drift in arity,
argument type, return type or the `extern "C"` token is reported without
building either artifact, so the SSL build no longer has only a parse check for
these symbols.

## 3. What it does not cover

- **Not compiled layout or ABI.** It compares source text. It says nothing about
  struct layout, alignment, calling convention, symbol visibility/versioning or
  linker resolution. The compiler coercion remains authoritative in the crypto
  configuration.
- **Not every definition is visible.** Macro-generated definitions and
  re-exports (`pub use module::{...}`) are `unresolved`; imported aliases that
  are not defined in the declaration or definition file are also out of scope.
- **Textual normalisation can be approximate.** Reducing paths to their final
  segment and expanding only local aliases cannot prove two identically-named
  types are the same type. The compiler coercion addresses that in the crypto
  build.

## 4. Observed run at `985c138e0`

`python3 forensics/tools/abi_signature_manifest.py --check` produced:

```
agree=233  disagree=1  unresolved=29
```

The single disagreement is a genuine finding about the boundary:

```
DISAGREE EVP_PKEY_get0_EC_KEY
  declaration: (*const EvpPkey) -> *const c_void
  definition:  (*const EvpPkey) -> *const EcKey
```

`src/crypto_abi.rs` erases this return to `*const c_void` deliberately (naming
`*const EcKey` in the extern block would transitively expose the non-`repr(C)`
`MontCtx` to `improper_ctypes`). Because the declaration-side and
definition-side coercions therefore use *different* written types, the
`const _` pair does not cross-check this symbol; each side is checked only
against its own explicitly written type. Both are thin pointers, so this is
believed ABI-compatible, but it is not proven by the existing coercion. No
source change was made.

The 29 `unresolved` symbols are not a pass: they include macro-generated
`ERR_*` definitions and `BIO_*` functions re-exported through
`src/runtime/bio/mod.rs`.

## 5. Remaining gap in `SSL-ABI-SIGNATURE-PARITY`

`SSL-ABI-SIGNATURE-PARITY` remains **OPEN**. Still required: a compiled
cross-artifact confirmation that the SSL declaration and the crypto definition
are the same type in the SSL build — for example a symbol/link-time signature
check, or a build configuration in which the definition-side coercions are
compiled against the SSL declarations. This tool is the cheap, source-level
first step; it does not substitute for that compiled check.
