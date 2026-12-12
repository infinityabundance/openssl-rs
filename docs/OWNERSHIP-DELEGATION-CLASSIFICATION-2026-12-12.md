# Ownership delegation — classification and one structural elimination (2026-12-12)

## Why this document exists

`docs/CONTRACT-VALIDATION-DELEGATED-2026-12-12.md` recorded 532 adoption sites that
"delegate their obligation to a C-ABI contract", of which 459 were unverified
(86.3%), and treated that surface as where memory-safety assurance stops. That
classification is here **corrected**: on the reproducible subset, almost all of
the delegated sites delegate to a body that is present **in this crate**, not to
an opaque C function. The unverified count was an audit artefact, not an opaque
trust boundary.

## Reproducible classification

The doc's 532/459 figures came from a reading audit over a broader 93-definition
inclusion rule and no script reproduces them exactly. A brace-aware scanner over
`src/**/*.rs` that counts shared-constructor sites plus every
`Owned*::from_raw` / `.from_raw()` enumerates **265** delegated sites. The 532
figure is treated as authoritative for the doc; 265 is what can be re-derived.

| landing contract of the delegated obligation | sites |
|---|---|
| **(a) in-crate Rust** (body present in this crate) | **258** |
| **(b) external C ABI** (`extern "C"` libc / authority function) | **0** |
| **(c) function pointer / ex_data callback** | **7** |

Within (a): 195 private helpers and 63 `#[no_mangle] extern "C"`
implementations. Class (b) is empty for adoption. Top groups by site count:

`destroy_body` 34 (a); `def_load_bio` 8 (a); `ec_gen_cleanup` 7 (a);
`finish_with_error` 5 (a); `SCT_CTX_set1_cert` 4 (a); `dsa`/`ec`/`dhx_gen_set_params`
4 each (a); `provider_init` 4 (a); `drop` 4 (a); `SRP_user_pwd_set1_ids` 4 (a,
exposed via an exported symbol); `UI_dup_input_boolean` 4 (a);
`mime_hdr_free` 3 (a); `ossl_ml_dsa_key_reset` 3 (a); `dsa_gen_cleanup` 3 (a).

The genuinely irreducible class is **(c)**, seven sites that land on an
application-installed function pointer or ex_data callback
(e.g. `dh_priv_encode`, `pkey_dh_ctrl`, `ec_pkey_export_to`). Those are
unbounded reentrancy edges: they need a harness and a written external contract,
not a per-callee reading proof. Exported symbols in (a) additionally owe an
external-caller ABI statement, which is a written contract rather than a
per-callee read.

**Correction from the reentrancy audit (`docs/REENTRANCY-EDGE-AUDIT-2026-12-12.md`).**
The dump labelled a row `c_callback` when the *enclosing* function is a
method-table entry. That is **inbound dispatch**, not the outbound callback
AGENTS §21.3 governs. Five of the seven make no function-pointer call at all;
their slots live in crate `static` method tables written only by crate code, so
an application cannot install through them. The genuine outbound edge is the
provider `KeymgmtImportFn`, installed from `OSSL_FUNC_KEYMGMT_IMPORT` and
invoked at five sites (`dh`, `dsa`, `ec`, `ecx`, `rsa`); three of those
`*_export_to` functions contain no adoption site at all, which is why the audit
never saw them. That edge is **SAFE**: the sole lock is released before the
callback and re-taken after, no `&mut` of an owned context is live across it,
and the failure path is rolled back. So class (c) is **not** an adoption
trust boundary; the correct count of outbound application-controlled callbacks
is one family (five sites), and it is now covered by
the reentrancy court added in `014caa248` (five tests, including a double-free
canary and its sensitivity check).

**Consequence:** the honest remaining obligation is not "459 opaque C-ABI
delegations". It is (i) 7 callback edges needing a reentrancy court, (ii) a
written external-caller ABI statement for the 63 exported adopters, and (iii) the
mechanical conversion of in-crate adoption to direct construction, which removes
the adoption entirely rather than validating it.

## Structural elimination landed

Cluster: the nine `CRYPTO_strdup(...) → OwnedStr::adopt(...)` sites in
`src/ui/ui_lib.rs` (`UI_dup_*`), the largest single-file `strdup` cluster (next
largest file: 4), where allocation and adoption were in the same function.

`OwnedStr::dup_released(s, alloc_file, alloc_line, release_file, release_line)`
in `src/owned_leaf/owned_str.rs` constructs the owner **directly from the seam
call**, mirroring `OwnedBuf::new_plain_released`. A new constructor (rather than
`dup`) was required because `dup`/`strndup` collapse the allocation and release
coordinates, which would change what a caller-installed
`CRYPTO_set_mem_functions` hook observes at each site — a compatibility change,
not allowed. Call sites pass `FILE_SEAM`, the same static pointer as the raw
`FILE` coordinate, preserving the `CRYPTO_strdup` file/line exactly.

Diff: +117/−48 across two files. Nine unsafe `adopt` operations removed; one
unsafe `CRYPTO_strdup` block relocated into the narrow constructor. No
`#[repr(C)]` layout, exported symbol, allocator function or allocation size
changed.

Validation: `cargo fmt --all -- --check` exit 0; `cargo check --lib` exit 0
(11.76 s); `cargo clippy --lib -- -D warnings` exit 0 (16.67 s), all under
`MemoryMax=12G`, `CARGO_BUILD_JOBS=4`, `CARGO_TARGET_DIR=/var/tmp/tgt-b1`. The
full library suite was not run for this slice.

## What eliminating the rest takes

Coordinate-preserving constructors for the remaining allocator/constructor pairs
(`strndup`, `memdup`, malloc/cleansed, secure), then mechanical per-file
rewrites: roughly 6–10 small constructors across ~150–200 files. Low risk, high
volume. It converts the ~97% that is already verifiable; it does **not** touch
class (c) or the exported-ABI statement, which need a reentrancy/ABI court.
Bulk adoption counts are therefore not a measure of residual trust.
