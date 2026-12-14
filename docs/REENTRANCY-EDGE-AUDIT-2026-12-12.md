# Reentrancy-edge audit — the class (c) "callback" adoption surface (2026-12-12)

Source identity: branch `staging`, HEAD `a7e435b47`, tree clean. Reviewer: adversarial
review pass, no code changed. Authority: AGENTS.md §6/§7 and §21.3 (FFI callbacks and
hooks are reentrancy edges; no unjustified `&mut` or non-reentrant lock across an
application-controlled callback; a failure must leave a valid, rolled-back or poisoned
state).

## Verdict in one line

**No `REENTRANCY_HAZARD` and no `UNSPECIFIED_FAILURE` among the seven rows. No STOP
condition.** But the seven rows are *not* seven outbound application callbacks: five are
**inbound** method-table entries that make no callback call at all, and the genuine
outbound callback (`importer`) occurs in five `*_pkey_export_to` functions, only one of
which carries two of the seven rows. The "7 irreducible edges" figure is an audit
artefact of conflating *dispatch-table reachability* with *calling out to application
code*.

## 1. Correction to the classification

The dump (`/var/tmp/ownership-audit.json`, present) labels a site `c_callback` when the
**enclosing function** is itself a method-table entry (`ameth->priv_encode`,
`pmeth->ctrl`, `ameth->export_to`). That is *inbound* dispatch — the function is reached
through a slot. §21.3 is about *outbound* calls to application-controlled code while a
borrow/lock is live. The adoption operation in five of the seven rows touches no function
pointer: it wraps the direct result of an in-crate call (`ASN1_item_i2d`,
`i2d_RSAPrivateKey`, `ossl_ec_group_todata`, `EC_POINT_point2buf`) or an already-owned
context field. The real outbound edge is the provider `KeymgmtImportFn` argument.

## 2. The seven audit rows (`c_callback`), verified against source

| # | file:line | enclosing fn / slot | slot written by | outbound callback at site? | `&mut`/lock live? | failure state | class |
|---|---|---|---|---|---|---|---|
| 1 | `src/dh/ameth.rs:450` | `dh_priv_encode`; `ameth->priv_encode` (`:1110`,`:1159`) | crate static table only | **no** — wraps `ASN1_item_i2d` result on the set0-failure arm | none | `drop` frees `dp`, `params`, ret 0 | SAFE |
| 2 | `src/dh/pmeth.rs:396` | `pkey_dh_ctrl`; `pmeth->ctrl` (`:837`,`:874`) | crate static table only | **no** — adopts own field `dctx->kdf_ukm` | none | no post-adopt failure; ret 1 | SAFE |
| 3 | `src/dsa/ameth.rs:370` | `dsa_priv_encode`; `ameth->priv_encode` (`:1075`) | crate static table only | **no** — wraps `ASN1_item_i2d` result | none | `params` freed; `dp` `Drop`/`into_raw` | SAFE |
| 4 | `src/ec/ameth.rs:969` | `ec_pkey_export_to`; `ameth->export_to` (`:1207`) | crate static; **plus** `importer` at `:1090` (see §3) | yes, in same fn, but after the adopt | none (§3) | drop+free, ret 0 | SAFE |
| 5 | `src/ec/ameth.rs:1002` | `ec_pkey_export_to` (as #4) | as #4 | as #4 | none | drop+free, ret 0 | SAFE |
| 6 | `src/ec/pmeth.rs:670` | `pkey_ec_ctrl`; `pmeth->ctrl` (`:897`) | crate static table only | **no** — adopts own field `dctx->kdf_ukm` | none | no post-adopt failure; ret 1 | SAFE |
| 7 | `src/rsa/ameth.rs:382` | `rsa_priv_encode`; `ameth->priv_encode` (`:1720`,`:1810`) | crate static table only | **no** — wraps `i2d_RSAPrivateKey` result | none | `drop(rk_owned)`, `str_` freed, ret 0 | SAFE |

The five "no" rows are **not** application-installed callbacks: the entries live in
`static` `EVP_PKEY_ASN1_METHOD` / `EVP_PKEY_METHOD` objects written only by crate code.
An application that installs its own method *replaces* the slot; it cannot route its own
pointer through the crate's `dh_priv_encode`/`pkey_dh_ctrl`/etc., which are private (not
exported symbols).

## 3. The genuine outbound callback surface: provider `importer`

`importer` is `KeymgmtImportFn = unsafe extern "C" fn(*mut c_void, c_int,
*const OsslParam) -> c_int` (`src/evp/keymgmt.rs:208-211`). It is sourced from the
**provider's** `OSSL_FUNC_KEYMGMT_IMPORT` dispatch entry at
`src/evp/keymgmt.rs:581-584` (`entry_function::<KeymgmtImportFn>`), i.e. installed by a
provider — including one the application registers. It is invoked at five sites:

| site | function | `&mut` live? | lock live? | failure state |
|---|---|---|---|---|
| `src/dh/ameth.rs:992` | `dh_pkey_export_to` | none | none | `params`/`tmpl` freed, ret `rv` |
| `src/dsa/ameth.rs:861` | `dsa_pkey_export_to` | none | none | `params`/`tmpl` freed, ret `rv` |
| `src/ec/ameth.rs:1090` | `ec_pkey_export_to` | none | none | `params`/`tmpl`/`bnctx` freed, `gen_owned`/`pub_key_owned` dropped, ret `rv` |
| `src/ec/ecx_meth.rs:805` | `ecx_pkey_export_to` | none | none | `params`/`tmpl` freed, ret `rv` |
| `src/rsa/ameth.rs:1480` | `rsa_int_export_to` | none | none | `params`/`tmpl` freed, ret `rv` |

The call chain is `evp_keymgmt_util_export_to_provider` → `evp_keymgmt_util_export` →
provider `export` → `*_export_to` → `importer` = `evp_keymgmt_util_try_import` →
`evp_keymgmt_import` → provider `import` (`src/evp/keymgmt_lib.rs:369-384`,
`:248-290`; `src/evp/keymgmt.rs:1394-1407`,`:1449-1463`). The only lock on the path,
`(*pk).lock`, is taken **read** in `evp_keymgmt_util_export_to_provider` and
**released at `keymgmt_lib.rs:472` before** `evp_keymgmt_util_export` (`:489-495`), then
re-taken **write** at `:502` *after* the callback — so no lock and no Rust borrow is live
across the application callback. All functions involved are `extern "C"` and operate on
raw pointers; no `&mut` of an owned context exists to leak. This is a genuine
reentrancy edge but it is **SAFE** as written.

### Callback contract (application/provider obligation)

`importer(keydata, selection, params)` must: treat `params` as borrowed read-only and
never free or retain it (the caller frees it after return); own only the destination
object `keydata`; return non-zero on success, zero on failure; not unwind across the C
ABI; and not retain a pointer into `params`. On failure, `try_import` frees a
`keydata` it allocated and the export frame frees its scratch, so the failure state is
**valid and rolled back** for every one of the five sites.

## 4. Context-ctrl ownership contract (`pkey_dh_ctrl`, `pkey_ec_ctrl`)

`EVP_PKEY_CTRL_*_KDF_UKM` transfers ownership of `p2` to the context: the old
`dctx->kdf_ukm` is adopted-and-dropped, then `p2` stored and later freed at context
`Drop` (`src/dh/pmeth.rs:124-155`,`:385-408`; `src/ec/pmeth.rs:665-683`). Preconditions
the C caller must satisfy: `p2` is a distinct heap block it no longer owns and does
**not** alias the current `dctx->kdf_ukm` (aliasing would double-free — identical to the
authority's `OPENSSL_free(old); store(p2)`); `p2 == NULL` clears the length; and
`p1 < 0` with non-NULL `p2` is refused (`-2`) before adoption (`src/dh/pmeth.rs:389-391`).
Both are **SAFE** and authority-compatible; the alias rule is a documented C contract,
not a crate defect.

## 5. STOP condition — not present

No edge lets a *safe-Rust* caller cause UB. Every reachable entry is `pub unsafe extern
"C"` (`EVP_PKEY_CTX_ctrl`, `src/evp/pkey_ctx.rs:11207`;
`EVP_PKEY_CTX_set0_dh_kdf_ukm`, `src/dh/ctrl.rs:680`) or `pub(crate) unsafe`;
`KeymgmtImportFn` is a `pub(crate)` `unsafe extern "C" fn`, and the importer is obtained
only from a C `OSSL_DISPATCH` table, so safe Rust can neither install a Rust closure as
the importer nor hand a borrowed buffer to the `KDF_UKM` ctrl. No STOP.

## 6. Required work (no code repair qualifies as one-line-safe)

No reordering repair is warranted: no hazard exists to repair. Required non-code work:

1. **Re-derive class (c)** to distinguish *inbound dispatch* from *outbound callback*.
   The current seven mix the two: five rows are inbound-only, and three genuine outbound
   edges (`dh`/`dsa`/`ecx`/`rsa` `export_to`; four functions, five call sites) are absent
   from the seven because those functions contain no adoption site.
2. **Reentrancy court + negative control** (§21.3/§16): a canary `importer` that reenters
   `EVP_PKEY` operations and returns 0 (must leave no double-free), and a canary that
   frees `params` (must be caught as the prohibited behaviour), run against the exact
   candidate.
3. **Record the two C contracts** in §3/§4 as the external-caller statements these
   exported slots owe.

## 7. Evidence

Grep commands used: the dump extraction over `/var/tmp/ownership-audit.json`
(`cls == "c_callback"`); `grep -rnE "\b(dh_priv_encode|dsa_priv_encode|rsa_priv_encode|ec_pkey_export_to|pkey_dh_ctrl|pkey_ec_ctrl)\b" src/`;
`grep -nE "map_or\(0, \|f\||\.map_or\(|=> f\(|->meth|ameth\(\)|->ctrl|->priv_encode|->export_to|_lock|lock\(|Mutex|RwLock"` over the six files; `grep -rnE "export_to_provider|export_to\b|\.export_to" src/`;
`grep -rnE "KDF_UKM|kdf_ukm" src/ --include=*.rs`. File:line witnesses are in the tables.
