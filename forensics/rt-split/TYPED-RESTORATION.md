# Typed restoration of erased fields

Status: **batch A landed at `9f661089d`; batches B and C landed on top (commit-pending),
built and tested.** Batches B and C changed source as recorded in §9; batch D is not
started. This is a planning document for restoring typed pointers where the target type
is now a leaf type (§0–§7 apply).

**Batch A (done, commit-pending):** `X509Name.entries`, `X509.crldp`, `X509.altname`,
`X509StoreCtx.param` now name their leaf types directly. Files touched:
`src/x509_leaf.rs` (4 field types + docs), `src/x509/x_name.rs` (accessors deleted,
call sites use the field), `src/x509/x_x509.rs` (six accessors deleted, two call
sites), `src/x509/x509name.rs`, `src/x509/x509_obj.rs`, `src/x509/v3_crld.rs`,
`src/x509/v3_ncons.rs`, `src/x509/v3_purp.rs`, `src/x509/x509_vfy.rs` (34 `param`
casts removed; the plan's `x509_lu.rs` attribution was stale — the sites are in
`x509_vfy.rs`), `src/x509/x509_lu.rs` (docs only). Gate: fmt, clippy `-D warnings`,
full `cargo test --lib` 2823 passed / 0 failed / 56 ignored.

Source of the field list: `ERASURE-AUDIT.md` §2 (50 erased fields). Leaf modules
are `src/evp_leaf.rs`, `src/x509_leaf.rs`, `src/asn1_leaf.rs`, `src/init_leaf.rs`,
`src/err_shim.rs`.

Classification:

- **RESTORE** — target already defined in a leaf module (imported or trivially
  importable without a non-leaf dependency), or a callback signature whose
  parameter/return types are all leaf/primitive. The field returns to its
  original typed form; the accessor and its cast are deleted.
- **KEEP** — target is still non-leaf; its definition's dependency closure names
  at least one non-leaf type. Erasure must stay.
- **UNRESOLVED** — target's *dependency closure* is leaf, but the definition
  still lives in a non-leaf module. Restoring in the leaf would invert the leaf
  dependency direction (see `x509_leaf.rs:1-14`), so this first needs an
  explicit move of the type into a leaf module. Not a safe batch until moved.

## 1. Counts

| class | named pointer fields | callback slots | total |
|---|---|---|---|
| RESTORE | 0 (9 restored by B) | 0 (19 restored by C) | **0** |
| KEEP | 12 | 0 | **12** |
| UNRESOLVED | 6 | 0 | **6** |
| **total erased now** | **18** | **0** | **18** |

Before batches B/C the RESTORE class held 9 named fields and 19 callback slots (28).
Batch A restored 4 of the 13 named-pointer RESTORE fields (32 → 28 restorable, 50 → 46
erased); batch B restored the remaining 9 named fields and batch C the 19 callback slots,
so **32 of the original 50 erased fields are now typed and 18 remain (12 KEEP + 6
UNRESOLVED)**. `X509StoreCtx.param` (audit #15) was the audit's only `OBLIGATION`; it was
restored in batch A.

## 2. RESTORE — 13 named pointer fields

**All 13 rows below are now restored: 4 in batch A, 9 in batch B.** The table records the
pre-restoration state; the `accessors removed` column names the deleted accessor sites.

| field | current erased | original target | target defined now | accessors removed |
|---|---|---|---|---|
| `EvpCipherCtx.cipher` | `*mut c_void` | `*const EvpCipher` | `evp_leaf.rs:140` | `cipher_ctx.rs:250` |
| `EvpCipherCtx.fetched_cipher` | `*mut c_void` | `*mut EvpCipher` | `evp_leaf.rs:140` | `cipher_ctx.rs:263` |
| `EvpMdCtx.pctx` | `*mut c_void` | `*mut EvpPkeyCtx` | `evp_leaf.rs:542` | `digest.rs:1846/1853` |
| `EvpPkey.engine` | `*mut c_void` | `*mut Engine` | `evp_leaf.rs:968` | `pkey.rs:276` |
| `EvpPkey.pmeth_engine` | `*mut c_void` | `*mut Engine` | `evp_leaf.rs:968` | `pkey.rs:288` |
| `EvpPkeyCtx.op_kex_exchange` | `*mut c_void` | `*mut EvpKeyExch` | `evp_leaf.rs:684` | `pkey_ctx.rs` setter |
| `EvpPkeyCtx.op_sig_signature` | `*mut c_void` | `*mut EvpSignature` | `evp_leaf.rs:813` | `pkey_ctx.rs` setter |
| `EvpPkeyCtx.engine` | `*mut c_void` | `*mut Engine` | `evp_leaf.rs:968` | `pkey_ctx.rs` setter |
| `EvpPkeyCtx.rsa_pubexp` | `*mut c_void` | `*mut BigNum` | `evp_leaf.rs:611` | `pkey_ctx.rs` setter |
| `X509Name.entries` | `*mut c_void` | `*mut OpenSslStack` | `evp_leaf.rs:622` | `x_name.rs:133/138` — **restored (batch A)** |
| `X509.crldp` | `*mut c_void` | `*mut OpenSslStack` | `evp_leaf.rs:622` | `x_x509.rs` get/set — **restored (batch A)** |
| `X509.altname` | `*mut c_void` | `*mut OpenSslStack` | `evp_leaf.rs:622` | `x_x509.rs` get/set — **restored (batch A)** |
| `X509StoreCtx.param` | `*mut c_void` | `*mut X509VerifyParam` | `x509_leaf.rs:455` | none — 34 `.cast()` sites in `x509_vfy.rs` removed — **restored (batch A)** |

`X509Name.entries` note: `x509_leaf.rs:9` still calls `OpenSslStack` non-leaf,
but `OpenSslStack` moved to `evp_leaf.rs:622` and is already imported at
`x509_leaf.rs:34`; restoring the field also lets that stale paragraph go.

## 3. RESTORE — 19 callback slots

| group | count | current | original target | aliases today |
|---|---|---|---|---|
| `EvpCipher` fn slots (`einit`,`dinit`,`p_einit`,`p_dinit`,`get_params`,`get_ctx_params`,`set_ctx_params`,`gettable_params`,`gettable_ctx_params`,`settable_ctx_params`,`einit_skey`,`dinit_skey`) | 12 | `*mut c_void` | `Option<Cipher*Fn>` | `src/evp/cipher.rs:205-243` |
| `EvpMd` fn slots (`dinit`,`get_params`,`set_ctx_params`,`get_ctx_params`,`gettable_params`,`settable_ctx_params`,`gettable_ctx_params`) | 7 | `*mut c_void` | `Option<Digest*Fn>` | `src/evp/digest.rs:292-307` |

Every signature names only `c_void`, `c_int`/integers and `OsslParam`
(`evp_leaf.rs:897`), so each alias is leaf-clean. **Done (batch C).** The
`Cipher*Fn` aliases moved to `evp_leaf.rs` (with the `Digest*Fn` aliases, C2); the
19 fields store `Option<...>` directly and the `transmute` accessors in
`cipher.rs` / `digest.rs` are deleted. The static `EVP_CIPHER`/`EVP_MD` tables that
initialised those slots with `ptr::null_mut()` were updated to `None` (242 lines
across `cipher.rs`, `digest.rs` and the 17 `e_*` modules).

## 4. KEEP — 12 fields and the blocking type

| field(s) | target | blocker |
|---|---|---|
| `EvpCipher.prov`, `EvpMd.prov`, `EvpKeyExch.prov`, `EvpSignature.prov` (4) | `*mut OsslProvider` | `provider/mod.rs:434` refs `CryptoRwlock`, `Dso`, `ProviderStore` |
| `EvpPkey.keymgmt`, `EvpPkeyCtx.keymgmt` (2) | `*mut EvpKeyMgmt` | `evp/keymgmt.rs:241` refs `OsslProvider` |
| `EvpPkey.ameth` (1) | `*mut EvpPkeyAsn1Method` | `evp/pkey_asn1.rs:162` refs `Pkcs8PrivKeyInfo` |
| `EvpPkeyCtx.op_ciph_cipher` (1) | `*mut EvpAsymCipher` | `evp/asymcipher.rs:160` refs `OsslProvider` |
| `EvpPkeyCtx.op_encap_kem` (1) | `*mut EvpKem` | `evp/kem.rs:155` refs `OsslProvider` |
| `Dh.meth` (1) | `*const DhMethod` | `dh/mod.rs:333` fn aliases ref `BnCtx`, `BnGencb`, `MontCtx` |
| `Dh.method_mont_p` (1) | `*mut MontCtx` | `bn/mont.rs:127` refs `SecretLimbs`, `Limb`, `MontBackend` |
| `X509StoreCtx.current_crl` (1) | `*mut X509Crl` | `x509/x_crl.rs:290` refs `X509CrlInfo`, `X509CrlMethod`, `CryptoRwlock` |

`Dh.method_mont_p` keeps its documented `method_mont_p_addr` slot-address escape
either way; erasure is not what makes that escape safe.

## 5. UNRESOLVED — 6 fields (leaf-clean target outside a leaf module)

| field | target | target defined now | why it is not yet RESTORE |
|---|---|---|---|
| `EvpPkeyCtx.pmeth` | `*mut EvpPkeyMethod` | `evp/pkey_ctx.rs:2052` | all fields are `EvpPkeyCtx`/`EvpPkey`/leaf fn aliases; needs the type moved to `evp_leaf` |
| `X509Cinf.key` | `*mut X509Pubkey` | `x509/x_pubkey.rs:213` | fields are `X509Algor`, `Asn1String`, `EvpPkey` (all leaf); needs a move to `x509_leaf` |
| `X509.akid` | `*mut AuthorityKeyid` | `x509/v3_akeya.rs:63` | `Asn1String` + `OpenSslStack` only; needs a move |
| `X509.policy_cache` | `*mut X509PolicyCache` | `x509/pcy_lib.rs:155` | `X509PolicyData` (`pcy_lib.rs:55`, also leaf-clean) + `OpenSslStack`; move both |
| `X509.nc` | `*mut NameConstraints` | `x509/v3_ncons.rs:231` | `OpenSslStack` only; needs a move |
| `X509.aux` | `*mut X509CertAux` | `x509/x_x509a.rs:78` | `OpenSslStack` + `Asn1String` only; needs a move |

These are restoration-eligible in principle, but moving the definitions changes
`x509_leaf`/`evp_leaf` ownership and re-export paths; each move is its own
reviewable batch, not a mechanical field edit.

## 6. Layout

No `#[repr(C)]` layout can change in the RESTORE set. Every restored field is a
pointer whose erased form is also a pointer (`*const T` vs `*mut T` vs
`*mut c_void` differ only in mutability/pointee, not size or alignment), and an
`Option<unsafe extern "C" fn>` is pointer-sized via the null niche. The existing
`const _: () = { assert!(size_of/offset_of) }` blocks in `evp_leaf.rs` /
`x509_leaf.rs` already pin the offsets and will keep doing so. No exported
signature changes because the accessors return the same type the field will now
carry.

## 7. Batch order (small, independently verifiable)

1. **A — x509 pointer fields (4).** — **DONE (commit-pending).** `X509Name.entries`,
   `X509.crldp`, `X509.altname`, `X509StoreCtx.param`. Files: `x_name.rs`, `x_x509.rs`,
   `x509_vfy.rs` (the `param` casts live here, not `x509_lu.rs`), plus `x509_leaf.rs`
   (and `x509name.rs`, `x509_obj.rs`, `v3_crld.rs`, `v3_ncons.rs`, `v3_purp.rs` for
   accessor call sites). Deletes 8 accessors and 34 `param` casts; this is the batch
   that removes the last `OBLIGATION`. Offsets unchanged; the `x509_leaf.rs` /
   `x_name.rs` size/offset assertions still pass in the build.
2. **B — EVP pointer fields (9).** — **DONE.** Split by owner module: `cipher_ctx`
   (2), `digest` (1), `pkey` (2), `pkey_ctx` (4). Deleted 18 accessor methods
   (the earlier "10" undercounted: four owners × getter+setter for the restored
   fields). Files: `evp_leaf.rs`, `evp/cipher_ctx.rs`, `evp/digest.rs`,
   `evp/pkey.rs`, `evp/pkey_ctx.rs`, `evp/p_lib.rs`, plus call sites in `cms/`,
   `evp/e_*`, `evp/exchange.rs`, `evp/signature.rs`, `rsa/ctrl.rs`.
3. **C1 — cipher callback slots (12).** — **DONE.** `Cipher*Fn` aliases moved to
   `evp_leaf`, 12 fields retyped to `Option<...>`, the accessor block after the
   `provider` pair deleted, and all `ptr::null_mut()` table initialisers changed to
   `None`.
4. **C2 — digest callback slots (7).** — **DONE.** `Digest*Fn` aliases moved to
   `evp_leaf`, 7 fields retyped, the accessor block after the `provider` pair
   deleted, and the two `EvpMd` table initialisers updated.
5. **D — UNRESOLVED moves (6).** Not started. One move per type/cluster: `EvpPkeyMethod`
   (D1), `X509Pubkey` (D2), `AuthorityKeyid`+`X509PolicyCache`(+`X509PolicyData`)+
   `NameConstraints`+`X509CertAux` (D3). Each then becomes a 1–4 field restore.

A+B (13 pointer restores) are the low-risk core; C is a mechanical alias move
per module; D carries the design decision and should follow only after A–C land.

## 8. Notes

- Batch B revealed a plan omission: `EvpPkeyCtx.rsa_pubexp: *mut BigNum` makes
  `EvpPkeyCtx` (and `EvpMdCtx` through `pctx`) transitively name `BigNum`, whose
  magnitude is a Rust `Vec`; `improper_ctypes` therefore warned on every exported
  `extern` signature naming those structs. The ABI only ever sees opaque pointers,
  so three documented block-level `#[allow(improper_ctypes)]` attributes were added
  in `crypto_abi.rs`, matching the existing item-level allow on
  `EVP_PKEY_get_bn_param`.
- The accessor line numbers in §2/§3/§7 were pre-batch-B line numbers and drifted as
  earlier batches and this one moved code; the named method sites, not the numbers,
  were the source of truth.
- Some accessor call sites in tests cast to `*mut c_void`; the `observe_dup_failure!`
  test macro now uses an inferred `.cast()` so it works for both restored and still-
  erased method slots.
- `ERASURE-AUDIT.md` §3 records 49 `SOUND` / 1 `OBLIGATION`; `RT-ALLOC.md:515`
  still says 41/9. That line is stale; it is cited, not corrected, here.

## 9. Batch B/C execution record (commit-pending)

Source identity: `9f661089d` + this worktree. Fields restored:

- **B:** `EvpCipherCtx.cipher` (`*const c_void` → `*const EvpCipher`),
  `EvpCipherCtx.fetched_cipher` (`*mut c_void` → `*mut EvpCipher`),
  `EvpMdCtx.pctx` (`*mut c_void` → `*mut EvpPkeyCtx`), `EvpPkey.engine` and
  `.pmeth_engine` (`*mut c_void` → `*mut Engine`), and `EvpPkeyCtx.op_kex_exchange`
  (`*mut c_void` → `*mut EvpKeyExch`), `.op_sig_signature` (`*mut c_void` →
  `*mut EvpSignature`), `.engine` (`*mut c_void` → `*mut Engine`), `.rsa_pubexp`
  (`*mut c_void` → `*mut BigNum`).
- **C:** the 12 `EvpCipher` and 7 `EvpMd` callback slots (`*mut c_void` →
  `Option<...Fn>`), with the `Cipher*Fn`/`Digest*Fn` aliases moved into `evp_leaf`.

Files touched: `evp_leaf.rs`; `evp/cipher.rs`, `evp/cipher_ctx.rs`, `evp/digest.rs`,
`evp/pkey.rs`, `evp/pkey_ctx.rs`, `evp/p_lib.rs`, `evp/exchange.rs`,
`evp/signature.rs`; `cms/cms_enc.rs`, `cms/cms_env.rs`, `cms/cms_kari.rs`;
`rsa/ctrl.rs`; `crypto_abi.rs`; and the 17 `evp/e_*` modules with static cipher
tables (`e_aes`, `e_aes_cbc_hmac_sha1`, `e_aes_cbc_hmac_sha256`, `e_aria`, `e_bf`,
`e_camellia`, `e_cast`, `e_chacha20_poly1305`, `e_des`, `e_des3`, `e_idea`,
`e_rc2`, `e_rc4`, `e_rc4_hmac_md5`, `e_seed`, `e_sm4`, `e_xcbc_d`).

Accessors deleted: 18 in B (getter+setter for the nine named fields) and 14 in C
(the seven cipher and seven digest callback pairs; the `provider` accessors stay).
Call sites updated: 161 getter calls and 52 setter calls in B, plus the C getter and
setter calls (all of `cipher.rs`, `digest.rs`, `cipher_ctx.rs`, `cms_enc.rs`), and
242 static-table `null_mut()` initialisers.

Layout: every restored field is a pointer (or `Option<fn>`, pointer-sized through the
null niche); no `size_of`/`offset_of` assertion changed. Export signatures are
unchanged.

Gate: `cargo fmt --all -- --check`; `cargo clippy --all-targets -- -D warnings`
(exit 0); full `cargo test --lib` **2823 passed / 0 failed / 56 ignored**; focused
runs `evp::cipher::` 8, `evp::cipher_ctx::` 15, `evp::digest::` 35,
`evp::pkey_ctx::` 14, `evp::exchange::` 4, `evp::signature::` 5,
`evp::p_lib::` 1, `cms::` 54 passed/10 ignored, `rsa::ctrl::` 2;
`forensics/tools/docs_consistency.py` exit 0.

## 10. UNRESOLVED — `EVP_PKEY_get0_EC_KEY` return type (checker `disagree=1`)

`abi_signature_manifest.py` reports one deliberate `disagree`: `EVP_PKEY_get0_EC_KEY`
declares `*const c_void` in `crypto_abi.rs:3610` but the definition
(`evp/p_legacy_assign.rs:159`) returns `*const EcKey`. It stays UNRESOLVED — not closable
as a bounded change — for two independent reasons:

1. **Stateful pointee.** `EcKey`'s fields (`meth: *mut EcKeyMethod`, `group: *mut EcGroup`,
   `pub_key: *mut EcPoint`, `priv_key: *mut BigNum`) are defined in `src/ec/mod.rs`, whose
   tree carries 455 `static`/`thread_local!`/`OnceLock` hits. Moving `EcKey` into a leaf so
   the declaration can name it would import stateful code — the `evp_leaf` mistake.
2. **`improper_ctypes` recursion.** Even a leaf `EcKey` trips `improper_ctypes`: the lint
   recurses through raw-pointer pointees, and `priv_key: *mut BigNum` reaches a `Vec`.

Minimal sound fix: erase `meth`/`group`/`pub_key`/`priv_key` to `*mut c_void` across
`src/ec` (~370 call sites) so the type is `improper_ctypes`-clean and leaf-movable — not a
bounded batch. Until then the checker reports `disagree=1`; the checker is not weakened and
no `#[allow(improper_ctypes)]` is added to hide it.

### Resolution (2026-12-06) — replaced by an opaque handle

The erasure above is superseded without weakening the checker. `EVP_PKEY_get0_EC_KEY`
now names `*const crate::evp_leaf::EcKeyHandle` on **both** sides: the declaration in
`src/crypto_abi.rs` and the exported definition in `src/ec_abi.rs`. `EcKeyHandle` is a
`#[repr(C)]` zero-sized opaque handle (`size_of == 0`, `align_of == 1`), defined beside
`OpenSslStack` in `src/evp_leaf.rs`, so the `extern "C"` signature is FFI-safe and no
`#[allow(improper_ctypes)]` is needed. The typed `EcKey`-returning implementation remains in
`src/evp/p_legacy_assign.rs` (no longer `#[no_mangle]`); `ec_abi` casts the pointer and
never reads the pointee, so no layout obligation crosses the boundary. The exported symbol,
calling convention and binary signature are unchanged. `abi_signature_manifest.py` now
reports this symbol as `agree`. The earlier reasoning is retained above because it still
correctly explains why leaf relocation of `EcKey` is not viable.

## 11. UNRESOLVED — `crate::rsa::Rsa` leaf relocation (split residual 195)

`ARCHIVE-SPLIT-BREAKDOWN-2.md` records that 8 `extern "C"` declarations and 8
mirror sites in `crypto_abi` name `crate::rsa::Rsa`, and names "relocating `Rsa`
to a leaf module" as the only sound removal. It was re-assessed field by field
(`Rsa` at `src/rsa/mod.rs:228-285`) and is **not leafable verbatim**. It differs
from DANE (commit `623a7dd2a`), whose every field was already leaf-clean, so a
verbatim move plus a re-export sufficed; `Rsa`'s pointees are gated crypto types
an ungated leaf cannot import.

| field | type | pointee defined at | leaf? |
|---|---|---|---|
| `meth` | `*const RsaMethod` | `rsa/mod.rs:386`; aliases name `BnCtx` (`bn/ctx.rs:32`), `MontCtx` (`bn/mont.rs:127`), `BnGencb` (`bn/ctx.rs:409`) | **no** (gated `rsa`/`bn`) |
| `_method_mod_n/_p/_q` | `*mut MontCtx` | `bn/mont.rs:127` (`SecretLimbs`/`Limb`/`MontBackend`; not `#[repr(C)]`) | **no** (gated `bn`) |
| `pss` | `*mut RsaPssParams` | `rsa/mod.rs:187` (`X509Algor` `x509_leaf.rs:105`, `Asn1String` `asn1_leaf.rs:37`) | yes (movable) |
| `lock` | `*mut CryptoRwlock` | `runtime/thread.rs:171` (opaque `[u8;0]`; module has 19 state hits) | type-only; module stateful |
| `engine`, `prime_infos`, `ex_data`, `n..iqmp` | `*mut Engine`/`*mut OpenSslStack`/`CryptoExData`/`*mut BigNum` | `evp_leaf.rs` | yes (name) |
| `pss_params` | `RsaPssParams30` (ints) | `rsa/mod.rs:157` | yes (movable) |
| scalars, `AtomicI32`, `*mut c_void` | — | core/primitive | yes |

Two structural blockers:

1. **`RsaMethod`/`MontCtx` are gated-owned.** `RsaMethod`'s callbacks transitively
   name `BnCtx` (`Vec`-backed owned context), `MontCtx` and `BnGencb`; moving
   `RsaMethod` would drag the `bn` context machinery into the leaf — not a layout move.
2. **`improper_ctypes` recursion.** As in §10, the lint recurses through
   `*mut BigNum` into `Vec<Limb>`. The existing documented block-level
   `#[allow(improper_ctypes)]` in `crypto_abi.rs` covers the declaration text but does
   not make the struct nameable in the split build.

Minimal sound alternative (not bounded, deferred): erase `meth`, `_method_mod_n/_p/_q`
(and, for uniformity, `pss`/`lock`) to `*mut c_void` in the definition, add typed
accessors in `src/rsa`, then relocate the leaf-closed struct and re-export it. The
retype touches 110 `_method_mod_*`/`blindings_sa` uses across six `src/rsa` files, plus
45 `.meth` and 16 `.lock` uses — the same class of change §10 rejects for `EcKey`.
Until then the 16 declaration/mirror sites stay in the 195 residual; no check is
weakened and no `#[allow]` is added to hide the type dependency.

### Resolution (2026-12-06) — replaced by an opaque handle (16 of 17 sites)

The relocation analysed above is superseded without weakening the checker, following the
EC resolution in §10. `crypto_abi` now names `*mut crate::evp_leaf::RsaHandle` (and
`*mut *mut crate::evp_leaf::RsaHandle` for the out-parameter slots) in the five exported
legacy-RSA declarations and their declaration-side mirrors, so the declaration side no
longer names the gated `rsa` tree at all. `RsaHandle` is a `#[repr(C)]` zero-sized handle
(`size_of == 0`, `align_of == 1`) defined beside `EcKeyHandle`/`EcGroupHandle` in
`src/evp_leaf.rs`, so the `extern "C"` signatures are FFI-safe and no
`#[allow(improper_ctypes)]` is added.

The exported symbols are defined by handle-typed wrappers in the crypto-only,
`#[cfg(not(ossl_rs_artifact_ssl))]`-gated `src/rsa_abi.rs`: `d2i_RSAPrivateKey_bio`,
`RSA_free`, `RSA_up_ref`, `d2i_RSAPrivateKey` and `PEM_read_bio_RSAPrivateKey`. Each
casts pointer-to-pointer to `crate::rsa::Rsa` and calls the typed interior, which remains
in `rsa::object`, `rsa::asn1`, `x509::x_all` and `pem::key_legacy` (no longer
`#[no_mangle]`). A pointer-to-pointer cast carries no pointee-layout obligation, so `Rsa`
stays private to its owner module; the `RSA_free`/`RSA_up_ref` reference-count protocol
and every cleansing path in the private-key decoders are unchanged; and the exported
symbol names, calling conventions and binary signatures are preserved.
`src/ssl/ssl_rsa_legacy.rs` now carries the handle (it never dereferences `Rsa`), removing
the only `crate::rsa` name in `src/ssl`.

Gated measurement (`ARCHIVE-SPLIT-BREAKDOWN-2.md` recipe, 71 crypto-only modules gated,
`RUSTFLAGS="--cfg ossl_rs_artifact_ssl"`), run on the unmodified candidate and on this
change:

| quantity | before (`3bd1cb66b`) | after |
|---|---:|---:|
| total errors | 713 | **696** (−17) |
| `E0433` / `E0432` | 680 / 33 | 664 / 32 |
| `src/apps` | 615 | 615 |
| `src/ssl` | 74 | **73** (−1) |
| shared-internal | 24 (`crypto_abi` 17) | **8** (`crypto_abi` **1**) |
| **libssl-artifact residual** | **98** | **81** (−17) |

No new error code appeared (only `E0433`/`E0432` before and after). Per-site attribution
of the 16 removed `crypto_abi` sites: the eight declaration-signature lines
`652`, `653`, `2057`, `2063`, `2108`, `2111`, `2218`, `2221` and the eight declaration-side
mirror lines `1549`, `1550`, `2114`, `2117`, `2140`, `2143`, `2343`, `2346` — exactly the
`crate::rsa::Rsa` names the measurement reported. The one removed `src/ssl` site is the
`E0432` `use crate::rsa::Rsa` at `ssl_rsa_legacy.rs:30` (the `crate::runtime` error at the
same import site remains). `abi_signature_manifest.py --check` is `agree=312`,
`disagree=0`, `unresolved=10`, exit 0 — unchanged counts with `disagree` still 0.

**Remainder — `evp_pkey_keygen` (1 site).** The one `crypto_abi` site left is not a type:
`pub(crate) use crate::evp::pkey::evp_pkey_keygen;` (line 3665 after this change, 3663
before), a Rust-ABI helper (`static` in the authority, `crypto/evp/evp_lib.c:1204`, not
an exported C symbol) used by `src/ssl`. Neither sound route in the brief is available:

- **(a) C-ABI declaration plus a handle wrapper** would have to export a symbol the
authority keeps `static`, fabricating a user-visible ABI export. Rejected.
- **(b) moving the helper somewhere libssl may legitimately name** would relocate
executable crypto logic into `evp_leaf`, whose documented contract is layout handles only
(it defines zero functions), or create a new shared boundary plus a new
`EVP_PKEY_generate` ABI declaration. That is an ownership relocation of a Rust-ABI
helper, not a representation change, and is left to its own batch.

It therefore stays in place, recorded as one remaining source-coupling error, with no
fabricated ABI. The earlier reasoning above is retained because it still correctly
explains why field-by-field relocation of `Rsa` is not viable; only the opaque-handle
representation was needed.

## 12. UNRESOLVED — `EC_KEY_get0_group` / `EC_GROUP_get_curve_name` pointer types (checker `disagree=3`)

The OSSL_PARAM/EC/ENGINE batch (`789c6229c`) declared the two EC accessors at the
crypto ABI boundary with `void *` pointees so the SSL artifact can name them without
compiling the gated `ec` tree. That removed the `ssl -> ec` edge but added two
source-level disagreements. `abi_signature_manifest.py` now reports `disagree=3`:
`EVP_PKEY_get0_EC_KEY` (§10), plus:

| symbol | declaration (`src/crypto_abi.rs`) | definition | erased |
|---|---|---|---|
| `EC_KEY_get0_group` | `unsafe fn(*const c_void) -> *const c_void` (line 4882) | `src/ec/key.rs:1337`, `fn(*const EcKey) -> *const EcGroup` | both pointers |
| `EC_GROUP_get_curve_name` | `unsafe fn(*const c_void) -> c_int` (line 4888) | `src/ec/lib.rs:1047`, `fn(*const EcGroup) -> c_int` | the argument |

Why erased: `EcKey`/`EcGroup` live in the gated `src/ec` tree and are not FFI-safe.
`EcGroup.mont_data` is `*mut MontCtx` (`bn/mont.rs:127`) and `EcKey.priv_key` is
`*mut BigNum`, which reaches a `Vec`; the `MontCtx`/`BnCtx` contexts are `Vec`-backed and
not `#[repr(C)]`. Naming either type in the ungated `crypto_abi` would import the gated
tree or trip `improper_ctypes` — the same two reasons §10 gives for erasing
`EVP_PKEY_get0_EC_KEY`.

Minimal sound fix: leaf relocation of the EC layout types (`EcGroup`, `EcKey`) so the
declarations name the real types; blocked by the same `MontCtx`/`BnCtx` chain that
blocks `EcKey` (§10) and `Rsa` (§11). Until then the pairs are ABI-identical but not
compiler-cross-checked; the checker is not weakened and no `#[allow(improper_ctypes)]`
hides them. Manifest count at this record: `agree=281`, `disagree=3`, `unresolved=29`.

### Resolution (2026-12-06) — replaced by opaque handles

Both symbols now name opaque handles on **both** sides: the declarations in
`src/crypto_abi.rs` and the exported definitions in `src/ec_abi.rs` spell
`EC_KEY_get0_group: unsafe fn(*const EcKeyHandle) -> *const EcGroupHandle` and
`EC_GROUP_get_curve_name: unsafe fn(*const EcGroupHandle) -> c_int`. `EcKeyHandle` and
`EcGroupHandle` are `#[repr(C)]` zero-sized handles defined beside `OpenSslStack` in
`src/evp_leaf.rs`, so the `extern "C"` signatures are FFI-safe
and no `#[allow(improper_ctypes)]` is added. The typed implementations stay in
`src/ec/key.rs` and `src/ec/lib.rs` (no longer `#[no_mangle]`); `ec_abi` casts each pointer
to its concrete type and back, which carries no pointee-layout obligation. Symbols, calling
conventions and binary signatures are unchanged.

Checker after the change: `agree=312`, `disagree=0`, `unresolved=10`. (The unresolved
count reflects other work since the record above; this change only turns the three
disagreements into agreements.) The gated split
measurement (`ARCHIVE-SPLIT-BREAKDOWN-2.md` recipe, 71 crypto-only modules gated) is
unchanged at a libssl residual of **98** (74 `src/ssl` + 24 shared-internal), before and
after, so the type-only change moved no split boundary. The earlier reasoning above is
retained: leaf relocation of `EcGroup`/`EcKey` remains infeasible for the stated
`MontCtx`/`BnCtx` reasons; the handle names a pointer target without moving the layout.
