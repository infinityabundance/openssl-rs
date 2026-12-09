# BRIDGE-INVENTORY — cross-DSO bridge machinery vs the split pair

Static analysis only. **No Rust build, no court.** Evidence is `nm`/`readelf`/`strings` on
existing artifacts plus bounded source reads. Every conclusion here is static evidence
awaiting a build; **nothing was removed**.

- Source: `staging`, HEAD `08656c9ff7ed92ef7e9142a34d329341e126349d`; tree clean at the
  time of analysis.
- Split `libssl.so.3`: 6,999,760 B,
  `sha256 3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a`
  (four identical copies: `court/split-link/libssl.so.3`,
  `court/clean-split/libssl.so.3`, `court/curl-hybrid/gen/libssl.so.3`,
  `court/tmp/witness-split-pair/libssl.so.3`). The hash quoted in the dispatch had a
  one-character typo (`…27191d2b…`); the artifact and the L7 receipt carry `…27191d1b2b…`.
- Split `libcrypto.so.3`: `artifacts/phase2/libcrypto.so.3`, `sha256 147b7b72…` (the pair
  named by `SPLIT-L7.md` / `SPLIT-OWNERSHIP.md`).
- Monolithic contrast: `artifacts/phase2/libssl.so.3`, 17,071,224 B.

## A. What `src/runtime/dso_shared.rs` bridges

The module is compiled by `runtime`, which `src/lib.rs:451-452` gates
`#[cfg(not(ossl_rs_artifact_ssl))]`. **The split libssl therefore never compiles it**, which
is the single fact that dominates every row below.

Non-bridge infrastructure (enables every class): `libcrypto_handle`, `DlInfo`,
`is_this_object`, `shared_definition`, `sibling_is_authoritative`,
`resolve_shared_symbol`, `LazySymbol` (11 statics), the layout witness
(`BRIDGE_LAYOUT` / `verify_foreign_layout` / `foreign_symbol`), and the allocator
decision machine (`Allocator`, `AllocatorRouting`, `ResolveGuard`, `ALLOC_ROUTING`).

| class | bridge functions | foreign symbols |
|---|---|---|
| **OBJ/NID** | `shared_obj` + 11 wrappers | `OBJ_create`, `OBJ_txt2nid`, `OBJ_txt2obj`, `OBJ_sn2nid`, `OBJ_ln2nid`, `OBJ_nid2obj`, `OBJ_obj2nid`, `OBJ_nid2sn`, `OBJ_nid2ln`, `OBJ_new_nid`, `OBJ_add_object` |
| **thread events** | `shared_thread_symbol` + 4 wrappers | `openssl_rs_thread_local_get_ex`, `_set_ex`, `openssl_rs_thread_event_key`, `_register` |
| **initialisation** | `openssl_init_crypto` / `init_crypto_impl`; `openssl_cleanup` | `OPENSSL_init_crypto`, `OPENSSL_cleanup` |
| **error queue** | `err_state_ptr` | `ERR_get_state` |
| **default lib ctx** (owns RNG + provider store) | `shared_default_lib_ctx`, `shared_lib_ctx_get_data`, `shared_lib_ctx_get_conf_diagnostics`, `shared_lib_ctx_set_conf_diagnostics` | `OSSL_LIB_CTX_get0_global_default`, `OSSL_LIB_CTX_get_data`, `OSSL_LIB_CTX_get_conf_diagnostics`, `OSSL_LIB_CTX_set_conf_diagnostics` |
| **conf_ssl store** | `conf_ssl_name_find`, `conf_ssl_get`, `conf_ssl_get_cmd` | the same three names |
| **allocator seam** (other) | `crypto_malloc`, `crypto_realloc`, `crypto_free`; `shared_crypto_*` | `CRYPTO_malloc`, `CRYPTO_realloc`, `CRYPTO_free` |
| **RNG (direct)** | none — routed through the default-libctx seam (slot 5) | — |
| **provider store (direct)** | none — routed through the default-libctx seam (slot 1) | — |

**Counts:** 28 bridged foreign symbols — OBJ/NID **11**, thread events **4**,
initialisation **2**, error queue **1**, default lib ctx **4**, conf_ssl **3**,
allocator **3**. RNG and provider store have **0** direct bridges; they share the four
lib-ctx entries. Five project-internal ABI exports (`openssl_rs_init_crypto`,
`openssl_rs_init_crypto_default`, `openssl_rs_conf_ssl_{name_find,get,get_cmd}`) exist
only so the split libssl can name these seams without linking `runtime`.

## B. What the split actually references

Observations on `court/split-link/libssl.so.3` (identical for all four copies):

- 608 defined dynamic symbols, 519 undefined; 5,957 all-symbol entries.
- **No `dso_shared` symbol and no resolver string**: `strings -a` has count 0 for
  `ERR_get_state`, `conf_ssl_name_find`, `openssl_rs_thread_event_key`,
  `OSSL_LIB_CTX_get0_global_default`, `OBJ_create`; count 1 for `libcrypto.so.3`
  (the `DT_NEEDED` string) and 1 for `OBJ_txt2nid` (the imported dynsym string).
- Direct imports (`U`): `ERR_new`/`ERR_set_debug`/`ERR_set_error`/`ERR_peek*`/
  `ERR_clear_error`/`ERR_{set,clear}_mark`/`ERR_pop_to_mark`; `OBJ_txt2nid`,
  `OBJ_nid2sn`, `OBJ_nid2ln`; `CRYPTO_malloc`/`realloc`/`free`;
  `OSSL_LIB_CTX_get_data`, `OSSL_LIB_CTX_get_conf_diagnostics`;
  `openssl_rs_conf_ssl_{name_find,get,get_cmd}`, `openssl_rs_init_crypto`,
  `openssl_rs_init_crypto_default`.
- **No** `openssl_rs_thread_*` import: the split libssl registers no thread events and
  reads no per-thread registry of its own (`SPLIT-OWNERSHIP.md` records the same).

Monolithic contrast: `artifacts/phase2/libssl.so.3` defines **exactly the 28 bridge
targets** as local (`t`) symbols — 11 `OBJ_*`, 4 `openssl_rs_thread_*`, `ERR_get_state`,
`OPENSSL_init_crypto`, `OPENSSL_cleanup`, 4 `OSSL_LIB_CTX_*`, 3 `conf_ssl_*`, 3
`CRYPTO_*` — and its strings table contains every resolver name (counts 2–3).

| bridge | split libssl verdict | mechanism in the split | monolithic requirement | removal candidate? |
|---|---|---|---|---|
| `ERR_get_state` | **absent** (no module, no import) | libssl calls exported `ERR_*` directly | local `t` copy; bridge unifies the ring | split: already absent; mono: **no** |
| `OPENSSL_init_crypto` | **absent as a bridge**; imports `openssl_rs_init_crypto(_default)` | libcrypto accessor + local registration | local `t` copy; bridge + registration needed | split: no; mono: **no** |
| `OPENSSL_cleanup` | **absent** | no libssl-side call reaches it | local `t` copy | split: no; mono: **no** |
| `OSSL_LIB_CTX_get0_global_default` | **absent** | context module excluded from SSL artifact | local `t` copy; one default context | split: no; mono: **no** |
| `OSSL_LIB_CTX_get_data` | **absent as a bridge**; imports the public symbol | direct dynamic import | local `t` copy (RNG slot 5 / provider slot 1) | split: no; mono: **no** |
| `OSSL_LIB_CTX_get_conf_diagnostics` | **absent as a bridge**; public import | direct dynamic import | local `t` copy | split: no; mono: **no** |
| `OSSL_LIB_CTX_set_conf_diagnostics` | **absent** (not imported) | setter path excluded with `context` | local `t` copy | split: no; mono: **no** |
| `conf_ssl_name_find` / `get` / `get_cmd` | **absent as bridges**; imports `openssl_rs_conf_ssl_*` | libcrypto accessors | local `t` copies; one `ssl_conf` store | split: no; mono: **no** |
| `CRYPTO_malloc` / `realloc` / `free` | **absent as bridges**; direct `CRYPTO_*` imports | dynamic linker supplies libcrypto's table | local `t` copies; one allocator table | split: no; mono: **no** |
| `OBJ_create` | **absent** — neither defined nor imported | no writer in libssl at all | local `t` copy; writer bridge needed | split: **already retired**; mono: **no** |
| `OBJ_txt2nid`, `OBJ_nid2sn`, `OBJ_nid2ln` | **absent as bridges**; direct imports | dynamic linker supplies libcrypto's table | local `t` copies | split: no; mono: **no** |
| `OBJ_txt2obj`, `sn2nid`, `ln2nid`, `nid2obj`, `obj2nid`, `new_nid`, `add_object` | **absent** (not imported) | no split libssl reference | local `t` copies | split: **already retired**; mono: **no** |
| 4 × `openssl_rs_thread_*` | **absent** | no thread events registered in libssl | local `t` copies + key/register | split: **already retired**; mono: **no** |
| 5 × `openssl_rs_*` ABI accessors | **imported** from libcrypto | the split's explicit pair contract | defined by monolithic crate | **required** |

### The OBJ case, explicitly

The split defines **no `OBJ_*` writer** (`OBJ_create`, `OBJ_add_object`, `OBJ_new_nid`
all absent) and imports only three readers. The OBJ/NID bridge is therefore **only
needed by the monolithic build**, where libssl still carries all 11 local copies
(`nm` shows all 11 `t`). Implication: the OBJ split is eliminated in the split pair *by
construction*, not by the bridge. The bridge remains correct and necessary for the
monolithic pair; it cannot be deleted while the monolithic configuration is supported.

## C. Ranked retirement candidates (nothing removed)

Ranking is by removal value with static confidence. **None is demonstrated unnecessary
for both configurations**, so none may be deleted on this evidence.

1. **OBJ/NID bridge (11 functions).** Does: routes OBJ/DB reads and the writer to
   libcrypto's table. Split evidence: module not compiled (`src/lib.rs:451`), no
   `OBJ_create` string or symbol, only three reader imports. Monolithic must remain true:
   libssl keeps 11 local `t` copies and the writer must reach libcrypto's `OBJ_DB`.
   **Smallest safe change:** no deletion; add a structural guard (a `include_str!` test
   beside `allocator_seam_does_not_read_layout_state`) pinning that the OBJ bridge lives
   inside the `#[cfg(not(ossl_rs_artifact_ssl))]` module and that no SSL-artifact path
   reaches it. Verification is `cargo test --lib` — **NOT_RUN** here.
2. **Resolver/provenance/layout machinery in the `ossl_rs_artifact_crypto` build.**
   Does: `dlsym`/`RTLD_NOLOAD`, `LazySymbol`, layout witness. Split evidence: the split
   libssl does not reference it, and in the verified pair the only `libcrypto.so.3` is
   the artifact itself, so every resolve hits the same-object guard and answers local.
   What must remain true: the monolithic build keeps it for libssl's copy; the split
   libcrypto must keep the five ABI exports; and a process that loads a *foreign*
   `libcrypto.so.3` first would make the resolver non-inert, so this is a property of
   the verified pair, not of source alone.
3. **Thread-event bridge (4).** Split registers none; monolithic defines 4 local `t`
   copies. Retiring it from split is already complete; monolithic needs a caller audit
   before any removal.
4. **Initialisation bridge (2).** Split uses the explicit ABI accessor; monolithic keeps
   two local `t` bodies and the local registration side effect.
5. **Error-queue bridge (1).** Split imports `ERR_*` directly; monolithic keeps a local
   `ERR_get_state` and needs ring unification.
6. **Default-libctx bridge (4, RNG + provider store).** Split imports the public
   accessors; monolithic keeps four local `t` copies.
7. **conf_ssl bridge (3).** Split uses the internal ABI accessors; monolithic keeps
   three local `t` copies.
8. **Allocator bridge (3).** Split imports `CRYPTO_*` directly; monolithic keeps three
   local `t` copies and must route around a hook-installed table.

## Limits of this evidence

`nm`/`strings` prove absence from an artifact, not absence of callers in source; the
monolithic local symbols may include bodies never called (no `--gc-sections`). No link,
load or run was performed here. Retirement requires both configurations rebuilt and
re-verified (`RT-BRIDGE-RETIREMENT`, `NOT_RUN` at this memory level).
