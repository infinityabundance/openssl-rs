# Cross-DSO bridge soundness — `src/runtime/dso_shared.rs`

**Verdict: no confirmed memory-safety defect, but two conditions are
`NOT_ESTABLISHED` and must be carried as obligations.** The bridge's only
identity test is `resolved != this_dso_own_address`. That establishes "this is
not my copy"; it does **not** establish "this is an intended, layout-compatible
OpenSSL-RS artifact". The reviewer's objection is correct in principle. The
consequence is bounded here by measurement, not assumed away.

| item | value |
|---|---|
| candidate `libssl.so.3` | `adc238f399dae2c1…`, build-id `9d99245e…` |
| candidate `libcrypto.so.3` | `2ec587d7bfe34413…`, build-id `9ec9249d…` |
| authority prefix | `forensics/authorities/prefix/openssl-3.6.4-production` |
| authority source | `forensics/authorities/src/openssl-3.6.4` |
| commits in scope | `df7c6387e` (allocator/init), `a9010ac71` (default libctx) |
| measured output | `evidence/safe-compatible/tools/bridge-probe-output.txt` |
| probes | `evidence/safe-compatible/tools/bridge_{layout,alloc}_probe.c`, `bridge_interpose_shim.c` |
| runner | `evidence/safe-compatible/tools/run_bridge_probes.sh` |

**Measurement gate.** `free -g` showed `available = 11 GiB`; `cap = min(4g,
available − 8g) = 3 GiB`, floor 2 GiB met. The compile/run was one command,
inside `openssl-rs-court`, `CARGO_BUILD_JOBS=4`, `CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_INCREMENTAL=0`; peak is a few hundred MiB of `cc`/link.

## 1. What the mechanism actually is

- `foreign_symbol(sym, name, local)` (`src/runtime/dso_shared.rs:498-505`) calls
  `LazySymbol::resolve` → `dlsym(RTLD_DEFAULT, name)` and returns the answer
  unless it is null **or equals `local`**. There is no other check: no
  `dladdr`, no SONAME/build-id, no symbol version, no object-type or layout
  witness, no provenance of the resolved call target.
- The result is cached forever in `AtomicPtr` (`LazySymbol`, lines 96-142). The
  `RESOLVING` state guards concurrent/re-entrant *lookups of the same symbol*
  only; it is not a call-level re-entrancy guard.
- Callers `transmute` the answer to an assumed C signature
  (`ErrGetStateFn`, `MallocFn`, `LibCtxGet0GlobalDefaultFn`, …) and/or pass it
  a context object whose fields are then read.
- The one place a **foreign object's field is read directly** is `ctx_lock`
  (`src/context/mod.rs:1648-1651`): `(*ctx).lock`. Every other foreign field
  read is routed through the foreign DSO's own exported accessor
  (`shared_lib_ctx_get_data`, `…_get/set_conf_diagnostics`). `ctx_lock` is
  `ctx_lock` is
  reached from `ossl_prop_defn_get`/`set` (`property/defn_cache.rs:254,318`),
  which are called from `ossl_method_store_add` (`property/store.rs:713`) in the
  EVP-fetch path. A NULL context resolves to `process_default()`
  (`get_default_context` → `process_default`, `src/context/mod.rs:1063-1069`,
  `424-431`), which is the foreign shared object whenever the bridge is active.
  Reaching the raw lock load additionally requires the property-defn slot (index
  2) to be non-NULL: both callers return early when the slot is NULL, before any
  lock is taken. The path is therefore *call-graph-reachable*, but whether it
  executes depends on the foreign slot being populated; it was not observed at
  run time in this unit.

## 2. The authority, from its source (not intuition)

- `struct ossl_lib_ctx_st` (`crypto/context.c:23-56`) has `CRYPTO_RWLOCK *lock`
  **first**, then `OSSL_EX_DATA_GLOBAL global`, then a different field order and
  more fields than the crate's `OsslLibCtx`. So the crate's `#[repr(C)]` layout
  is **not** the authority's full layout.
- `CRYPTO_malloc` (`crypto/mem.c:189-199`) guards with
  `if (malloc_impl != CRYPTO_malloc)` and otherwise calls libc `malloc`
  directly. `CRYPTO_set_mem_functions` (`mem.c:61-74`) is what moves the
  default table. The authority does **not** re-look-up its own exported symbol
  on each allocation.

## 3. Per-condition adjudication

| # | condition | verdict | deciding evidence |
|---|---|---|---|
| 1 | symbol interposition: no incompatible owner silently admitted | **NOT_ESTABLISHED** | `foreign_symbol` checks only `p != local`. The forwarding-shim experiment shows the interposer is *not* forwarded to in this build (`recursed=0`), because `local` (the DSO's own symbol reference) is itself interposed, so `p == local` and the local body runs — an accidental outcome, not a check. A direct-address materialisation of `local` would instead admit the interposer. No owner/type check exists for the object-returning libctx getters at all. |
| 2 | different library versions: foreign layout compatibility established | **ESTABLISHED_SCOPED** (narrow) | Only `lock` is read directly, and `lock` is the first member of both: crate `OsslLibCtx` (`src/context/mod.rs:225`) and authority `ossl_lib_ctx_st` (`crypto/context.c:24`) → offset 0 both. Full layouts are **not** identical: measured `comp_methods` offset **144** (candidate) vs **304** (authority). Scope: `offset_of(lock)==0` for the same-crate sibling and the 3.6.4 authority. Runtime skew **detection** is absent (see §4). |
| 3 | dynamic loading: function/object lifetimes valid | **NOT_ESTABLISHED** | Resolved function pointers are cached forever; `shared_default_lib_ctx` returns a pointer into the provider DSO's static; no `dlopen` ref is held, candidate `libssl.so.3` has no `DF_1_NODELETE` (authority does). Existing `LIBSSL-EMBEDDED-COPY.md` §2 records that a genuine unload was **not reached** (glibc retained both DSOs) and calls the stale-pointer hazard hypothetical. |
| 4 | custom allocators: allocation provenance conserved | **ESTABLISHED_SCOPED** | All four funnels (`malloc_request`, `realloc_request`, `dealloc`, `clear_realloc_request`) route to the process-global `CRYPTO_*`, so both DSOs use one table; measured in `LIBSSL-EMBEDDED-COPY.md` §2 (`foreign frees 36 → 0`; hook sees libssl allocations). Scope: a self-consistent `CRYPTO_malloc`/`CRYPTO_free` pair, which is what `CRYPTO_set_mem_functions` installs and what the authority already requires. |
| 5 | reentrant initialisation: no recursion / inconsistent ownership | **ESTABLISHED_SCOPED** (with a recorded residual) | The `RESOLVING` guard prevents re-entrant `dlsym` resolution from recursing (a re-entrant caller falls back to the local body). The forwarding-allocator-shim experiment measured no call-level recursion (`calls=1 recursed=0`) in either DSO. **Scope excludes** the combination {`local` materialised directly, forwarding shim}: the candidate re-`dlsym`s on every allocation, so that combination would recurse (the authority's `malloc_impl != CRYPTO_malloc` guard would not). Not observed; recorded as a `NOT_ESTABLISHED` residual in §5. |
| 6 | concurrent cleanup: no stale foreign context access | **ESTABLISHED_SCOPED** | `shared_default()` re-invokes the accessor on every call (the ctx pointer is not cached), and the foreign default is a process static (authority `static OSSL_LIB_CTX default_context_int`; crate `SyncCtx` static), so `OPENSSL_cleanup` nulls slots but does not free the object. The init/`stopped` state is shared and measured (`init_ssl` 1 → 0 after `OPENSSL_cleanup`). Scope: the authority's own contract that `OPENSSL_cleanup` is not concurrent with library use; an actual cleanup-vs-use race was **`NOT_RUN`** (see §5). |

**Verdict legend:** `ESTABLISHED` = property proven for the stated scope;
`ESTABLISHED_SCOPED` = proven only within the named scope; `NOT_ESTABLISHED` =
no proof; `DEFECT` = a safe interface can cause UB. No `DEFECT` was confirmed.

## 4. The two questions, answered from the code and the measurement

### Q1. A third party interposes `CRYPTO_malloc` (preload shim, or a different OpenSSL). What happens?

**Neither "the interposer wins" nor a proven safe admission: the identity check
compares against an address that is itself interposable.**

- In source, `foreign_symbol` has no provenance check, so if `dlsym` returned
  the shim and `local` were the true local address, the shim would be returned
  and the funnel would call it.
- The measurement (`bridge-probe-output.txt`) shows the opposite in this
  **build**: with a forwarding shim that is legal for the authority,
  `BRIDGE_SHIM calls=1 frees=1 recursed=0` for both the candidate and the
  authority. The candidate did not forward into the shim a second time, which
  means `p == local` at the identity check — i.e. the DSO's own reference to
  `CRYPTO_malloc` resolved to the interposer, so the bridge classified "the
  interposer" as "my own definition" and ran the local body.
- That is a **compatibility** divergence (the interposer's wrapper does not
  observe the library's internal allocations), not a layout-incompatible
  owner, and it is **not a guarantee**: the outcome depends on whether the
  linker materialises `local` through the preemptible symbol or as a direct
  local address. A build/relocation that materialises it directly would admit
  the shim; a forwarding shim would then re-enter, because the candidate
  re-`dlsym`s on every allocation while the authority guards with
  `malloc_impl != CRYPTO_malloc`.
- For **object-returning** getters the same absence of a check is sharper: an
  interposed `OSSL_LIB_CTX_get0_global_default` that returns a non-`ossl_lib_ctx_st`
  is a genuinely layout-incompatible owner, and `ctx_lock` would load offset 0
  as a `*mut CryptoRwlock` and take it. The allocation-symbol case is
  layout-inert (a function pointer carries no object layout); the libctx case is
  not.

Show: `src/runtime/dso_shared.rs:498-505` (only `p == local`),
`src/context/mod.rs:1648-1651` (`ctx_lock`), and the measured shim row.

### Q2. What establishes that the foreign `OSSL_LIB_CTX` has `lock` at the same offset?

**Nothing at runtime; and the record's "this exact `#[repr(C)]` layout" claim is
too strong.**

- What is actually needed is only `offset_of!(OsslLibCtx, lock) == offsetof(struct
  ossl_lib_ctx_st, lock)`. Both are **0**: the crate field is first
  (`src/context/mod.rs:225`) and the authority field is first
  (`crypto/context.c:24`). Every other foreign field is accessed through the
  foreign DSO's own accessor (`shared_lib_ctx_get_data`, etc.), so its offset is
  irrelevant to this DSO.
- The full layouts are **not** identical. Measured `comp_methods` offset:
  candidate **144** (0x90), authority **304** (0x130) — the authority has
  `OSSL_EX_DATA_GLOBAL global` second and a different field order. Therefore the
  doc comment "a `struct ossl_lib_ctx_st` with this exact `#[repr(C)]` layout"
  (`src/context/mod.rs:1643`) is false as written and should be narrowed to the
  offset-0 invariant.
- **Future version skew is assumed, not detected.** "Both DSOs link the same
  crate archive" is a build-time premise with no runtime witness. Detection
  would need, at minimum: (a) a compile-time
  `const _: () = assert!(offset_of!(OsslLibCtx, lock) == 0);`; (b) a provenance
  check on the resolved symbol — `dladdr` the resolved
  `OSSL_LIB_CTX_get0_global_default` and require the module to be the intended
  `libcrypto.so.3` (matching SONAME/build-id, or equal to the address obtained
  by `dlopen`ing the sibling by path), poisoning the bridge on mismatch. A
  layout canary via `OSSL_LIB_CTX_get_data(ctx, 21)` is available but is
  per-provider (144 vs 304), not universal, so it detects skew only against a
  recorded expected value for the intended counterpart.

## 5. Obligations

- **Discharged:** none by this unit (this is a read-only adjudication).
- **Retained:** the `GAP-curl.md` `SAFE_COMPATIBLE` blockers; the bridge is a
  *relocation* of the duplication, not its elimination; the state families
  named in `LIBSSL-EMBEDDED-COPY.md` §5 remain duplicated.
- **Newly introduced (recorded, not smoothed):**
  1. **Provenance (`NOT_ESTABLISHED`, condition 1):** no check ties the resolved
     symbol to an intended artifact; an interposed object-returning getter can
     admit a layout-incompatible owner.
  2. **Skew detection (`NOT_ESTABLISHED` within condition 2):** no runtime
     build-id / SONAME / layout witness; the offset-0 invariant is a build
     premise.
  3. **Unload lifetime (`NOT_ESTABLISHED`, condition 3):** cached raw function
     pointers and a foreign-static pointer survive a `dlclose`; not reached in
     the existing probe, so not disproven either.
  4. **Interposition recursion (residual of condition 5):** not observed in this
     build, but the candidate's per-call `dlsym` would recurse under a
     forwarding shim if `local` were materialised directly.
  5. **Concurrent-cleanup race (`NOT_RUN`, condition 6):** the property rests on
     the authority's non-concurrent-cleanup contract; no race was run.
- **Hidden: 0.** Every residual above is named here and in the per-condition
  table; none is reclassified as a pass.

## 6. No STOP

No confirmed memory-safety defect was found: the two `NOT_ESTABLISHED`
conditions are the absence of a proof, not an observed unsafe execution, and the
one false statement (full layout identity) is narrower than the code's actual
requirement (`lock` at offset 0), which holds. This unit therefore does not
trigger the bridge-defect STOP; it records the obligations for a dedicated
architecture decision (the correct fix remains importing crypto from
`libcrypto.so.3` instead of whole-archiving it into both DSOs).

## 7. Reproduction

```text
export OPENSSL_RS_SUBAGENT=1
# cap = min(4g, available-8g), floor 2g; one command at a time
docker exec -w /work -e OPENSSL_RS_SUBAGENT=1 \
  -e CARGO_BUILD_JOBS=4 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_INCREMENTAL=0 \
  openssl-rs-court sh evidence/safe-compatible/tools/run_bridge_probes.sh
```

Expect: `comp_methods_offset=144` (candidate) and `=304` (authority);
`BRIDGE_SHIM calls=1 frees=1 recursed=0` for both. The layout delta is the
evidence that the full `#[repr(C)]` layouts differ; the shim row is the evidence
that the interposer was not forwarded to in this build.

## 8. What this does and does not establish

**Establishes:** the bridge has no provenance check beyond `p != local`; only
`lock` at offset 0 is read through a foreign layout; the full layouts differ by
measurement (144 vs 304); the shipped allocator/state routing conserves
provenance for a self-consistent table; a forwarding allocator shim did not
cause recursion in this build.

**Does not establish:** that any interposed or skew-versioned provider is
refused; that a `dlclose` of the provider is safe; that a forwarding shim cannot
recurse under a different `local` materialisation; that a concurrent
`OPENSSL_cleanup` is race-free; any memory-safety discharge.
