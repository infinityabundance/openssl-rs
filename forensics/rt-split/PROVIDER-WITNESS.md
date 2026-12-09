# PROVIDER-WITNESS — is the provider registry one object or two across the shipped DSOs?

**Question.** `BINARY-STATE-INVENTORY.md` records the provider registry objects
(`REGISTRY_LOCK`, `REGISTRY_ONCE`, `PREDEFINED_PROVIDERS`, `EXPORTED_CIPHERS_INIT`)
emitted in **both** `libcrypto.so.3` and `libssl.so.3`. The provider store itself
lives inside the default `OSSL_LIB_CTX` (slot 1). The RNG witness showed that the
default libctx is shared through `dso_shared`. So: if an application loads a
provider through **libcrypto**, does a fetch or provider lookup entered through
**libssl**'s LOCAL copy see it, or does each DSO own a separate store?

**Answer.** The provider **store is one object**: `shared`. The pointer returned by
the LOCAL `get_provider_store` accessor is identical through both copies, for both
the default libctx and `NULL`; `OSSL_PROVIDER_load(NULL, "legacy")` through
libcrypto makes libssl's LOCAL `OSSL_PROVIDER_available("legacy")` return 1, and a
second load through libssl's LOCAL copy returns the **same** `OSSL_PROVIDER*`.
Unloading through libcrypto makes both copies report 0, and a load through libssl's
LOCAL copy alone makes libcrypto report 1. The mechanism is the same
`dso_shared` default-libctx bridge used for the shared primary DRBG and the
post-fix OBJ path: `get_provider_store` calls `lib_ctx_get_data(ctx, 1)`, which
forwards through `OSSL_LIB_CTX_get_data` and
`dso_shared::resolve_shared_symbol("OSSL_LIB_CTX_get_data")`.

## 1. Artefacts (used as-is, no rebuild)

This is the **current** pair in the checkout — the same pair the RNG and OBJ
after-state witnesses use. Offsets below are bound to these digests and must be
re-read for any other pair.

| file | SHA-256 | SONAME | NEEDED |
|---|---|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `9d0a1a6c970bf5d5d0e4fbdaabce77a008ad40c440661aca5c80ed1836860dc6` | `libcrypto.so.3` | `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |
| `artifacts/phase2/install/lib/libssl.so.3` | `6a307d42e55d387682e9209c9f4a1f9bdfa61e20f5d4ffa9a654299b7eae2921` | `libssl.so.3` | **`libcrypto.so.3`**, `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |
| `artifacts/phase2/install/lib/ossl-modules/legacy.so` | present, loaded by the run | — | provider module |

`libssl.so.3` does **not export** the `OSSL_PROVIDER_*` family. `readelf -sW`
shows `OSSL_PROVIDER_available`, `_load`, `_unload`, `_get0_name`, `_do_all`,
`_add_builtin`, `_set_default_search_path`, `_self_test` all `LOCAL` in libssl
and `GLOBAL` in libcrypto. `dlsym(libssl_handle, ...)` therefore falls through the
NEEDED edge and returns libcrypto's address (observed: identical pointers).
libssl's LOCAL copies are reached at `dladdr(SSL_new)->dli_fbase + st_value`.

### Offsets used (bound to the digests above)

```
libcrypto (GLOBAL exports):
  OSSL_PROVIDER_available            0x3c0ea0
  OSSL_PROVIDER_load                 0x3c1700   (jmp to OSSL_PROVIDER_load_ex 0x3c1710)
  OSSL_PROVIDER_unload               0x3c1d60
  OSSL_LIB_CTX_get0_global_default   0x308c20
  OSSL_LIB_CTX_get_data              0x308d80
libcrypto (LOCAL):
  get_provider_store                 0x3cf730
libssl (LOCAL):
  OSSL_PROVIDER_available            0x379e90
  OSSL_PROVIDER_load                 0x37a6f0   (jmp to OSSL_PROVIDER_load_ex 0x37a700)
  OSSL_PROVIDER_unload               0x37ad50
  OSSL_LIB_CTX_get0_global_default   0x2c1c10
  OSSL_LIB_CTX_get_data              0x2c1d70
  get_provider_store                 0x388720
  context::lib_ctx_get_data          0x2cf000
  dso_shared::shared_default_lib_ctx 0x149870
  dso_shared::shared_lib_ctx_get_data 0x149a20
  dso_shared::resolve_shared_symbol  0x1496c0
```

`src/context/mod.rs` documents slot **1** as `provider_store`
(`OSSL_LIB_CTX_PROVIDER_STORE_INDEX`); `context_init` constructs it there.

## 2. Command (court container; no Rust build)

`free -g` before the run: **available = 35 GiB**. §24.4 cap = `min(4g, 35−8g)` =
**4g**, set explicitly as `OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g`.
One `gcc` compile + run, one heavy command at a time. It touches no Rust and no
build profile.

```
$ OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
    sh docker/openssl-rs-court.sh exec env \
    LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
    OPENSSL_MODULES=/work/artifacts/phase2/install/lib/ossl-modules \
    /bin/sh -c '/usr/bin/gcc -O0 -g -o /tmp/provw \
        /work/forensics/rt-split/provider-witness.c -ldl && /tmp/provw'
```

Court cgroup after the run: `memory.max` = `4294967296` (4 GiB), `memory.peak` =
`4294967296` (lifetime peak, **not** attributable to this tiny compile/run;
`memory.current` = `680820736` ≈ 649 MiB), `memory.events`: **`oom 0`,
`oom_kill 0`, `oom_group_kill 0`**. Host `available` before it was 35 GiB.

## 3. Observed output (verbatim, one run)

```
handle libcrypto = 0x558c3ea5b2e0
handle libssl   = 0x558c3ea5ccd0
-- objects the loader actually mapped --
LOADED: linux-vdso.so.1
LOADED: /lib/x86_64-linux-gnu/libc.so.6
LOADED: /lib64/ld-linux-x86-64.so.2
LOADED: /work/artifacts/phase2/install/lib/libcrypto.so.3
LOADED: /lib/x86_64-linux-gnu/libgcc_s.so.1
LOADED: /work/artifacts/phase2/install/lib/libssl.so.3
dlsym(libcrypto,"OSSL_PROVIDER_available") = 0x7fc0c89c0ea0
dlsym(libssl,   "OSSL_PROVIDER_available") = 0x7fc0c89c0ea0
dlsym(libcrypto,"OSSL_PROVIDER_load")      = 0x7fc0c89c1700
dlsym(libssl,   "OSSL_PROVIDER_load")      = 0x7fc0c89c1700
libcrypto base = 0x7fc0c8600000 (/work/artifacts/phase2/install/lib/libcrypto.so.3)
libssl   base = 0x7fc0c7c00000 (/work/artifacts/phase2/install/lib/libssl.so.3)
LOCAL get_provider_store: libcrypto 0x7fc0c89cf730 (st_value 0x3cf730), libssl 0x7fc0c7f88720 (st_value 0x388720)
LOCAL OSSL_PROVIDER_available libssl = 0x7fc0c7f79e90 (st_value 0x379e90)
LOCAL OSSL_PROVIDER_load      libssl = 0x7fc0c7f7a6f0 (st_value 0x37a6f0)
LOCAL OSSL_PROVIDER_unload    libssl = 0x7fc0c7f7ad50 (st_value 0x37ad50)
LOCAL OSSL_LIB_CTX_get0_global_default libssl = 0x7fc0c7ec1c10 (st_value 0x2c1c10)
-- (a) default libctx --
OSSL_LIB_CTX_get0_global_default via libcrypto    = 0x7fc0c8f09e18
OSSL_LIB_CTX_get0_global_default via libssl LOCAL = 0x7fc0c8f09e18
  default ctx EQUAL
-- (a) provider store accessor --
get_provider_store(default) via libcrypto    = 0x558c3ea5fb30
get_provider_store(default) via libssl LOCAL = 0x558c3ea5fb30
  provider store(default) EQUAL
get_provider_store(NULL) via libcrypto       = 0x558c3ea5fb30
get_provider_store(NULL) via libssl LOCAL    = 0x558c3ea5fb30
  provider store(NULL) EQUAL
-- (b) load visibility (legacy provider) --
available(legacy) via libcrypto    (before) = 0
available(legacy) via libssl LOCAL (before) = 0
load(legacy) via libcrypto = 0x558c3ea611b0
available(legacy) via libcrypto    (after load) = 1
available(legacy) via libssl LOCAL (after load) = 1
load(legacy) via libssl LOCAL = 0x558c3ea611b0 (SAME as the libcrypto handle)
available(legacy) via libcrypto    (after unload) = 0
available(legacy) via libssl LOCAL (after unload) = 0
load(legacy) via libssl LOCAL only = 0x558c3ea611b0
available(legacy) via libcrypto    (after ssl load) = 1
available(legacy) via libssl LOCAL (after ssl load) = 1
-- verdict inputs --
default_ctx_equal=1 store_equal=1 store_null_equal=1
seed_before=0/0 after_crypto_load=1/1 after_unload=0/0 after_ssl_load=1/1
second_load_same_object=1
VERDICT: shared -- one provider store across libcrypto and libssl via the dso_shared default-libctx bridge
```

| observation | libcrypto | libssl LOCAL | result |
|---|---|---|---|
| default context `OSSL_LIB_CTX_get0_global_default` | `0x7fc0c8f09e18` | `0x7fc0c8f09e18` | **equal** |
| `get_provider_store(default)` | `0x558c3ea5fb30` | `0x558c3ea5fb30` | **equal** |
| `get_provider_store(NULL)` | `0x558c3ea5fb30` | `0x558c3ea5fb30` | **equal** |
| `available("legacy")` before | `0` | `0` | agree |
| `load("legacy")` through libcrypto | `0x558c3ea611b0` | (second load) `0x558c3ea611b0` | **same object** |
| `available("legacy")` after crypto load | `1` | `1` | agree |
| `available("legacy")` after crypto unload | `0` | `0` | agree |
| `load("legacy")` through libssl LOCAL only | `1` (seen by libcrypto) | `0x558c3ea611b0` | **one store** |

The `legacy` provider was present as `ossl-modules/legacy.so` and loaded
successfully in the court; no observation is missing because of the environment.
`OSSL_PROVIDER_available` internally calls `provider_activate_fallbacks`
(libssl LOCAL `0x3a4640`) and then `ossl_provider_find` (`0x388750`); the test
uses `legacy` rather than `default` precisely so that fallback activation of the
default provider cannot confound the visibility result.

## 4. Mechanism — is there a `dso_shared` bridge for providers?

**Yes, at the store-lookup level.** The disassembly of the libssl LOCAL copies
shows every provider entry that needs the store obtaining it through
`context::lib_ctx_get_data(ctx, 1)`, and that function forwards the shared default
context through the bridge:

- `_RNvNt...provider18get_provider_store` (`0x388720`, 38 B):
  `mov $0x1,%esi; call context::lib_ctx_get_data` → slot 1. libcrypto's local copy
  (`0x3cf730`) has the identical shape.
- `OSSL_PROVIDER_available` (`0x379e90`, 341 B): `call lib_ctx_get_data` (with
  slot 1) at `0x379ea3`, then `provider_activate_fallbacks` (`0x3a4640`), then
  `ossl_provider_find` (`0x388750`).
- `OSSL_PROVIDER_load` (`0x37a6f0`) is an 8-byte jump to `OSSL_PROVIDER_load_ex`
  (`0x37a700`), which sets `esi=1` and calls `lib_ctx_get_data` at `0x37a719`.
- `context::lib_ctx_get_data` (`0x2cf000`) calls
  `dso_shared::shared_default_lib_ctx` (`0x149870`) and, when the context is the
  sibling's global default (or `NULL`), tail-jumps through GOT `0x8b1db0` to
  libssl's own `OSSL_LIB_CTX_get_data` (`0x2c1d70`).
- `OSSL_LIB_CTX_get_data` (`0x2c1d70`) calls `shared_default_lib_ctx` and, at
  `0x2c1e50`, calls `dso_shared::resolve_shared_symbol` (`0x1496c0`) with the
  `.rodata` string at `0x634e2f`:
  `objdump -s -j .rodata --start-address=0x634e2f` shows
  `OSSL_LIB_CTX_get_data\0OSSL_LIB_CTX_get0_global_default\0...`.
- `dso_shared::shared_lib_ctx_get_data` (`0x149a20`) resolves
  `OSSL_LIB_CTX_get_data` and tail-jumps to libcrypto's exported copy.

Source design: `src/runtime/dso_shared.rs` `shared_default_lib_ctx` (L631) and
`shared_lib_ctx_get_data` (L664) resolve the sibling's exported
`OSSL_LIB_CTX_get0_global_default` / `OSSL_LIB_CTX_get_data` through
`foreign_symbol` (L814), which is inert when the resolved symbol is this DSO's own
(`p == local`) or the bridge is poisoned. Slot 1 is the provider store
(`src/context/mod.rs` L55-56, field L227-234, built in `context_init`). So the
default libctx's slot 1 is one object and both DSOs' provider entry points read it.

The duplicated `REGISTRY_LOCK`, `REGISTRY_ONCE`, `PREDEFINED_PROVIDERS` and
`EXPORTED_CIPHERS_INIT` statics are module-level state inside each DSO, but they
are **not** the store: the store is the shared slot-1 object, and the observed
load/available/unload results follow it.

## 5. Verdict and consumer-visible consequence

**Verdict: `shared`** — on this pair the provider store is one object across
libcrypto and libssl, reached by both copies' provider entry points through the
`dso_shared` default-libctx bridge. There is no provider split, so no new
split-ledger item is added.

Consumer-visible consequence:

1. An application that calls `OSSL_PROVIDER_load(libctx, "legacy")` (or any other
   module) through **libcrypto** makes that provider visible to provider lookups
   and fetches that enter through **libssl** (`OSSL_PROVIDER_available`,
   `OSSL_PROVIDER_load`, and TLS algorithm fetches over the default libctx). TLS
   does not run against a second, empty registry.
2. Unloading through one DSO is likewise visible through the other, and a load
   through libssl is visible through libcrypto. Reference counting is on the one
   `OSSL_PROVIDER` object.
3. This is not a license to assume every provider-related static is shared: the
   duplicated `REGISTRY_*` / `PREDEFINED_PROVIDERS` / `EXPORTED_CIPHERS_INIT`
   statics remain separate storage, and the run did not exercise a custom
   `OSSL_LIB_CTX`, a non-default provider search path, or `LD_PRELOAD`
   interposition.

## 6. What this establishes, and what it does not

**Establishes**
- The default libctx's provider store (`get_provider_store(NULL)` and
  `get_provider_store(default)`) is the **same pointer** through libcrypto and
  libssl's LOCAL copy.
- Provider load/unload/availability is mutually visible in both directions on
  that store; a second load returns the same `OSSL_PROVIDER*`.
- The mechanism is the `dso_shared` default-libctx bridge
  (`lib_ctx_get_data(ctx, 1)` → `OSSL_LIB_CTX_get_data` →
  `resolve_shared_symbol("OSSL_LIB_CTX_get_data")`), not a duplicated store.

**Does not establish**
- Anything about a **non-default** `OSSL_LIB_CTX`: the witness only uses `NULL`,
  which maps to the process-global default. A caller-created libctx is per-pointer
  and was not tested.
- The internal identity of `REGISTRY_LOCK`/`REGISTRY_ONCE`/
  `PREDEFINED_PROVIDERS`/`EXPORTED_CIPHERS_INIT`; they may still be per-DSO. The
  store is shared, but the document does not claim those statics are.
- Behaviour under `LD_PRELOAD` allocator interposition, a custom provider search
  path, or a static/standalone build.
- Safety, timing, or cryptographic strength. This is an identity/visibility
  observation.
- Generality beyond the recorded digests: every offset above is tied to
  `9d0a1a6c…`/`6a307d42…`; a new build needs fresh `st_value`s.

## Appendix — `provider-witness.c`

The buildable program is `forensics/rt-split/provider-witness.c` (same
directory). It dlopens both DSOs, resolves libcrypto's exported provider entry
points with `dlsym`, derives libssl's LOCAL copies from
`dladdr(SSL_new)->dli_fbase + st_value`, compares `get_provider_store(default)`
and `get_provider_store(NULL)`, then loads, unloads and re-loads the `legacy`
provider through each copy and checks visibility and object identity.
