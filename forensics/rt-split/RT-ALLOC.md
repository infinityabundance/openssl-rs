# RT-ALLOC — libssl still defines the allocator/init set; the import boundary is blocked

Status: **NOT IMPLEMENTED — minimal coherent change does not exist at this increment.**
No source, build-script, export or ledger-mechanism change was landed. `RT-ALLOC`
moves `OPEN → BLOCKED` with the exact blocking dependency chain below. This is a
report, not a promotion: §7 (`SAFETY_DISCHARGED`) is not claimed for anything.

> Compute routing plan (TLS 1.2 PRF, TLS 1.3 HKDF, Finished HMAC, ticket SHA-256): see [`COMPUTE-ROUTING-PLAN.md`](COMPUTE-ROUTING-PLAN.md). Not a status change; `SSL-EXECUTES-HMAC-DIGEST` stays OPEN.

**Update (step 0):** the prerequisite crypto-artifact crate build is now green.
The measured failure was **26** unresolved `crate::ssl::ssl_ciph_table`
references, not 19 (14 `E0432` + 12 `E0433`; the earlier count omitted the
path-expression class), all one mechanism. See §7. The architecture below is
otherwise unchanged, so the item stays `BLOCKED`.

Inspected against `HEAD e28077f416` and the phase-2 pair
`artifacts/phase2/libssl.so.3` / `libcrypto.so.3` (built 2026-12-03 09:36).

## 1. Current fact (mechanical, from the artifacts)

`nm --defined-only` on `artifacts/phase2/libssl.so.3` for the requested set:

| symbol | `.dynsym` | `.symtab` | undefined |
|---|---|---|---|
| `CRYPTO_malloc` | absent | `t` (local) | no |
| `CRYPTO_free` | absent | `t` | no |
| `CRYPTO_zalloc` | absent | `t` | no |
| `CRYPTO_realloc` | absent | `t` | no |
| `CRYPTO_set_mem_functions` | absent | `t` | no |
| `OPENSSL_cleanup` | absent | `t` | no |
| `OPENSSL_init_crypto` | absent | `t` | no |

All seven are **local definitions**, not imports. They are absent from `.dynsym`
only because `artifacts/phase2/libssl.ld:629` has `local: *;`, not because they
are absent from the object graph.

The other direction:

- `libcrypto.so.3` **exports all seven** (`nm -D --defined-only`).
- `libssl.so.3` has **0** undefined `EVP_`/`ERR_`/`CRYPTO_`/`RAND_`/`OSSL_`
  symbols in `.dynsym`.
- `DT_NEEDED libcrypto.so.3` is present but **vestigial**: `readelf -V` lists no
  `File: libcrypto.so.3` entry (the only version-requiring files are
  `ld-linux`, `libgcc_s`, `libc`). So today libssl binds **nothing** to
  libcrypto.
- `libssl.so.3` defined dynsyms: **608** (unchanged from RT-SPLIT-0/1).

## 2. How libssl is linked, and why a “narrower archive list” cannot work

`forensics/tools/build_phase2.sh:87-116` links both DSOs from the **single**
`target/release/libopenssl_rs.a`:

```
inputs   = -Wl,--whole-archive $CRATE -Wl,--no-whole-archive .../libssl.shell.o
ldflags  = -Wl,--allow-multiple-definition
depflags = -Wl,--no-as-needed -L$PWD -lcrypto -Wl,--as-needed
```

`--whole-archive` forces every CGU object into the DSO. The `-lcrypto` is
`--no-as-needed` only to create `DT_NEEDED`; nothing in libssl references it.

The seven symbols live in `cgu.00` (five allocator functions) and `cgu.15`
(two init functions) of that archive. Those objects are **not** narrow leaf
objects:

| object | defined symbols | examples also defined in it |
|---|---|---|
| `...-cgu.00.rcgu.o` | **1,709** | `CRYPTO_*`, allocator helpers |
| `...-cgu.15.rcgu.o` | **2,099** | `ASN1_*`, `BIO_*`, `CMAC_*`, `CONF_*`, … |

Rust codegen units are not module-aligned. Omitting or excluding either object
from a “narrower archive list” therefore removes hundreds of public crypto
symbols and a large set of **private, non-exported Rust items** that other
objects (and libcrypto is not able to provide) reference. A narrower archive
list cannot leave the seven undefined: the objects that define them are not
separable from the rest of the crate.

## 3. Why a source-level `ossl_rs_artifact_ssl` gate on the seven is half-wiring

The existing cfgs are *structural* and gate no runtime module today
(`src/lib.rs:82-86`; `src/ssl/mod.rs:626,637`; no
`ossl_rs_artifact_ssl` occurrence in `src/runtime/mem.rs` or `init.rs`).
Minting `#[cfg(ossl_rs_artifact_ssl)]` imports for the seven and dropping the
local definitions appears to satisfy the symbol test, but it does **not** move
the state:

- Allocator table state is crate-private: `src/runtime/mem.rs:158-160`
  (`MALLOC_FN`/`REALLOC_FN`/`FREE_FN`) and `:194` (`ALLOW_CUSTOMIZE`).
  `malloc_request`/`realloc_request`/`dealloc` consult these
  (`src/runtime/mem.rs:295,300,315,348,374,504,537`).
- The shared routing already inspects the *address* of the local definition:
  `src/runtime/dso_shared.rs:905-916` (`p == local`) and
  `:1024-1055` (`shared_crypto_malloc/realloc/free`). If the local definition is
  replaced by an import, `p == local` is true and the routing returns **NULL**,
  so the funnels fall back to the *local* table — reintroducing exactly the
  foreign-free/allocator-blind defect fixed at `df7c6387e`.
- Init/`stopped` state is likewise crate-private:
  `src/runtime/init.rs:385-397,479` (`STOPPED`, `BASE_INITED`, `OPTSDONE`,
  `ATEXIT_OK`, `IN_INIT_CONFIG_LOCAL`). `OPENSSL_cleanup` sets `STOPPED`
  (`init.rs:1113`); `src/runtime/err.rs:1121` calls `init::stopped()`
  (`init.rs:1165`). Importing `OPENSSL_cleanup` without routing that state
  leaves libssl's `STOPPED` clear, so `ERR_*` would stop refusing after cleanup
  — the second divergence `df7c6387e` fixed. `base_init` also passes
  `OPENSSL_cleanup` to `atexit` (`init.rs:700`), a type/route coupling.
- Decisively, `mem.rs` **cannot leave the SSL archive** even if the seven were
  gated out, because crypto modules that stay in libssl call the private,
  non-exported `runtime::mem::cleanse`:
  `src/rsa/ossl.rs:166`, `src/rsa/mod.rs:1689`, `src/mac/hmac.rs:43`,
  `src/mac/poly1305.rs:53`, `src/bn/mont.rs:175`, `src/ec/p256.rs:123`,
  `src/hpke/mod.rs:929`, `src/rc2.rs:21`. `libcrypto.so.3` does not export
  `cleanse`. So `mem.rs` must remain, and it is the module that defines the
  five allocator symbols.

A change that gated only the seven would make the `nm` test pass while leaving
two allocator/init states — the definition of half-wiring and a new hidden
obligation. Per AGENTS.md §7/§22 and the brief, it is not landed.

## 4. Exact minimum module set / blocking chain

The seven symbols and the state they govern are one unit. To make libssl
**import** them, the owners must move to the crypto artifact and libssl must
reach them through an exported ABI; equivalently, the SSL artifact must stop
compiling the modules below. The minimum coherent set is:

1. `src/runtime/mem.rs` — symbols + `MALLOC_FN`/`REALLOC_FN`/`FREE_FN`/
   `ALLOW_CUSTOMIZE` + every funnel. **Forced by `mem::cleanse`** (crypto
   callers above) unless those callers also move.
2. `src/runtime/init.rs` — `OPENSSL_init_crypto`, `OPENSSL_cleanup`,
   `STOPPED`/`BASE_INITED`/`OPTSDONE`/`ATEXIT_OK`/`IN_INIT_CONFIG_LOCAL`,
   `base_init`, `ossl_config_int` call sites.
3. `src/runtime/err.rs` + `src/runtime/err_state.rs` — `err.rs:1121`
   (`init::stopped()`), and cleanup's `unload_strings` (`init.rs:1158`).
4. `src/runtime/thread_events.rs`, `thread.rs`, `threads_common.rs` —
   `OPENSSL_cleanup` calls their teardown (`init.rs:1122,1145`).
5. `src/runtime/dso_shared.rs` — the existing bridge; becomes the boundary (or
   is deleted once there is one owner).

Because the residual crypto modules in the SSL artifact call `mem` privately,
the **complete** `SPLIT-SINGLE-OWNER-ARCHIVE` increment also moves the crypto
tree that `src/ssl` references directly: `crate::evp` (196 refs),
`crate::x509` (120), `crate::asn1` (24), `crate::packet` (22), `crate::ffi`
(19), `crate::params` (13), `crate::bn` (13), `crate::pem` (11), `crate::rsa`
(10), `crate::rand` (10), `crate::ml_kem` (8), `crate::mac` (7), `crate::ec`
(7), `crate::engine` (5), `crate::provider` (3), `crate::digest` (3),
`crate::context` (3), `crate::store` (2), `crate::srp` (2), `crate::dh`,
`crate::ct`, `crate::crypto_async`, plus `crate::runtime`. Examples:
`src/ssl/statem/statem_srvr.rs:4469` (`mem::CRYPTO_malloc`),
`src/ssl/statem/extensions_cust.rs:40` (`crate::x509::x_x509::X509`),
`src/ssl/statem/extensions_clnt.rs:365` (`crate::evp::pkey::EVP_PKEY_free`).

This is the long-run obligation, not a single coherent edit. It is blocked, not
open-ended: the exact next step is to build a **crypto-artifact crate**
(`--cfg ossl_rs_artifact_crypto`) that owns items 1–5 and exposes them, then
gate the SSL artifact against it. At the time of the original inspection that
crypto build failed with 19 unresolved `crate::ssl::ssl_ciph_table` imports
(RT-SPLIT-0/1 residual), so even step 0 of the split was not green. Step 0 is
now green (§7): the measured set was 26 errors and they are resolved.

## 5. What was and was not run

- Run (read-only, no heavy command): `nm`, `readelf`, `ar`/`nm` on the existing
  archive and artifacts, and source inspection.
- **NOT RUN**: build, `cargo fmt`, `clippy`, `cargo test --lib`, the
  libssl-copy probe, the curl court and the TLS-hybrid probe. No source changed,
  so the existing gate and the recorded floor (brief: 2743) are untouched and
  were not re-exercised. Claiming them would be a §3 “deferred is not pass”
  violation.
- `free -g` before the work: 29 GiB available, 6 GiB swap free. No build was
  attempted; no court was started.

## 6. Obligations

- **Eliminated:** none (nothing landed).
- **Relocated:** none.
- **Hidden introduced:** **0** (no code change).
- **Retained:** the duplicate definition of the seven in `libssl.so.3`, and the
  consumer-visible consequence that a `CRYPTO_set_mem_functions` hook installed
  through libcrypto governs libssl's allocations only through the runtime
  `dso_shared` bridge, not because there is one owner. The behavioural
  divergences themselves were fixed at `df7c6387e`; the architecture is not.

## 7. Step 0 — the crypto-artifact crate build is green (2026-12-03)

Source identity: `HEAD f19bd42572` plus this uncommitted change (the orchestrator
commits it; no commit or push was made here). Files: `src/lib.rs`,
`src/runtime/foreign.rs`, and the two ledger files + this receipt.

### 7.1 Measured failure, exactly

`RUSTFLAGS="--cfg ossl_rs_artifact_crypto" cargo check --lib` failed with **26
errors**, not the 19 previously recorded. All 26 are the one mechanism
`crate::ssl::ssl_ciph_table`; there is no second class.

- **14 `E0432` (unresolved import):** `src/apps/ciphers.rs:67`;
  `src/ssl/record/rec_layer_s3.rs:60`; `src/ssl/ssl_ciph.rs:60,61`;
  `src/ssl/ssl_conf.rs:89`; `src/ssl/ssl_lib.rs:101`;
  `src/ssl/statem/statem_clnt.rs:70,71,3246`;
  `src/ssl/statem/statem_srvr.rs:72,3732,5101`;
  `src/ssl/statem/statem_lib.rs:27`; `src/ssl/t1_lib.rs:93`.
- **12 `E0433` (path cannot find `ssl_ciph_table`):**
  `src/ssl/ssl_lib.rs:2024,2647,2728,11225,11507,11536,11636`;
  `src/ssl/ssl_sess.rs:1853,1870`; `src/ssl/statem/extensions_clnt.rs:360`;
  `src/ssl/statem/statem_srvr.rs:2263`; `src/ssl/t1_lib.rs:1176`.

The earlier “19” counted only the `E0432` imports (and one of those lists was
short); the 12 `E0433` path expressions were omitted.

### 7.2 Root fix

One owner, no duplicated data. The crypto artifact does not compile the SSL
tree, so the SSL-owned table is never referenced there:

- `src/lib.rs`: `pub mod ssl;` and `pub mod apps;` are now
  `#[cfg(not(ossl_rs_artifact_crypto))]` (the CLI is an SSL consumer, not part of
  either library artifact). The SSL artifact and the monolithic default are
  unchanged; the leaf gate in `src/ssl/mod.rs` remains as a second defence.
- `src/runtime/foreign.rs`: the only non-test, non-SSL reference to an SSL type
  — `unsafe impl FreeOnDrop for crate::ssl::ssl_lib::SslSession` — is gated to
  the same condition. No unsafe op was added; the existing `SAFETY:` contract is
  unchanged.
- The 4,862-line `src/ssl/ssl_ciph_table.rs` is **not** copied, split or edited.

Test-only references to `crate::ssl::adv_alloc` (in `cms`, `asn1`, `runtime` test
modules) are not compiled by `cargo check --lib`; the crypto+`test` configuration
is **not** claimed (see residuals).

### 7.3 Verification (all in the court; one heavy command at a time)

| command | result |
|---|---|
| `cargo check --lib` with `RUSTFLAGS="--cfg ossl_rs_artifact_crypto"` | **exit 0** (21 dead-code warnings: helpers used only by the excluded SSL/CLI modules) |
| `cargo check --lib` (default) | **exit 0** |
| `cargo check --lib` with `RUSTFLAGS="--cfg ossl_rs_artifact_ssl"` | **exit 0** |
| `cargo fmt --all -- --check` | **exit 0** |
| `cargo clippy --all-targets -- -D warnings` | **exit 0** |
| `cargo test --lib -- --test-threads=4` | **2743 passed / 0 failed / 56 ignored** (floor 2743) |
| release archive rebuilt, `libssl.so.3` relinked, `nm -D --defined-only` count | **608** (unchanged) |

Resource accounting: host `available` ≈ 29 GiB before the runs; court
`memory.max` = `memory.swap.max` = 8,589,934,592 B (8 GiB); cgroup `memory.peak`
= 5,713,010,688 B (5.32 GiB); `memory.events` `oom 0`, `oom_kill 0`;
`RLIMIT_DATA` 4 GiB. No incident.

### 7.4 Residuals

- `RT-ALLOC` remains `BLOCKED`: this proves step 0 (the crypto *crate* build),
  not the archive split. The seven symbols and their state are still local in
  `libssl.so.3`; `SPLIT-SINGLE-OWNER-ARCHIVE` is still the blocking work.
- The crypto+`test` crate configuration is not claimed and would still fail on
  test-only `crate::ssl::adv_alloc` references. No test was moved or gated; the
  default gate is unaffected.
- The crypto build emits 21 `dead_code` warnings for helpers reached only by the
  excluded SSL/CLI modules. They are warnings, not errors; no `allow` was added.
- Hidden obligations introduced: **0**; new unsafe assumptions: **0**; new
exported symbols: **0**.

## 8. The archive-split mechanism, established mechanically (2026-12-05)

So a later session does not re-derive it: the artifact split is reachable by a
`#[cfg]`-gated module list, **not** by a Cargo feature and **not** by splitting
into two crates — but the current artifact pipeline never passes the cfg, so a
source gate alone changes no produced DSO.

- One package, one `[lib]` target (`Cargo.toml:172-175`). `[features]` holds only
`ct-call-site-probe`; the artifact cfgs are declared for `unexpected_cfgs`
only. `build.rs` emits authority cfgs and never emits `ossl_rs_artifact_*`.
- The compile split is the single module list in `src/lib.rs`: the crypto-tree
modules are declared **unconditionally** (`src/lib.rs:88-262`); only `apps`
and `ssl` carry `#[cfg(not(ossl_rs_artifact_crypto))]`. The only module
already excluded from the SSL build is `runtime::err_state`
(`src/runtime/mod.rs:55-56`). `--cfg ossl_rs_artifact_ssl` builds green today
with 9 warnings — because it still compiles the crypto tree.
- `forensics/tools/build_phase2.sh:60` runs **one** `cargo build --release` with
no cfg, and both DSOs link that same `libopenssl_rs.a` with `--whole-archive`
(`:90` libssl, `:104` libcrypto). `-lcrypto` on libssl exists only to force a
`DT_NEEDED` entry (`:96`). Measured consequence: `libssl.so.3` defines 608
dynamic symbols, has **0** undefined `CRYPTO_/ERR_/EVP_/OSSL_/RAND_` symbols,
and its seven owner symbols are local `t` entries. The DSO boundary is
therefore not real.
- Cost of the honest fix, measured: gating the crypto tree out of the SSL build
is all-or-nothing. Crypto-side edges into the runtime owners are `err` 1253,
`thread` 57, `mem` 27, `init` 25, `dso_shared` 9, `thread_events` 6,
`threads_common` 2. There is no small exported cluster to move first: the
residual SSL-side references are crate-internal (`raise_with`, `err_reasons`,
`peek_*`, `OpenSslInitSettings`, `OPENSSL_INIT_*`, the `dlsym` bridge, the
test-only `adv_alloc`/`free_probe`) or carry a type dependency
(`*mut CryptoRwlock`) that keeps the module compiled.
- Therefore the next batch is not a source gate: it is `SPLIT-SINGLE-OWNER-ARCHIVE`
— compile per cfg, link libssl against the crypto archive, and move
`mem`/`init`/`err` state together (§3-§4). Anything smaller would be a
relocation of names, not a dependency reduction, and this campaign does not
count those.

## 9. The measured split, and a decision that must not be made by accident

`ARCHIVE-SPLIT-BREAKDOWN.md` measures the gate: **1,197 errors** (E0433 1080,
E0432 60, E0425 57) across **582** sites in `src/ssl` and **615** in `src/apps`,
**371 distinct paths**, with a dependency-ordered batch estimate of 5.

Re-measured at `HEAD 1eb9add17`: `ARCHIVE-SPLIT-BREAKDOWN-2.md` records **1,168 errors** (E0433 987, E0432 181, E0425 0) across **553** sites in `src/ssl` and **615** in `src/apps`; `ssl->evp` and `ssl->asn1` are now 0 and the residual relocated to the shared `crypto_abi`/`evp_leaf`/`ffi`/`err_shim`/`err_reasons` boundary.

Items actually referenced from `src/ssl/**` are classified in
`RUNTIME-CLASSIFICATION.md` (base `66d69a0dc`): **223 distinct items**, by reference
**STATELESS 317 / STATEFUL 94 / TYPE-ONLY 138 / UNRESOLVED 7**. The STATEFUL 94 are the
ones that must be externed into libcrypto; the TYPE-ONLY 138 are handles, and the
STATELESS 317 may compile into both or be satisfied by a shared const.

One tempting reading of that file is wrong. Sharing the runtime layer as a
common object linked by both DSOs would remove 438 references cheaply — and it
would **duplicate** `MALLOC_FN`, `STOPPED` and the error queue, giving each DSO
its own allocator state. That is the opposite of single-owner and would make the
allocator seam silently inconsistent across the pair.

The decision this section records: the **stateful** parts of `runtime`
(`mem`, `init`, `err`, thread-local state) must be compiled into libcrypto and
reached from libssl only through `crypto_abi` externs, resolving at load time to
the single copy in libcrypto. **Stateless** helpers (pure functions, constant
tables, types with no global state) may be compiled into both. The split table
in the breakdown does not yet distinguish the two, so batch 1 is to classify the
438 `runtime` references into stateful and stateless before repointing any of
them.

A const is not a symbol: the 52 `ASN1_TFLG_*` sites cannot be satisfied by an
extern declaration and need a shared constant definition, which is exactly the
stateless category above.

### 9.1 A third dimension the reference count hid

`RUNTIME-CLASSIFICATION.md` sorts the 223 items into stateless/stateful/type-only.
That is necessary but not sufficient, and the first routing attempt showed why.
Of the first three candidates, only `OBJ_nid2sn` could be declared: it is
`#[no_mangle] extern "C"` and binds to its definition with the same `const _`
coercion the memory and ERR blocks use. `raise_with` is `pub(crate) unsafe fn`
with the Rust ABI and no exported symbol; `zero_state_sweep` is a
`macro_rules!` macro. Neither can be a foreign declaration.

So every stateful item needs one more label:

| label | meaning | what the split can do |
|---|---|---|
| `EXPORTED-C` | `#[no_mangle] extern "C"` today | declare in `crypto_abi`, repoint |
| `CRATE-PRIVATE-FN` | Rust ABI, no symbol | promote to an exported internal C symbol (state then lives only in libcrypto), or compile into both (duplicates the state) |
| `MACRO-OR-TYPE` | macro, type, const | shared stateless definition, or a type promoted into the boundary |

Until that label exists per item, "94 stateful references" is not 94 pieces of
work of the same kind, and the batch estimate in
`ARCHIVE-SPLIT-BREAKDOWN.md` should be read as a lower bound. The next batch is
the labelling, not more repointing.

### 9.1.1 Labelling result

`RUNTIME-LABELS.md` labels every STATEFUL item. The 94 references are **24
distinct items**: `EXPORTED-C` **16 items / 51 refs**, `CRATE-PRIVATE-FN` **6 /
38**, `MACRO-OR-TYPE` **2 / 5**, `UNRESOLVED` **0**.

The `EXPORTED-C` set is therefore **not small**: it is two-thirds of the
distinct items and 51 of 94 stateful references, so the split's remaining work
is **not** dominated by promoting private functions and declaring exported ones
is likewise not the whole job. The private work that remains is concentrated in
one function, `raise_with` (32 of the 38 private references); the other five
private items carry 1–2 references each and are test hooks (`events`, `reset`)
or thin bridges (`peek_last_lib`, `peek_last_reason`, `openssl_init_crypto`).
No private item is a thin wrapper over a same-named exported symbol, so none can
be resolved by repointing alone; the test/hook items (`events`, `reset`,
`zero_state_sweep`, `free_probe`) stay compiled into both or behind `cfg(test)`.

### 9.1.2 A promoted symbol is not exported until the export map admits it

The Phase-2 distribution DSOs are linked with a GNU ld version script:
`forensics/tools/build_phase2.sh:110` passes
`-Wl,--version-script="$PWD/$lib.ld"`, and the script's final node carries
`local: *;`, which localizes every symbol not named in a `global:` block. The
map is generated by `forensics/tools/phase2_shell.py:generate_version_script`
from the authority DSO's measured exports (`artifacts/phase2/libcrypto.ld`,
`artifacts/phase2/libssl.ld`), and `build_phase2.sh:67` regenerates it on every
build.

Consequence: `#[no_mangle] pub extern "C"` gives a symbol a C ABI and a
definition, but **not** a dynamic export. `openssl_rs_err_raise_with` was
defined and declared in `crypto_abi.rs`, yet `nm` showed it local (`t`), because
no `global:` entry named it. Promoting a cross-DSO symbol therefore requires an
entry in the export mechanism; the `no_mangle` attribute alone is insufficient.

Every newly promoted cross-DSO symbol must be listed in
`forensics/tools/internal_exports.py` (`INTERNAL_EXPORTS`). The generator
appends that list to the base version node (`INTERNAL_EXPORT_NODE`; it must name
an existing authority node because ABI-VERSION compares the version-definition
names exactly). `phase2_courts.py:court_abi_symbol` treats exactly the declared
names as internal and requires them to be `FUNC/GLOBAL`; any exported symbol
that is neither an authority symbol nor declared there is still an `extra` and
still fails the court. The authority surface itself remains exact.

Landed for the split probe: `openssl_rs_err_raise_with` in libcrypto, observed
as `T openssl_rs_err_raise_with@@OPENSSL_3.0.0`; ABI-SYMBOL's distinct exported
names went 5896 → 5897 (`+1`), `nm -D --defined-only` lines 5906 → 5907. libssl
still carries its own local `t` copy today, so no libssl export is required
until the split stops compiling `runtime::err` into it. The neighbouring
`openssl_rs_err_set_error` is also **not** in the map (it is `EXPORTED-C` by
attribute, not by dynamic export) and would need the same entry when its caller
crosses the boundary.

### 9.1.3 The added export was withdrawn (2026-12-05)

`openssl_rs_err_raise_with` is **withdrawn**. It was unnecessary: the authority's
`ERR_raise` already expands to three exported calls (`ERR_new`, `ERR_set_debug`,
`ERR_set_error(lib, reason, NULL)`), and libssl raises into libcrypto's single
queue through exactly those. `raise_with` is now a stateless shim over those
three exports (it owns no queue, claims no slot of its own); it reproduces the
old private body exactly — same `ERR_new` claim/clear, the same `debug_parts` +
`install_debug` coordinates (`EMPTY_C` function name), and the same `set_error`
packed code — with only a redundant `clear_data` no-op in `ERR_set_error`
differing. Because the shim compiles into each DSO with no state, the split needs
no new exported symbol and therefore no ABI divergence: the export count returns
from 5897 to the authority's **5896**, and `internal_exports.py`, the
version-script append, and the ABI-SYMBOL court's declared-internal widening
were all removed. `phase2_courts.court_abi_symbol` is back to exact authority
symbol parity (`extra` must be empty).

## 10. Owner-census baseline (2026-12-05)

`SPLIT-OWNER-DEPS.tsv` is regenerated by `forensics/tools/split_owner_deps.py`;
its former owner set was the eight `runtime` submodules, so it could not see any
other crypto layer. The owner set now covers the non-root crypto subtrees the
SSL artifact references, and a reference is counted only as a crate-qualified
`crate::<owner>::` path (the form the archive-split `E0433` instrument counts).
Measured against `src/` at `HEAD fc29467c8`; the tool change is uncommitted in
this batch.

Total edges: **15,132**. By referring tree:

| tree | edges |
|---|---|
| `crypto` | 13,177 |
| `ssl` | 731 |
| `runtime` | 623 |
| `apps` | 601 |

`src/ssl` edges, per owner tree (731 total):

| owner | edges | owner | edges |
|---|---|---|---|
| `evp` | 196 | `mac` | 7 |
| `runtime` | 180 | `engine` | 5 |
| `x509` | 120 | `context` | 3 |
| `crypto_abi` | 69 | `digest` | 3 |
| `asn1` | 24 | `provider` | 3 |
| `packet` | 22 | `srp` | 2 |
| `ffi` | 19 | `store` | 2 |
| `bn` | 13 | `asn1_flags` | 1 |
| `params` | 13 | `crypto_async` | 1 |
| `pem` | 11 | `ct` | 1 |
| `rand` | 10 | `dh` | 1 |
| `rsa` | 10 | | |
| `ml_kem` | 8 | | |
| `ec` | 7 | | |

These ssl-side figures reproduce the reference counts already recorded in §4
(`evp` 196, `x509` 120, `asn1` 24, `packet` 22, `ffi` 19, ...), which were
measured by hand; the census now sees them.

**Comparability warning.** The new **15,132** is **not** comparable to the old
**1,677** / **1,691** and does not beat it. The census changed: eight `runtime`
submodules became the full non-root crypto subtree set, `runtime` is now
reported at subtree granularity rather than as `mem`/`err`/`init`, and only
`crate::<owner>::` paths are counted. The old count is **superseded as a
metric**, not beaten. The old `ssl` figure of **23** is likewise superseded by
**731**.

The archive-split breakdown's `asn1` 43 / `evp` 289 / `x509` 143 are compiler
`E0433` **sites** over `src/ssl`+`src/apps`, a different instrument; they are
not the census's ssl-only occurrence counts and the two must not be equated.

**Scan scope.** The census reads every source line, including `#[cfg(test)]`
modules. `test_support` (the one module that exists only under `#[cfg(test)]`)
is not an owner, but references inside test modules are still counted, so some
trees are inflated relative to a non-test build: ssl `crypto_abi` is 69 here
versus 12 `E0432`/`E0433` sites in the non-test instrument. This is a known
limitation of the source-occurrence census, not a claim about the artifact.

Status above is unchanged.

## 11. The EVP handle types are a closure, not a list (2026-12-05)

An attempt to leaf the EVP handle structs the way `asn1_leaf` leafed the wire
types failed, and the failure is instructive. Of the six handles `src/ssl` holds
by pointer (`EvpPkey`, `EvpMd`, `EvpMdCtx`, `EvpPkeyCtx`, `EvpCipher`,
`EvpCipherCtx`), **none** could move, because each has a field whose type is
another crypto type: `Engine`, `BigNum`, `EvpKeyMgmt`, `OsslProvider`, the
`MdLegacy*Fn`/`Cipher*Fn` aliases. A handle is not opaque in the C sense until
every type reachable from its fields is also outside the crypto tree.

The batch was reverted rather than kept. It moved three helpers and left the
census at 196, and the new `evp_leaf` module imported `crate::runtime::stack`
for `CryptoExData` — so it was **not a leaf**: `src/ssl` naming it would have
pulled `runtime`, and the census would have shown the dependency under a new
owner name instead of removing it. A leaf module that imports the crypto tree is
a rename, and this campaign does not count renames.

The options for the EVP layer, none of them small:

1. **Type closure.** Move the transitive set (`Engine`, `BigNum`, key-management
   traits, provider handles, the legacy fn aliases) to a truly dependency-free
   leaf. Correct, and large; it is the same exercise as the x509 chain
   `X509 -> X509Cinf -> X509Algor/X509Val/Asn1Encoding`.
2. **Erase the links.** Make the cross-links `*mut c_void`. Small and mechanical,
   and it trades type safety for partition progress — a real cost that must be
   recorded, not hidden.
3. **Leave EVP inside both artifacts.** Honest, and it means the split's gain is
   the layers already done (asn1 to zero) until a decision is made.

`X509` remains the single hardest type: `src/ssl` reads `cert_info` and
`X509VerifyParam.hosts` directly, so unlike the other handles it is not opaque to
its consumer at all.

Erasure audit: `ERASURE-AUDIT.md` — 50 erased fields, 41 `SOUND` / 9 `OBLIGATION` / **0 `DEFECT`**. Typed-restoration plan: `TYPED-RESTORATION.md`.

## 12. The goal metric: edges that cross into STATEFUL owners (2026-12-05)

A reviewer's correction, recorded here: the split exists to remove duplicated
**state** — a second error queue, DRBG, provider store or allocator — not
duplicated types or stateless code. A `#[repr(C)]` struct defined in both
libraries, or a pure function operating on its argument, behaves identically
from either side of the boundary. The occurrence census in §10 counts real
compile edges but overstates the work, because many edges land on `crypto_abi`,
`packet`, `params`, `asn1_leaf` and `asn1_flags`, whose contents hold no state.

`forensics/tools/split_owner_deps.py` now classifies every owner tree
mechanically and writes `SPLIT-OWNER-CLASS.tsv` beside the occurrence census.
Rule: resolve the owner to its Rust source; blank comments and string/char
literals; drop `#[cfg(test)]`-annotated items (a test-only `static` is not
artifact state); then look for a `static` item (including `static mut`,
immutable tables and atomics — `'static` lifetimes are excluded by a negative
look-behind), `thread_local!`, `OnceLock`, `OnceCell` or `lazy_static`. A hit
anywhere makes the tree `STATEFUL`, and the first hit is recorded as the deciding
file/line. The stripping is a rule fix, not a per-tree exception: without it,
`crypto_abi`'s comment about a "static item", `err_shim`'s "no statics" and
`asn1_leaf`'s "a static `[Asn1Template; 26]`" would each misclassify a
stateless leaf.

### 12.1 Totals

| metric | edges |
|---|---:|
| `ssl -> STATEFUL owner` (**goal metric**) | **277** |
| `ssl -> STATELESS owner` | 380 |
| `ssl -> UNRESOLVED owner` | 0 |
| `ssl` total (old occurrence metric, continuity only) | 657 |
| all-tree total (old occurrence metric, continuity only) | 15,272 |

The old occurrence total — **15,272** edges (ssl **657**) at `06c6267ad`; §10's
15,132 / 731 was measured at `fc29467c8` — remains reported for continuity but
is **not** the goal metric and was never a measure of duplicated state. The 380
stateless ssl edges are mostly `crypto_abi` (335), the exported C ABI surface: a
call through it reaches libcrypto's single state rather than defining another
copy. The per-owner shift from §10 (`evp` 196 → 0, `x509` 120 → 4,
`crypto_abi` 69 → 335) is the X509/EVP leafing that landed between those HEADs,
not a change of instrument.

**Stateless edges are not defects.** A `ssl -> STATELESS owner` edge is a type or
pure code; moving it removes no state, and leaving it crosses no state-bearing
trust boundary. Only the **277** stateful edges measure duplicated-state risk.

> Item-level classification, `COMPUTE` set and recommended batches:
> `forensics/rt-split/STATEFUL-PLAN.md`.

> Emitted-state baseline (what each DSO actually contains, from the built
> artefacts): `forensics/rt-split/BINARY-STATE-INVENTORY.md`.
>
> Runtime witness — the emitted error-queue duplication is **not** a split queue:
> `dso_shared::err_state_ptr` shares libcrypto's `ERR_get_state`, so a raise through
> either DSO is visible through the other (`forensics/rt-split/RUNTIME-WITNESS.md`).

### 12.2 Per-owner verdict table

Generated by `SPLIT-OWNER-CLASS.tsv`; `ssl edges` is the occurrence count in
`src/ssl/`. Owners with zero ssl edges are listed so every owner has a verdict.

| owner | verdict | ssl edges | deciding file:line | evidence |
|---|---|---:|---|---|
| `crypto_abi` | STATELESS | 335 | `src/crypto_abi.rs` | no state token |
| `runtime` | STATEFUL | 166 | `src/runtime/alloc.rs:39` | `thread_local!` |
| `packet` | STATELESS | 22 | `src/packet.rs` | no state token |
| `ffi` | STATEFUL | 19 | `src/ffi/mod.rs:48` | `static` |
| `bn` | STATEFUL | 13 | `src/bn/bn_srp.rs:542` | `static` |
| `params` | STATELESS | 13 | `src/params/build.rs` | no state token |
| `pem` | STATEFUL | 11 | `src/pem/pem_pkey.rs:960` | `thread_local!` |
| `rand` | STATEFUL | 10 | `src/rand/rand_lib.rs:277` | `static` |
| `rsa` | STATEFUL | 10 | `src/rsa/ameth.rs:1708` | `static` |
| `asn1_leaf` | STATELESS | 9 | `src/asn1_leaf.rs` | no state token |
| `ec` | STATEFUL | 8 | `src/ec/ameth.rs:1169` | `static` |
| `ml_kem` | STATEFUL | 8 | `src/ml_kem/mod.rs:302` | `static` |
| `mac` | STATEFUL | 7 | `src/mac/hmac.rs:59` | `static` |
| `engine` | STATEFUL | 5 | `src/engine/eng_cnf.rs:63` | `static` |
| `x509` | STATEFUL | 4 | `src/x509/by_dir.rs:935` | `static` |
| `context` | STATEFUL | 3 | `src/context/core_bio.rs:308` | `static` |
| `digest` | STATEFUL | 3 | `src/digest/md4.rs:221` | `static` |
| `provider` | STATEFUL | 3 | `src/provider/asymcipher.rs:29` | `static` |
| `srp` | STATEFUL | 2 | `src/srp/srp_lib.rs:28` | `OnceLock` |
| `store` | STATEFUL | 2 | `src/store/store_register.rs:139` | `static` |
| `asn1_flags` | STATELESS | 1 | `src/asn1_flags.rs` | no state token |
| `crypto_async` | STATEFUL | 1 | `src/async/arch/async_posix.rs:85` | `static` |
| `ct` | STATEFUL | 1 | `src/ct/ct_x509v3.rs:254` | `static` |
| `dh` | STATEFUL | 1 | `src/dh/ameth.rs:1099` | `static` |
| `asn1` | STATEFUL | 0 | `src/asn1/a_strex.rs:118` | `static` |
| `cms` | STATEFUL | 0 | `src/cms/cms_asn1.rs:896` | `static` |
| `dsa` | STATEFUL | 0 | `src/dsa/ameth.rs:934` | `static` |
| `evp` | STATEFUL | 0 | `src/evp/bio_enc.rs:319` | `static` |
| `ml_dsa` | STATEFUL | 0 | `src/ml_dsa/mod.rs:249` | `static` |
| `modes` | STATEFUL | 0 | `src/modes/gcm.rs:569` | `OnceLock` |
| `ocsp` | STATEFUL | 0 | `src/ocsp/ocsp_asn.rs:384` | `static` |
| `pkcs12` | STATEFUL | 0 | `src/pkcs12/p12_asn.rs:125` | `static` |
| `pkcs7` | STATEFUL | 0 | `src/pkcs7/pk7_asn1.rs:391` | `static` |
| `sm2` | STATEFUL | 0 | `src/sm2/crypt.rs:107` | `static` |
| `ts` | STATEFUL | 0 | `src/ts/ts_asn1.rs:159` | `static` |

Verdicts: **STATEFUL 30**, **STATELESS 5** (`crypto_abi`, `packet`, `params`,
`asn1_leaf`, `asn1_flags`), **UNRESOLVED 0**.

### 12.3 Sanity checks against known cases

| module | expected | observed | deciding file:line |
|---|---|---|---|
| `runtime::err` | STATEFUL | STATEFUL | `src/runtime/err.rs:907` (`thread_local!`) |
| `runtime::mem` | STATEFUL | STATEFUL | `src/runtime/mem.rs:158` (`static`) |
| `runtime` | STATEFUL | STATEFUL | `src/runtime/alloc.rs:39` (`thread_local!`) |
| `crypto_abi` | STATELESS | STATELESS | no state token |
| `evp_leaf` | STATELESS | STATELESS | no state token |
| `err_shim` | STATELESS | STATELESS | no state token |
| `asn1_leaf` | STATELESS | STATELESS | no state token |

The reviewer's `raise_with` example concerns `runtime::err` (the per-thread error
queue); it classifies STATEFUL, as required. All seven checks match their
expected verdicts. `--classify runtime::err,runtime::mem,crypto_abi,evp_leaf,err_shim,asn1_leaf,runtime`
reproduces them.

`SPLIT-OWNER-DEPS.tsv` is unchanged in format and still matches the derived table;
`split_owner_deps.py --check` validates both TSVs and exits 0.
