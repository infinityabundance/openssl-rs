# INIT-THREAD-WITNESS — are the initialisation state and thread-event guard state one object or two?

**Question.** `BINARY-STATE-INVENTORY.md` §3.3/§3.4 records two remaining unwitnessed
classes: the nine initialisation flags (`runtime::init::{STOPPED, BASE_INITED,
ASYNC_INITED, OPTSDONE, STOP_HANDLERS, CONF_SETTINGS}` and
`runtime::threads_common::{MASTER_KEY, MASTER_KEY_INIT, MASTER_ONCE}`) and the five
thread-event guards (`runtime::thread_events::{GLOB_TEVENT_REG, DESTRUCTOR_VALUE,
DESTRUCTOR_SANE, INIT_THREAD_RUNONCE, TEVENT_REGISTER_RUNONCE}`), each emitted in
**both** DSOs. Is the state a consumer actually observes one object or two?

**Answer.**

- **Initialisation — `conditional`.** The *bridged* path is one state:
  `OPENSSL_init_ssl` (libssl's export) resolves libcrypto's exported
  `OPENSSL_init_crypto` through `dso_shared::resolve_shared_symbol` and calls it, so
  only libcrypto's `BASE_INITED`/`OPTSDONE`/`STOPPED` move, and after libcrypto's
  `OPENSSL_cleanup` both public inits refuse (`0`). But libssl still emits, and 33
  libssl-internal call sites reach, its **own** `OPENSSL_init_crypto` body
  (`0x3740f0`): calling it sets libssl's private `BASE_INITED`/`ASYNC_INITED`/
  `OPTSDONE` while libcrypto's stay untouched. That private state does **not** observe
  libcrypto's `STOPPED`, so after a real `OPENSSL_cleanup` the local body returns `1`
  and re-initialises libssl — a second init cycle outside the authority's terminal
  cleanup contract. The condition is whether a libssl-internal direct-init caller runs
  (`ASYNC_*`, `ASN1_STRING_TABLE_get`, `EVP_get_*byname`, property globals, engine
  table, …), and it is unconditional when no sibling resolves or the export is
  interposed.
- **Thread events — `split`.** There is **no** `dso_shared` bridge in the
  thread-event code (only `dso_shared::allocator` for allocation). Each DSO lazily
  creates its own `GLOB_TEVENT_REG`: at runtime libcrypto's register is
  `0x55b3d8133390` and libssl's is `0x55b3d8133ad0`, each with its own `skhands`/
  `lock` and `OPENSSL_sk_num` = 1, and two separate `MASTER_KEY` pthread keys
  (`2` vs `5`). Registration, deregistration and explicit thread-stop drain only the
  calling DSO's list.

## 1. Artefacts (used as-is, no rebuild)

| file | SHA-256 | relevant exported binding |
|---|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `9d0a1a6c970bf5d5d0e4fbdaabce77a008ad40c440661aca5c80ed1836860dc6` | `OPENSSL_init_crypto`, `OPENSSL_cleanup`, `ASYNC_init_thread` `GLOBAL` |
| `artifacts/phase2/install/lib/libssl.so.3` | `6a307d42e55d387682e9209c9f4a1f9bdfa61e20f5d4ffa9a654299b7eae2921` | `OPENSSL_init_ssl` `GLOBAL`; `OPENSSL_init_crypto`, `OPENSSL_cleanup`, `ASYNC_init_thread` `LOCAL` |

`nm -C --defined-only` shows `OPENSSL_init_crypto` and `OPENSSL_cleanup` as `T` in
libcrypto and `t` in libssl, and `OPENSSL_init_ssl` as `T` in libssl and `t` in
libcrypto. `dlsym(libssl, "OPENSSL_init_crypto")` therefore falls through the NEEDED
edge to libcrypto; libssl's LOCAL copy is reached at `dladdr(SSL_new)->dli_fbase +
st_value`.

### Offsets used (bound to the digests above)

```
libcrypto (GLOBAL unless noted):
  OPENSSL_init_crypto 0x3bb100   OPENSSL_cleanup 0x3ba980   ASYNC_init_thread 0x43ae10
  BASE_INITED 0x90b2fc           ASYNC_INITED 0x90b304      STOPPED 0x90b334
  OPTSDONE 0x90b338              CONF_SETTINGS 0x90b310     STOP_HANDLERS 0x90b318
  MASTER_KEY 0x90b640            MASTER_ONCE 0x90b644       MASTER_KEY_INIT 0x90b648
  GLOB_TEVENT_REG 0x90b660       DESTRUCTOR_VALUE 0x90b668   DESTRUCTOR_SANE 0x907cf8
  INIT_THREAD_RUNONCE 0x90b66c   TEVENT_REGISTER_RUNONCE 0x90b670
  GOT slot used by ASYNC_init_thread for OPENSSL_init_crypto: 0x8f9638
libssl (LOCAL unless noted):
  OPENSSL_init_crypto 0x3740f0   OPENSSL_cleanup 0x373970   ASYNC_init_thread 0x3f3e00
  BASE_INITED 0x8c42ec           ASYNC_INITED 0x8c42f4      STOPPED 0x8c4324
  OPTSDONE 0x8c4328              CONF_SETTINGS 0x8c4300     STOP_HANDLERS 0x8c4308
  MASTER_KEY 0x8c4630            MASTER_ONCE 0x8c4634       MASTER_KEY_INIT 0x8c4638
  GLOB_TEVENT_REG 0x8c4650       DESTRUCTOR_VALUE 0x8c4658   DESTRUCTOR_SANE 0x8c0ce8
  INIT_THREAD_RUNONCE 0x8c465c   TEVENT_REGISTER_RUNONCE 0x8c4660
  GOT slot used by ASYNC_init_thread for OPENSSL_init_crypto: 0x8b2710
dso_shared: openssl_init_crypto 0x1495f0, openssl_init_crypto_default 0x149ac0,
            resolve_shared_symbol 0x1496c0, allocator 0x149c80
```

## 2. Command (court container; no Rust build)

`free -g` before the run: **available = 36 GiB**. §24.4 cap = `min(4g, 36−8g)` = **4g**,
set explicitly. One `gcc` compile + run; it touches no Rust and no build profile.

```
$ OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
    sh docker/openssl-rs-court.sh exec env \
    LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
    /bin/sh -c '/usr/bin/gcc -O0 -g -o /tmp/itw \
        /work/forensics/rt-split/init-thread-witness.c -ldl && /tmp/itw'
```

Court cgroup: `memory.max = 4294967296` (4 GiB), `memory.current = 248,377,344`
(237 MiB), `memory.peak = 4294967296` (lifetime peak at the cap, not attributable to
this tiny compile/run), `memory.events`: **`oom 0`, `oom_kill 0`, `oom_group_kill 0`**.
Host `available` before it was 36 GiB. Each scenario runs in a forked child so the
process-global init/cleanup state does not bleed between observations.

## 3. Observed output (verbatim, key scenarios)

```
-- scenario: public OPENSSL_init_crypto via libcrypto export --
  before                 libcrypto: BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  after init #1          libcrypto: BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=2
  after init #1          libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  after init #2 (reinit) libcrypto: BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=2
  after init #2 (reinit) libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  return values: init#1=1 init#2=1

-- scenario: public OPENSSL_init_ssl via libssl export --
  after init_ssl         libcrypto: BASE_INITED=1 ASYNC_INITED=0 STOPPED=0 OPTSDONE=76 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=2
  after init_ssl         libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=2
  OPENSSL_init_ssl return=1

-- scenario: libssl LOCAL OPENSSL_init_crypto (0x3740f0) --
  after local init #1    libcrypto: BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  after local init #1    libssl   : BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=2
  after local init #2    libcrypto: BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  after local init #2    libssl   : BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=2
  return values: local#1=1 local#2=1

-- scenario: OPENSSL_cleanup then reuse --
  init via libcrypto export (ASYNC) = 1
  before cleanup         libcrypto: BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=2
  before cleanup         libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  after cleanup          libcrypto: BASE_INITED=0 ASYNC_INITED=0 STOPPED=1 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=2 INIT_THREAD_RUNONCE=2
  after cleanup          libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  post-cleanup: OPENSSL_init_crypto(libcrypto)=0 OPENSSL_init_ssl(libssl)=0

-- scenario: after libcrypto cleanup, libssl LOCAL init --
  after libcrypto cleanup libcrypto: BASE_INITED=0 ASYNC_INITED=0 STOPPED=1 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=2 INIT_THREAD_RUNONCE=2
  after libcrypto cleanup libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  after libssl local init libcrypto: BASE_INITED=0 ASYNC_INITED=0 STOPPED=1 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=2 INIT_THREAD_RUNONCE=2
  after libssl local init libssl   : BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=2
  libssl LOCAL OPENSSL_init_crypto after cleanup = 1

-- scenario: thread-event registration through each side --
  GOT[ASYNC->init] libcrypto=0x7fc2b35bb100 (local C_INIT=0x7fc2b35bb100) LOCAL
  GOT[ASYNC->init] libssl   =0x7fc2b2b740f0 (local S_INIT=0x7fc2b2b740f0) LOCAL
  libcrypto ASYNC_init_thread = 1
  after libcrypto async  libcrypto: BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=0x55b3d8133390 TEVENT_REG=2 INIT_THREAD_RUNONCE=2
  after libcrypto async  libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0 GLOB_TEVENT_REG=(nil) TEVENT_REG=0 INIT_THREAD_RUNONCE=0
  libcrypto tevent register=0x55b3d8133390 skhands=0x55b3d81333b0 (sk_num=1) lock=0x55b3d81333f0
  libssl   tevent register = NULL
  libssl LOCAL ASYNC_init_thread = 1
  after libssl async     libcrypto: BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=0x55b3d8133390 TEVENT_REG=2 INIT_THREAD_RUNONCE=2
  after libssl async     libssl   : BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256 GLOB_TEVENT_REG=0x55b3d8133ad0 TEVENT_REG=2 INIT_THREAD_RUNONCE=2
  libcrypto tevent register=0x55b3d8133390 skhands=0x55b3d81333b0 (sk_num=1) lock=0x55b3d81333f0
  libssl   tevent register=0x55b3d8133ad0 skhands=0x55b3d8133af0 (sk_num=1) lock=0x55b3d8133b30
  MASTER_KEY: libcrypto=2 libssl=5 ; MASTER_ONCE: libcrypto=2 libssl=2 ; MASTER_KEY_INIT: libcrypto=1 libssl=1
  DESTRUCTOR_SANE: libcrypto=0 libssl=3 ; DESTRUCTOR_VALUE: libcrypto=0 libssl=3
```

Bases for the run above: libcrypto `0x7fc2b3200000`, libssl `0x7fc2b2800000`. The
derived pointers are `cbase+st_value` / `sbase+st_value`, exactly the offsets in §1.

## 4. Mechanism — is there a `dso_shared` bridge?

**Initialisation: yes for the exported/`OPENSSL_init_ssl` path, no for the LOCAL body.**

- libssl's exported `OPENSSL_init_ssl` (`0x339680`) calls
  `dso_shared::resolve_shared_symbol` (`0x1496c0`) and then the resolved pointer
  (`call *%rax`). The source `src/runtime/dso_shared.rs:595-605` shows
  `init_crypto_impl` resolving `OPENSSL_init_crypto` and falling back to
  `crate::runtime::init::OPENSSL_init_crypto` only when the symbol is null.
  `resolve_shared_symbol` (`:262-282`) returns the sibling's own definition only when
  the `RTLD_NOLOAD` handle resolves it and it is not this DSO's object
  (`is_this_object`); absent/interposed/on-demand-unconfirmed answers are null.
  This is the same default-independent gating used for `ERR_*`, OBJ and the provider
  store. Observed consequence: after `OPENSSL_init_ssl`, libcrypto `BASE_INITED=1`,
  `OPTSDONE=76`, libssl `BASE_INITED=0`, `OPTSDONE=0`.
- libssl's LOCAL `OPENSSL_init_crypto` (`0x3740f0`, 0x3ce bytes) is a full copy of the
  local body; disassembly shows the same calls as libcrypto's `0x3bb100` (local
  `raise_site`, `add_all_legacy_methods`, `pthread_once`, …) and **no** call to any
  `dso_shared` resolver. It has no direct `call 0x3740f0` caller in libssl, but the
  GOT slot `0x8b2710` resolves at load time to `sbase+0x3740f0` (observed), and **33**
  libssl call sites use that slot — including `ASYNC_init_thread`, `ASN1_STRING_TABLE_get`,
  `EVP_get_cipherbyname_ex`, `EVP_get_digestbyname_ex`,
  `EVP_default_properties_is_fips_enabled`, `EVP_get1_default_properties`,
  `ossl_ctx_global_properties`, `eng_table::ossl_engine_table_select`, and the
  `dso_shared::openssl_init_crypto` fallback itself. Each of those writes libssl's
  private initialisation flags.
- `OPENSSL_cleanup` is `GLOBAL` only in libcrypto; libssl's LOCAL `OPENSSL_cleanup`
  (`0x373970`) has no callers. Consequently a consumer's cleanup always runs
  libcrypto's terminal `STOPPED.swap(true)` (observed: `STOPPED=1`, `BASE_INITED=0`),
  and both public init entries then return `0`. The split is not double-cleanup: it is
  that the private libssl flags remain `STOPPED=0`, so a local-init caller can start a
  second cycle (observed: local body returns `1`, `BASE_INITED=1`).

**Thread events: no bridge.** `ossl_init_thread_start` (`0x56adb0`),
`create_global_tevent_register` (`0x56b130`), `ossl_init_thread_once` (`0x56a7b0`) and
the rest of `runtime::thread_events` call only `dso_shared::allocator` (`0x149c80`) for
storage; none calls `resolve_shared_symbol` or any `dso_shared` thread-event accessor.
The two DSOs therefore each run `create_global_tevent_register` into their own
`GLOB_TEVENT_REG` and create their own `MASTER_KEY` pthread key. This is the same
threads-common/thread-events class `RNG-WITNESS.md` identified as the reason the
per-thread secondary DRBGs split; it is not RNG-specific.

## 5. Verdicts and consumer-visible consequences

### Initialisation — `conditional`

- **Shared (one state = libcrypto's):** the exported `OPENSSL_init_crypto` and the
  `OPENSSL_init_ssl`/`ERR_load_SSL_strings` bridge. Conditional on
  `resolve_shared_symbol("OPENSSL_init_crypto")` returning libcrypto's own definition
  — sibling present through the `RTLD_NOLOAD` handle, not this DSO's object, not
  interposed. Evidence: only libcrypto's `BASE_INITED`/`OPTSDONE` move; both public
  inits return `0` after cleanup; there is no refcount (a second init returns `1`
  without changing `BASE_INITED`, exactly `RUN_ONCE`).
- **Split (second state = libssl's private flags):** the LOCAL `OPENSSL_init_crypto`
  body reached by 33 libssl-internal call sites. Conditional on such a caller running;
  unconditional when the sibling cannot be resolved (standalone or an `LD_PRELOAD`
  interposer), because `init_crypto_impl` then falls back to the local body.
- **Consumer consequence:** the public single-init/single-cleanup contract is
  preserved on the bridged path. The residual is a **second init cycle**, not a double
  cleanup: after `OPENSSL_cleanup` (libcrypto `STOPPED=1`) a libssl-internal
  direct-init call returns `1` and re-initialises libssl's private state, which is then
  running outside the authority's terminal-cleanup guarantee while the shared runtime
  state (allocator, provider store, thread keys) has been torn down. Double cleanup is
  not reachable because libssl's local `OPENSSL_cleanup` is `LOCAL` and has no callers.

### Thread events — `split`

- The guard state is two objects: `GLOB_TEVENT_REG` is `0x55b3d8133390` through
  libcrypto and `0x55b3d8133ad0` through libssl, each with its own `skhands`/`lock`
  and `sk_num=1`; `MASTER_KEY` holds two distinct pthread keys (`2` vs `5`).
  Unconditional in this build; it is per-DSO storage, not a bridged object.
- **Consumer consequence:** `ossl_init_thread_start` registration,
  `ossl_init_thread_deregister`, `OPENSSL_thread_stop` and `ossl_ctx_thread_stop`
  only drain the calling DSO's register/list. A handler registered through libcrypto
  (or by libcrypto's per-thread DRBG/async/RCU state) is invisible to libssl's
  register and vice versa. Each DSO's own pthread-key destructor still drains its own
  list at thread exit, so handlers are not silently abandoned on normal exit; the
  split bites when stop/deregister is issued through the *other* DSO — e.g. an
  explicit `OPENSSL_thread_stop()` (libcrypto export) does not run libssl's
  libssl-registered handlers, and a provider freed through libcrypto does not
  deregister handlers libssl registered for it. That is precisely the residual that
  makes the per-thread secondary DRBGs split (RNG-WITNESS §4/§5).

## 6. What this establishes, and what it does not

**Establishes**
- The bridged init path is one state (libcrypto's), and after cleanup both public
  inits refuse.
- A second, private init state exists in libssl and is written by the LOCAL
  `OPENSSL_init_crypto` body via 33 internal call sites; after cleanup it returns `1`
  and re-initialises (second init cycle).
- The thread-event guard state is two registers and two pthread keys, with no
  `dso_shared` bridge; the counts observed through each side (`sk_num=1`) refer to
  different register objects.

**Does not establish**
- That any particular application reaches a direct-init libssl caller *after*
  `OPENSSL_cleanup`; the state split is measured, the path is a reachability question.
- Fork behaviour, provider-thread-stop ordering, or the 15 RNG module statics and
  direct `OBJ_new_nid` callers (separate items).
- That the init split is a memory-safety defect; it is a lifecycle/identity divergence
  from the authority's terminal-cleanup contract. No fix was attempted.
- Generality beyond the recorded digests: every offset is tied to `9d0a1a6c…`/
  `6a307d42…`; a new build needs fresh `st_value`s.

## Appendix — `init-thread-witness.c`

The buildable program is `forensics/rt-split/init-thread-witness.c` (same directory).
It dlopens both DSOs, derives each base with `dladdr`, reads the named statics at
`base+st_value` through both copies, calls the exported vs LOCAL init/cleanup/async
entry points in forked children, reads the ASYNC→init GOT slots, and (for the thread
register) follows `GLOB_TEVENT_REG -> {skhands, lock}` and calls `OPENSSL_sk_num`.

## 7. After-state — the per-thread key bridge (2026-12-05)

Rebuilt pair: `libcrypto.so.3` `8e885cd88f9885bdab6ab1528d2ca556589033ee06c827945e126549a91586cd`,
`libssl.so.3` `1118e922ca7fad0fad155efec74f8b7913cce12683a55658539748fadafa8249`.
Fresh `st_value`s used by `init-thread-witness.c`: libcrypto `OPENSSL_init_crypto 0x30ddb0`,
`OPENSSL_cleanup 0x30d680`, `ASYNC_init_thread 0x58a030`, `BASE_INITED 0x90cc84`,
`ASYNC_INITED 0x90cc8c`, `STOPPED 0x90ccbc`, `OPTSDONE 0x90ccc0`, `MASTER_KEY 0x90e178`,
`GLOB_TEVENT_REG 0x90e160`, `DESTRUCTOR_VALUE 0x90e168`, `DESTRUCTOR_SANE 0x9093d0`,
GOT slot `0x8fc610`; libssl LOCAL `OPENSSL_init_crypto 0x2c6da0`, `OPENSSL_cleanup 0x2c6670`,
`ASYNC_init_thread 0x543020`, `BASE_INITED 0x8c5c74`, `ASYNC_INITED 0x8c5c7c`,
`STOPPED 0x8c5cac`, `OPTSDONE 0x8c5cb0`, `MASTER_KEY 0x8c7168`, `GLOB_TEVENT_REG 0x8c7150`,
`DESTRUCTOR_VALUE 0x8c7158`, `DESTRUCTOR_SANE 0x8c23c0`, GOT slot `0x8b56f0`.

**Mechanism.** `threads_common::CRYPTO_THREAD_get_local_ex`/`set_local_ex` now resolve
libcrypto's project-internal `openssl_rs_thread_local_get_ex`/`_set_ex` through `dso_shared`
when `allocator().is_shared()`; libcrypto's own resolve is its own definition, so the
same-object guard keeps it local, and standalone/interposed builds stay local.
`thread_events` resolves libcrypto's `openssl_rs_thread_event_key` and
`openssl_rs_thread_event_register`, caches the register pointer in its own `GLOB_TEVENT_REG`
static, and `ossl_init_thread` returns 1 without creating a second key when shared;
`ossl_cleanup_thread` does not free a register it does not own (`GLOB_TEVENT_REG_SHARED`).
The four accessors are declared in `forensics/tools/internal_exports.py`, not as authority
symbols; ABI-SYMBOL passes with them declared.

**Observed (one run, key lines).**
```
after libcrypto async  libcrypto: GLOB_TEVENT_REG=0x56323e8ce390 ; libssl: NULL
after libssl async     libcrypto: GLOB_TEVENT_REG=0x56323e8ce390
                       libssl   : GLOB_TEVENT_REG=0x56323e8ce390 TEVENT_REG=0 INIT_THREAD_RUNONCE=0
libcrypto tevent register=0x56323e8ce390 skhands=0x56323e8ce3b0 (sk_num=1) lock=0x56323e8ce3f0
libssl   tevent register=0x56323e8ce390 skhands=0x56323e8ce3b0 (sk_num=1) lock=0x56323e8ce3f0
MASTER_KEY: libcrypto=2 libssl=0 ; MASTER_ONCE: libcrypto=2 libssl=0 ; MASTER_KEY_INIT: libcrypto=1 libssl=0
```

**Verdict.** Thread events are **`shared`**: one `GLOB_TEVENT_REG` pointer, one
`skhands`/`lock`, one per-thread key (`MASTER_KEY` is libcrypto's 2; libssl creates none).
`RT-THREAD-EVENT-SPLIT` is `DONE`. Initialisation is **unchanged** — still `conditional`
(`RT-INIT-STATE-SPLIT` stays `OPEN`); the post-cleanup LOCAL init returns 1 and writes
libssl's private flags exactly as in §3. Not established: fork behaviour, provider-thread-stop
ordering, or the RNG module statics and direct `OBJ_new_nid` callers.

## 8. After-state — the init/cleanup bridge (2026-12-05)

§7's init statement is superseded: the LOCAL init split is now bridged too.
`RT-INIT-STATE-SPLIT` is `DONE`.

Rebuilt pair: `libcrypto.so.3`
`e9cfdd1386fb486ef68b0be3af45bc8ea3182f87353cd0f588f1ac6088ab5814`,
`libssl.so.3` `ad4b2831474ec92c9e503b93a985e014a71b1013d7090532024a8667512b2762`.
Fresh `st_value`s used by `init-thread-witness.c`: libcrypto `OPENSSL_init_crypto 0x3f4370`,
`OPENSSL_cleanup 0x3f3db0`, `ASYNC_init_thread 0x16e0d0`, `BASE_INITED 0x90e0d0`,
`ASYNC_INITED 0x90e0d8`, `STOPPED 0x90e104`, `OPTSDONE 0x90e108`, `CONF_SETTINGS 0x90e0e0`,
`STOP_HANDLERS 0x90e0e8`, `MASTER_KEY 0x90e020`, `GLOB_TEVENT_REG 0x90e248`,
`DESTRUCTOR_VALUE 0x90e250`, `DESTRUCTOR_SANE 0x9061f8`, GOT slot `0x8fd620`; libssl LOCAL
`OPENSSL_init_crypto 0x3ad360`, `OPENSSL_cleanup 0x3acda0`, `ASYNC_init_thread 0x1270c0`,
`BASE_INITED 0x8c70c0`, `ASYNC_INITED 0x8c70c8`, `STOPPED 0x8c70f4`, `OPTSDONE 0x8c70f8`,
`CONF_SETTINGS 0x8c70d0`, `STOP_HANDLERS 0x8c70d8`, `MASTER_KEY 0x8c7010`,
`GLOB_TEVENT_REG 0x8c7238`, `DESTRUCTOR_VALUE 0x8c7240`, `DESTRUCTOR_SANE 0x8bf1e8`,
GOT slot `0x8b6700` (the `R_X86_64_RELATIVE` entry whose addend is `0x3ad360`, loaded by the
indirect call in libssl `ASYNC_init_thread`).

**Mechanism.** `runtime::init::OPENSSL_init_crypto` is now the exported wrapper: it forwards to
`dso_shared::openssl_init_crypto`, whose `OPENSSL_INIT_CRYPTO` lazy symbol resolves the
sibling's exported `OPENSSL_init_crypto` through `resolve_shared_symbol` (the same provenance
and same-object gate the allocator/ERR/OBJ bridges use). The old body moved to
`local_init_crypto`, which `dso_shared` runs when the resolver answers null. Thus libssl's 33
GOT-slot callers execute libcrypto's body and move libcrypto's one
`BASE_INITED`/`ASYNC_INITED`/`OPTSDONE`/`STOPPED`; in libcrypto's own copy the same-object guard
(`is_this_object`) keeps the resolver null so it runs locally, and a standalone build (no
confirmed sibling) does too. `OPENSSL_cleanup` is bridged identically through
`dso_shared::openssl_cleanup` to `local_openssl_cleanup`: any libssl-side reach of the LOCAL
cleanup runs libcrypto's single terminal cleanup, whose `BASE_INITED` gate and `STOPPED` swap
admit it exactly once, so there is no path that can release global state twice. The return
value of `OPENSSL_init_crypto` is unchanged on every path: the sibling runs the same body.

**Observed (one run, key lines).**
```
-- libssl LOCAL OPENSSL_init_crypto (0x3ad360) --
  after local init #1    libcrypto: BASE_INITED=1 ASYNC_INITED=1 STOPPED=0 OPTSDONE=256
  after local init #1    libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0
  return values: local#1=1 local#2=1

-- after libcrypto cleanup, libssl LOCAL init --
  after libcrypto cleanup libcrypto: BASE_INITED=0 ASYNC_INITED=0 STOPPED=1 OPTSDONE=256
  after libcrypto cleanup libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0
  after libssl local init libcrypto: BASE_INITED=0 ASYNC_INITED=0 STOPPED=1 OPTSDONE=256
  after libssl local init libssl   : BASE_INITED=0 ASYNC_INITED=0 STOPPED=0 OPTSDONE=0
  libssl LOCAL OPENSSL_init_crypto after cleanup = 0
```
The cleanup-then-reuse scenario is unchanged: both public inits still return 0 after
`OPENSSL_cleanup`, and the local init no longer resurrects libssl's `BASE_INITED`.

**Verdict.** Initialisation is **`shared`** on every paired path, and local only where no
sibling is confirmed (standalone / interposed), which is the intended fallback. A second init
cycle after terminal cleanup is no longer reachable through the LOCAL symbol. Not established:
fork behaviour, provider-thread-stop ordering, or the RNG module statics and direct
`OBJ_new_nid` callers.
