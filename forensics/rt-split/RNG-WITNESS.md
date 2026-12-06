# RNG-WITNESS — is the RNG/DRBG state one object or two across the shipped DSOs?

**Question.** `BINARY-STATE-INVENTORY.md` §3.5/§4 records 15 RNG/DRBG objects emitted
in **both** `libcrypto.so.3` and `libssl.so.3` (`RAND_INIT`, `RAND_INIT_RET`,
`RAND_ENGINE_LOCK`, `RAND_METH_LOCK`, `DEFAULT_RAND_METH`, `OSSL_RAND_METH`,
`rand::unix::SEEDED`, and the eight `provider::seeding::C_*` selection slots). Is the
randomness state the consumer actually uses one object or two at runtime?

**Answer.** It is **not one uniform class**. On the shipped pair the *process-wide*
randomness state is **shared**: the default `OSSL_LIB_CTX`, the `RAND_GLOBAL` in its
slot 5, the primary `EVP_RAND_CTX` and its seed source are the *same objects* through
both copies (`RAND_get0_primary(NULL)` returns an identical pointer through libcrypto
and through libssl's LOCAL copy, and both stay stable). But the *per-thread*
**public/private secondary DRBG contexts** are **split**: `RAND_get0_public(NULL)` and
`RAND_get0_private(NULL)` return **different** `EVP_RAND_CTX` pointers through the two
copies. The mechanism is per-DSO thread-local storage, not the libctx bridge — the
local public/private path calls libssl's **own** `CRYPTO_THREAD_get_local_ex`, whose
`master_key` pthread key is a per-DSO static.

So: **`conditional`** — `shared` for the primary DRBG/seed (conditional on the
`dso_shared` default-libctx bridge being active), `split` for the per-thread
public/private secondaries (unconditional in this build).

## 1. Artefacts (used as-is, no rebuild)

This is the **current** pair in the checkout — the same pair the OBJ after-state and
interposition-after-state witnesses use. Offsets below are bound to these digests and
must be re-read for any other pair.

| file | SHA-256 | SONAME | NEEDED |
|---|---|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `9d0a1a6c970bf5d5d0e4fbdaabce77a008ad40c440661aca5c80ed1836860dc6` | `libcrypto.so.3` | `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |
| `artifacts/phase2/install/lib/libssl.so.3` | `6a307d42e55d387682e9209c9f4a1f9bdfa61e20f5d4ffa9a654299b7eae2921` | `libssl.so.3` | **`libcrypto.so.3`**, `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |

`libssl.so.3` does **not export** the RNG entry points: `readelf -sW` shows the whole
family `LOCAL` (`RAND_get0_primary/_public/_private`, `RAND_bytes/_priv_bytes`,
`RAND_seed/_add/_status/_poll`), while `libcrypto.so.3` exports the same names
`GLOBAL`. So `dlsym(libssl_handle,"RAND_get0_primary")` falls through the NEEDED edge
and returns libcrypto's address (observed: identical pointers). libssl's *local*
copies are reached at `dladdr(SSL_new)->dli_fbase + st_value`.

### Offsets used (bound to the digests above)

```
libcrypto (GLOBAL):
  RAND_get0_primary 0x30b9c0   RAND_get0_public 0x30ba20   RAND_get0_private 0x30b9f0
  RAND_bytes        0x30b7c0   RAND_priv_bytes  0x30c1e0
  RAND_add          0x30b6f0   RAND_seed        0x30c340   RAND_status       0x30cb80
  RAND_poll         0x30c050   OSSL_LIB_CTX_get0_global_default 0x308c20
libssl (LOCAL):
  RAND_get0_primary 0x2c49b0   RAND_get0_public 0x2c4a10   RAND_get0_private 0x2c49e0
  RAND_bytes        0x2c47b0   RAND_priv_bytes  0x2c51d0
  RAND_add          0x2c46e0   RAND_seed        0x2c5330   RAND_status       0x2c5b70
  RAND_poll         0x2c5040   OSSL_LIB_CTX_get0_global_default 0x2c1c10
```

Local targets seen while disassembling the libssl copies:
`context::lib_ctx_get_data 0x2cf000`, `dso_shared::shared_default_lib_ctx 0x149870`,
`dso_shared::shared_lib_ctx_get_data 0x149a20`, `rand_lib::ossl_rand_get0_primary
0x2dab70`, `ossl_rand_get0_public 0x2daa50`, `ossl_rand_get0_private 0x2dae40`,
`threads_common::CRYPTO_THREAD_get_local_ex 0x520960`,
`CRYPTO_THREAD_set_local_ex 0x520af0`, `rand_lib::rand_new_drbg 0x2da4c0`.

## 2. Command (court container; no Rust build)

`free -g` before the run: **available = 36 GiB**. §24.4 cap = `min(4g, 36−8g)` = **4g**,
set explicitly as `OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g`. One `gcc`
compile + run, one heavy command at a time. It touches no Rust and no build profile.

```
$ OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
    sh docker/openssl-rs-court.sh exec env \
    LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
    /bin/sh -c '/usr/bin/gcc -O0 -g -o /tmp/rngw \
        /work/forensics/rt-split/rng-witness.c -ldl && /tmp/rngw'
```

Court cgroup after the run: `memory.max` = `4294967296` (4 GiB), `memory.peak` =
`4294967296` (lifetime peak, at the cap — **not** attributable to this tiny
compile/run; `memory.current` was 1.17 GiB), `memory.events`: **`oom 0`, `oom_kill 0`,
`oom_group_kill 0`**. Host `available` before it was 36 GiB.

## 3. Observed output (verbatim, one run)

```
handle libcrypto = 0x56480ccdc2e0
handle libssl   = 0x56480ccddcd0
-- objects the loader actually mapped --
LOADED: linux-vdso.so.1
LOADED: /lib/x86_64-linux-gnu/libc.so.6
LOADED: /lib64/ld-linux-x86-64.so.2
LOADED: /work/artifacts/phase2/install/lib/libcrypto.so.3
LOADED: /lib/x86_64-linux-gnu/libgcc_s.so.1
LOADED: /work/artifacts/phase2/install/lib/libssl.so.3
dlsym(libcrypto,"RAND_get0_primary") = 0x7f208110b9c0
dlsym(libssl,   "RAND_get0_primary") = 0x7f208110b9c0
dlsym(libcrypto,"RAND_get0_public")  = 0x7f208110ba20
dlsym(libssl,   "RAND_get0_public")  = 0x7f208110ba20
dlsym(libcrypto,"RAND_get0_private") = 0x7f208110b9f0
dlsym(libssl,   "RAND_get0_private") = 0x7f208110b9f0
SSL_new is in /work/artifacts/phase2/install/lib/libssl.so.3 at base 0x7f2080400000
libssl base = 0x7f2080400000
LOCAL RAND_get0_primary = 0x7f20806c49b0 (st_value 0x2c49b0)
LOCAL RAND_get0_private = 0x7f20806c49e0 (st_value 0x2c49e0)
LOCAL RAND_get0_public  = 0x7f20806c4a10 (st_value 0x2c4a10)
LOCAL RAND_status       = 0x7f20806c5b70 (st_value 0x2c5b70)
dlsym(libssl,"RAND_get0_primary") DIFFER LOCAL derived (0x7f208110b9c0 vs 0x7f20806c49b0)
-- concrete default context --
OSSL_LIB_CTX_get0_global_default via libcrypto = 0x7f2081709e18
OSSL_LIB_CTX_get0_global_default via libssl LOCAL = 0x7f2081709e18
  default ctx EQUAL
-- (a) object identity, ctx=NULL --
primary  via libcrypto = 0x56480ccf4b00
primary  via libssl LOCAL = 0x56480ccf4b00
  primary  EQUAL
public   via libcrypto = 0x56480cd22890
public   via libssl LOCAL = 0x56480cd245b0
  public   DIFFER
private  via libcrypto = 0x56480cd25d80
private  via libssl LOCAL = 0x56480cd274a0
  private  DIFFER
primary  second libcrypto = 0x56480ccf4b00 (same first)
primary  second libssl    = 0x56480ccf4b00 (same first)
public   second libcrypto = 0x56480cd22890 (same first)
public   second libssl    = 0x56480cd245b0 (same first)
private  second libcrypto = 0x56480cd25d80 (same first)
private  second libssl    = 0x56480cd274a0 (same first)
-- (b) state operation visibility --
RAND_status via libcrypto  (before) = 1
RAND_status via libssl LOCAL(before) = 1
RAND_add via libcrypto = 1
RAND_seed via libcrypto = 1
RAND_status via libcrypto  (after)  = 1
RAND_status via libssl LOCAL(after)  = 1
  status AGREE
RAND_bytes via libcrypto = 1
RAND_bytes via libssl LOCAL = 1
-- verdict inputs --
default_ctx_equal=1 primary_equal=1 public_equal=0 private_equal=0 status_agree=1
VERDICT: conditional -- primary/seed object SHARED, per-thread public/private secondary DRBGs SPLIT
```

| observation | libcrypto | libssl LOCAL | result |
|---|---|---|---|
| default context `OSSL_LIB_CTX_get0_global_default` | `0x7f2081709e18` | `0x7f2081709e18` | **equal** |
| `RAND_get0_primary(NULL)` | `0x56480ccf4b00` | `0x56480ccf4b00` | **equal** (stable both sides) |
| `RAND_get0_public(NULL)` | `0x56480cd22890` | `0x56480cd245b0` | **differ** (each stable) |
| `RAND_get0_private(NULL)` | `0x56480cd25d80` | `0x56480cd274a0` | **differ** (each stable) |
| `RAND_status()` after `RAND_add`/`RAND_seed` via libcrypto | `1` | `1` | agree |
| `RAND_bytes(...)` | `1` | `1` | both succeed |

The second reads show each pointer is **stable within its own path** and does **not**
converge cross-path: the public/private difference is two persistent objects, not a
first-call/scoping artifact. The default-context equality rules out the libctx identity
as the cause — the difference is downstream of it.

## 4. Mechanism — is there a `dso_shared` bridge for RNG?

**Yes for the primary, no for the per-thread secondaries.**

- libssl LOCAL `RAND_get0_primary` (`0x2c49b0`, 42 B) calls its own
  `context::lib_ctx_get_data(ctx, 5)` (`0x2cf000`). That function calls
  `dso_shared::shared_default_lib_ctx` (`0x149870`); when the concrete context is the
  sibling's global default, `OSSL_LIB_CTX_get_data` forwards through
  `dso_shared::shared_lib_ctx_get_data` (`0x149a20`) to libcrypto's exported accessor
  (disassembly shows the `resolve_shared_symbol` path on `OSSL_LIB_CTX_GET_DATA`).
  Slot 5 is the shared `RAND_GLOBAL`, so `dgbl->primary` (`ossl_rand_get0_primary`)
  is one object. This is the same default-libctx bridge the OBJ fix uses; the source
  design is stated in `src/runtime/dso_shared.rs` §"default library context and its
  slot registry" and `src/context/mod.rs` `OSSL_LIB_CTX_get_data`.
- libssl LOCAL `RAND_get0_public` (`ossl_rand_get0_public 0x2daa50`) and
  `RAND_get0_private` (`ossl_rand_get0_private 0x2dae40`) use the shared `dgbl` only
  to obtain the parent primary (`ossl_rand_get0_primary`). The secondary context
  itself is cached in thread-local storage through libssl's **own**
  `CRYPTO_THREAD_get_local_ex` (`0x520960`) / `set_local_ex` (`0x520af0`) — direct
  local calls, **not** routed through `dso_shared`. `threads_common.rs` implements
  that on a `static CRYPTO_THREAD_LOCAL master_key` (`MASTER_ONCE`, a per-DSO
  `pthread_key`). Two DSOs therefore keep two thread-local tables, so each lazily
  creates and caches its own secondary per thread even though the key context pointer
  and the parent primary are shared.
- None of the `dso_shared` resolvers is a `CRYPTO_THREAD_*_local_ex` or a
  public/private DRBG entry, so there is no bridge for the secondary cache. This is
  the **thread-events/threads-common** class, not an RNG-specific bridge.

## 5. Verdict and consumer-visible consequence

**Verdict: `conditional`.**

- **Shared:** the process-global default `OSSL_LIB_CTX`, the `RAND_GLOBAL` in slot 5,
  the primary `EVP_RAND_CTX` (`dgbl->primary`) and its seed source (`dgbl->seed`).
  An `RAND_add`/`RAND_seed` through libcrypto reseeds the one shared primary, and
  `RAND_status` agrees through both copies. This sharing is conditional on the
  `dso_shared` default-libctx bridge being active (sibling libcrypto present; the
  bridge itself is gated on `allocator().is_shared()` by the same code the error
  queue and OBJ use).
- **Split:** the per-thread public/private secondary `EVP_RAND_CTX` objects
  (`RAND_get0_public`/`RAND_get0_private`). This split is **unconditional in this
  build**: it is a property of per-DSO thread-local storage and does not depend on
  the libctx bridge.

Consumer-visible consequence:

1. `RAND_get0_public(NULL)` / `RAND_get0_private(NULL)` name **different objects**
   depending on whether the call enters through libcrypto's export or libssl's LOCAL
   copy. Code that caches or configures the returned `EVP_RAND_CTX` through libcrypto
   is configuring an object that libssl's `RAND_bytes`/handshake randomness path does
   **not** use: libssl lazily creates and caches its own per-thread secondary.
2. `RAND_bytes`/`RAND_priv_bytes` — and therefore the handshake randomness libssl
   draws — are produced from **two distinct per-thread DRBG states** across the two
   DSOs. Both secondaries are instantiated as children of the **one shared primary**
   (`rand_new_drbg(ctx, primary, …)`, `primary` from the shared `dgbl`), so the *seed
   provenance* is shared and the streams are not duplicate-seeded: instantiation
   draws a fresh seed from the shared, locked parent.
3. It is **not** the case that entropy added through libcrypto fails to reach handshake
   randomness at the primary level: `RAND_add`/`RAND_seed` land in the shared primary
   that both secondaries derive from. The residual split is the *per-thread secondary
   state*, which does not immediately reflect a parent reseed until it reseeds (the
   same latency as a single-DSO build).
4. Fork/duplicate-seeding: there is one shared primary and one shared seed source, so
   there is no duplicate *primary* seeding. There are, however, two independent
   per-thread secondary DRBG states once both DSOs' code paths have been used, so an
   application that reaches both has two secondary states to consider after fork. This
   witness did not exercise fork or a provider install; those remain unwitnessed.

Not witnessed by this run (still open residuals in the 15-object list): the module
statics `RAND_INIT`, `RAND_INIT_RET`, `RAND_ENGINE_LOCK`, `RAND_METH_LOCK`,
`DEFAULT_RAND_METH`, the `OSSL_RAND_METH` table, `rand::unix::SEEDED`, and the eight
`provider::seeding::C_*` slots. In particular a custom `RAND_METHOD` installed through
libcrypto's `RAND_set_rand_method` would be read by libssl's LOCAL `RAND_*` wrappers
from libssl's own `DEFAULT_RAND_METH`, which would be a second split; that is inferred
from the duplicated static, not measured here. The default path exercised above does
not go through those statics.

## 6. What this establishes, and what it does not

**Establishes**
- At runtime the **primary DRBG/seed** is one shared object across the pair (pointer
  equality, stable, same default context), reached through the `dso_shared`
  default-libctx bridge.
- The **per-thread public/private secondary DRBGs** are two objects, stable per path,
  because the secondary cache uses per-DSO thread-local storage with no `dso_shared`
  bridge.
- The RNG class is therefore **not** one verdict: emitted duplication of the 15 statics
  does not imply a duplicated primary DRBG, and the shared primary does not imply a
  shared per-thread byte source.

**Does not establish**
- Anything about the 15 module statics listed above; each needs its own witness, and a
  custom-method install is the most likely second split.
- Fork behaviour, provider nomination (`RAND_set1_random_provider`), or
  `EVP_RAND` params on the secondaries; not exercised.
- Safety, timing, or cryptographic strength. This is an identity/visibility
  observation.
- Generality beyond the recorded digests: every offset above is tied to
  `9d0a1a6c…`/`6a307d42…`; a new build needs fresh `st_value`s.

## Appendix — `rng-witness.c`

The buildable program is `forensics/rt-split/rng-witness.c` (same directory). It
dlopens both DSOs, resolves libcrypto's exported RNG entry points with `dlsym`, derives
libssl's LOCAL copies from `dladdr(SSL_new)->dli_fbase + st_value`, compares the
default-context and primary/public/private pointers, and exercises
`RAND_status`/`RAND_add`/`RAND_seed`/`RAND_bytes` through both copies.

## 7. After-state — the per-thread key bridge (2026-12-05)

Rebuilt pair: `libcrypto.so.3` `8e885cd88f9885bdab6ab1528d2ca556589033ee06c827945e126549a91586cd`,
`libssl.so.3` `1118e922ca7fad0fad155efec74f8b7913cce12683a55658539748fadafa8249`.
Fresh libssl LOCAL `st_value`s: `RAND_get0_primary 0x39ba10`, `RAND_get0_private 0x39ba40`,
`RAND_get0_public 0x39ba70`, `RAND_status 0x39ce60`, `RAND_seed 0x39c500`,
`RAND_add 0x39b6e0`, `RAND_bytes 0x39b7b0`, `OSSL_LIB_CTX_get0_global_default 0x399780`.

**Mechanism.** The secondary cache is reached through
`CRYPTO_THREAD_get_local_ex`/`set_local_ex`, which now route to libcrypto's project-internal
`openssl_rs_thread_local_get_ex`/`_set_ex` when `allocator().is_shared()`. libssl therefore
reads and writes libcrypto's `master_key` registry, and the per-thread public/private
secondaries are libcrypto's objects. The same-object guard keeps libcrypto local; standalone
and interposed builds stay local. The accessors are declared in
`forensics/tools/internal_exports.py`, not as authority symbols.

**Observed (one run, key lines).**
```
primary  via libcrypto = 0x55ab66f68f70   primary  via libssl LOCAL = 0x55ab66f68f70   EQUAL
public   via libcrypto = 0x55ab66f96d00   public   via libssl LOCAL = 0x55ab66f96d00   EQUAL
private  via libcrypto = 0x55ab66f984f0   private  via libssl LOCAL = 0x55ab66f984f0   EQUAL
default_ctx_equal=1 primary_equal=1 public_equal=1 private_equal=1 status_agree=1
VERDICT: shared -- the DRBG contexts are one object through both copies
```
All three pointers are stable on re-read, and `RAND_add`/`RAND_seed`/`RAND_status` agree.

**Verdict.** RNG/DRBG is **`shared`** for the primary, the seed source and the per-thread
public/private secondaries; `RT-RNG-DRBG-SPLIT` is `DONE`. Consumer effect: `RAND_bytes` and
`RAND_priv_bytes` through libssl's LOCAL copy now draw from the same per-thread secondary as
libcrypto's, and a thread-stop issued through either DSO clears that one object. Residuals
unchanged: the 15 module statics (`RAND_INIT`, `DEFAULT_RAND_METH`, `SEEDED`, the eight
`seeding::C_*` slots, …) are still unwitnessed, and a custom `RAND_METHOD` installed through
libcrypto remains the likely second split; fork is not exercised.
