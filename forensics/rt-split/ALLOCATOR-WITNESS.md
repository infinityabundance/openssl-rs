# ALLOCATOR-WITNESS — are `MALLOC_FN` / `REALLOC_FN` / `FREE_FN` shared or split at runtime?

**Question.** `RUNTIME-WITNESS.md` showed the error queue is one shared object *because*
`runtime::dso_shared::err_state_ptr` resolves libcrypto's `ERR_get_state` when
`allocator().is_shared()`. The allocator triple itself was the unresolved dependency that
made the queue's sharing conditional. `BINARY-STATE-INVENTORY.md` §3.2/§4 predicts that a
pointer allocated in one DSO and freed through the other's `FREE_FN` is a cross-allocator
defect. This document tests the allocator hooks that prediction names.

**Answer.** The emitted hook **storage** is split — `libssl.so.3`'s `MALLOC_FN`,
`REALLOC_FN`, `FREE_FN` are separate objects from `libcrypto.so.3`'s and stay `NULL`
even after a custom allocator is installed through libcrypto. But the **effective**
allocator is **shared** in this build: libssl's `CRYPTO_malloc`/`CRYPTO_free` reach the
one installed table through `dso_shared::{shared_crypto_malloc,shared_crypto_free}`, and a
block allocated via either DSO can be released via the other without a mismatch.
Verdict: **`shared` (safe under this build)**, conditional on `allocator().is_shared()`.

## 1. Artefacts (used as-is, digests re-verified)

| file | SHA-256 | verified |
|---|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `605ae6c24fae1bb2f671f991cabafa847bb4a9b29bbe10768503261260e51b8c` | **matches** the `RUNTIME-WITNESS.md` pair |
| `artifacts/phase2/install/lib/libssl.so.3` | `a281a7578557a0e10f744f182e85f2a28924a59962b29ebe33086370934a0b33` | **matches** |

The pair was not rebuilt, so the `RUNTIME-WITNESS.md` `st_value` offsets remain valid and
were reused unchanged.

## 2. Offsets used (digest-bound, `readelf -sW`)

`libssl.so.3` carries the whole `openssl_rs` runtime as **LOCAL** symbols; `dlsym` on the
libssl handle falls through its `NEEDED libcrypto.so.3` and returns libcrypto's **GLOBAL**
symbol. The local copy is reached at `dladdr(SSL_new)->dli_fbase + st_value`.

```
libssl.so.3 LOCAL st_value (sha256 a281a757…):
  CRYPTO_malloc 0x3d8f10   CRYPTO_realloc 0x3d90e0   CRYPTO_free 0x3d8e30
  CRYPTO_get_mem_functions 0x3d8ea0   CRYPTO_set_mem_functions 0x3dabe0
  OPENSSL_cleanse 0x3ddaf0
  MALLOC_FN 0x8bb408   REALLOC_FN 0x8bb3f8   FREE_FN 0x8bb400
  ERR_new 0x49c9a0   ERR_set_debug 0x49de20   ERR_set_error 0x5723a0
  ERR_peek_error 0x49cb70   ERR_clear_error 0x49aee0

libcrypto.so.3 LOCAL st_value (sha256 605ae6c2…), hook objects:
  MALLOC_FN 0x902418   REALLOC_FN 0x902408   FREE_FN 0x902410
```

(The ledger's `MALLOC_FN`/`REALLOC_FN`/`FREE_FN` are the objects §3.2 of the inventory
counts; reading their 8-byte slots directly is how the two copies are compared without
going through either DSO's own `CRYPTO_get_mem_functions`.)

## 3. Command (court container; no Rust build)

`free -g` immediately before: **available = 35 GiB**, so `cap = min(4g, 35−8g) = 4g`
(§6.1 / §24.4). One command, one heavy step (`gcc` of a ~330-line C file + two runs).

```
$ OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
  sh docker/openssl-rs-court.sh exec env \
    LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
    /bin/sh -c '/usr/bin/gcc -O0 -g -o /tmp/aw \
        /work/forensics/rt-split/allocator-witness.c -ldl \
        && /tmp/aw default && /tmp/aw install'
```

Court cgroup after the run: `memory.max` = `4294967296` (4 GiB), `memory.peak` =
`4294967296` (lifetime peak, at the cap), `memory.events`: **`oom 0`, `oom_kill 0`,
`oom_group_kill 0`**. The command itself is negligible; the lifetime peak is not
attributable to it. Host `available` before and after: 35 GiB.

## 4. Observed output (verbatim)

```
== mode: default ==
libssl   base = 0x7fd402400000 (/work/artifacts/phase2/install/lib/libssl.so.3)
libcrypto base = 0x7fd402e00000 (/work/artifacts/phase2/install/lib/libcrypto.so.3)
local CRYPTO_malloc resolves to /work/artifacts/phase2/install/lib/libssl.so.3 at base 0x7fd402400000 (offset 0x3d8f10)
-- (a) entry-point pointer comparison --
dlsym(libcrypto,"CRYPTO_malloc") = 0x7fd40321ff20
dlsym(libssl,   "CRYPTO_malloc") = 0x7fd40321ff20
libssl LOCAL    CRYPTO_malloc    = 0x7fd4027d8f10  (crypto==0x7fd40321ff20 local==0x7fd40321ff20)
dlsym(libcrypto,"CRYPTO_free")   = 0x7fd40321fe40
dlsym(libssl,   "CRYPTO_free")   = 0x7fd40321fe40
libssl LOCAL    CRYPTO_free      = 0x7fd4027d8e30
dlsym(libcrypto,"OPENSSL_cleanse")= 0x7fd403224b00
dlsym(libssl,   "OPENSSL_cleanse")= 0x7fd403224b00
libssl LOCAL    OPENSSL_cleanse  = 0x7fd4027ddaf0
-- CRYPTO_get_mem_functions --
libcrypto reports malloc=0x7fd40321ff20 realloc=0x7fd4032200f0 free=0x7fd40321fe40
libssl   reports malloc=0x7fd4027d8f10 realloc=0x7fd4027d90e0 free=0x7fd4027d8e30
get_mem malloc equal=0  free equal=0
-- hook slots (MALLOC_FN/REALLOC_FN/FREE_FN) before any install --
libcrypto MALLOC_FN=(nil) REALLOC_FN=(nil) FREE_FN=(nil)
libssl   MALLOC_FN=(nil) REALLOC_FN=(nil) FREE_FN=(nil)
hook FREE_FN equal=1 (both null => both use libc default free)
-- (c) cross-free under the shipped libc defaults --
libcrypto CRYPTO_malloc(64) = 0x559679bb0350
freed that block via libssl LOCAL CRYPTO_free: ok
libssl LOCAL CRYPTO_malloc(64) = 0x559679bb0350
freed that block via libcrypto CRYPTO_free: ok
-- (b) is allocator().is_shared() true? (queue-witness inference) --
raise via libssl LOCAL ERR_new, read via libcrypto ERR_peek_error = 0x400010e1 (expect 0x400010e1)
cross-visible => libssl err_state_ptr took the shared branch => is_shared() true: 1
== end mode default ==
== mode: install ==
libssl   base = 0x7f2a28400000 (/work/artifacts/phase2/install/lib/libssl.so.3)
libcrypto base = 0x7f2a28e00000 (/work/artifacts/phase2/install/lib/libcrypto.so.3)
local CRYPTO_malloc resolves to /work/artifacts/phase2/install/lib/libssl.so.3 at base 0x7f2a28400000 (offset 0x3d8f10)
-- (a) entry-point pointer comparison --
dlsym(libcrypto,"CRYPTO_malloc") = 0x7f2a2921ff20
dlsym(libssl,   "CRYPTO_malloc") = 0x7f2a2921ff20
libssl LOCAL    CRYPTO_malloc    = 0x7f2a287d8f10  (crypto==0x7f2a2921ff20 local==0x7f2a2921ff20)
dlsym(libcrypto,"CRYPTO_free")   = 0x7f2a2921fe40
dlsym(libssl,   "CRYPTO_free")   = 0x7f2a2921fe40
libssl LOCAL    CRYPTO_free      = 0x7f2a287d8e30
dlsym(libcrypto,"OPENSSL_cleanse")= 0x7f2a29224b00
dlsym(libssl,   "OPENSSL_cleanse")= 0x7f2a29224b00
libssl LOCAL    OPENSSL_cleanse  = 0x7f2a287ddaf0
-- CRYPTO_get_mem_functions --
libcrypto reports malloc=0x7f2a2921ff20 realloc=0x7f2a292200f0 free=0x7f2a2921fe40
libssl   reports malloc=0x7f2a287d8f10 realloc=0x7f2a287d90e0 free=0x7f2a287d8e30
get_mem malloc equal=0  free equal=0
-- hook slots (MALLOC_FN/REALLOC_FN/FREE_FN) before any install --
libcrypto MALLOC_FN=(nil) REALLOC_FN=(nil) FREE_FN=(nil)
libssl   MALLOC_FN=(nil) REALLOC_FN=(nil) FREE_FN=(nil)
hook FREE_FN equal=1 (both null => both use libc default free)
-- instalment via libcrypto CRYPTO_set_mem_functions: rc=1 --
after install: libcrypto MALLOC_FN=0x55855fc47209 FREE_FN=0x55855fc4728d
after install: libssl   MALLOC_FN=(nil) FREE_FN=(nil)
storage equality MALLOC_FN=0 FREE_FN=0 (split if 0)
libcrypto FREE_FN == w_free: 1; libssl FREE_FN == w_free: 0
libssl LOCAL CRYPTO_malloc(64) = 0x558582bc07c0; wrapper malloc fired=1
libssl LOCAL CRYPTO_free     -> wrapper free fired=1
libcrypto CRYPTO_malloc(64) = 0x558582bc07c0; wrapper malloc fired=1
cross free via libssl LOCAL -> wrapper free fired=1 (1 => routed to the same table)
-- (b) is allocator().is_shared() true? (queue-witness inference) --
raise via libssl LOCAL ERR_new, read via libcrypto ERR_peek_error = 0x400010e1 (expect 0x400010e1)
cross-visible => libssl err_state_ptr took the shared branch => is_shared() true: 1
== end mode install ==
```

## 5. Mechanism (why storage is split but the allocator is not)

- **Storage is split.** `MALLOC_FN`/`REALLOC_FN`/`FREE_FN` are emitted twice (inventory
  §3.2, 4 objects / 25 B per copy). After installing a recording allocator through
  libcrypto's exported `CRYPTO_set_mem_functions`, only **libcrypto's** slots change
  (`MALLOC_FN == w_malloc`, `FREE_FN == w_free`); **libssl's** slots remain `NULL`. So the
  two DSOs do not share the hook *objects*.
- **The funnel is shared.** `runtime::mem::malloc_request`, `realloc_request` and `dealloc`
  check `dso_shared::shared_crypto_{malloc,realloc,free}(local)` before using their own
  slots (`src/runtime/mem.rs:284-294`, `:337-340`, `:520-529`). When `allocator().is_shared()`
  and the resolved sibling pointer is not this DSO's own, libssl's entry point calls
  **libcrypto's** `CRYPTO_malloc`/`CRYPTO_free`, which consult **libcrypto's** slots. The
  install-mode run is direct evidence: a block allocated through libssl's **LOCAL**
  `CRYPTO_malloc` and freed through libssl's **LOCAL** `CRYPTO_free` both fired the wrapper
  that was installed in **libcrypto** — and so did a cross-DSO alloc(libcrypto) →
  free(libssl-local).
- **`is_shared()` is true in this configuration.** Reusing the queue witness's inference,
  raising an error through libssl's **LOCAL** `ERR_new` is visible through libcrypto's
  `ERR_peek_error` (`0x400010e1`, matching `(128<<23)|4321`). `err_state_ptr` only takes the
  shared branch when `allocator().is_shared()`, so the allocator routing resolved to the
  sibling.

`CRYPTO_get_mem_functions` reports different pointers per DSO (libcrypto reports its own
GLOBAL defaults, libssl's local copy reports libssl's LOCAL defaults). That difference is
real, but it is a *defaults-identity* difference, not a live two-table allocator: neither
DSO has installed a custom function, and both defaults are the libc allocator, so the
reported "defaults" are cosmetically distinct but functionally identical.

## 6. Verdict and condition

**`shared` (safe under this build).** The predicted defect — a pointer allocated in one DSO
and freed through the other's `FREE_FN` — is **not realised** for the shipped
`605ae6c2…`/`a281a757…` pair. The hook objects are duplicated, but every effective
allocation and release in both DSOs is routed to one table (libcrypto's).

**Condition.** The sharing holds only while `allocator().is_shared()` is true, i.e.:
libcrypto.so.3 is loaded (it is, via `NEEDED`), its exported `CRYPTO_malloc`/`CRYPTO_realloc`/
`CRYPTO_free` are the `dlsym(RTLD_DEFAULT)` answers (no interposer), and no reentrant
allocation forced the monotone `LOCAL` decision. If routing resolved `LOCAL` while a
custom allocator had been installed through libcrypto, a block allocated by libcrypto
(custom table) and freed by libssl (its own `NULL` slots → libc) **would** be a
cross-allocator defect. That configuration was not observed here and is the residual risk
the conditional names; it is the same condition the error queue already carries.

## 7. What this establishes, and what it does not

**Establishes**
- The allocator hook **objects** (`MALLOC_FN`/`REALLOC_FN`/`FREE_FN`) are split storage.
- The allocator **funnel** is shared in this build: libssl's `CRYPTO_malloc`/`CRYPTO_free`
  forward to libcrypto's installed table, proven by a recording allocator installed in
  libcrypto firing on libssl-LOCAL calls.
- A cross-DSO allocate/free does not mismatch under the shipped defaults, and still routes
  to the single table with a custom allocator installed (install-mode cross free).
- `allocator().is_shared()` is **true** in this configuration (independent ERR inference).
- The inventory's cross-allocator-defect prediction is **not realised** for the allocator,
  same conclusion shape as the error queue: emitted duplication ≠ effective duplication.

**Does not establish**
- Nothing about the other duplicated classes (init/`STOPPED`, thread-event guards,
  RNG/DRBG, provider store, OBJ/NID). Each still needs its own witness; the ledger item
  stays OPEN for them.
- Nothing about the `LOCAL`-routing branch (interposed/absent sibling). That arm was not
  exercised; the conditional above is analysis of the source, not a measurement.
- Nothing about safety, timing, or cryptographic properties beyond allocator identity.
- Generality beyond the recorded digests: all libssl/libcrypto LOCAL offsets are bound to
  `a281a757…`/`605ae6c2…`; a rebuilt pair needs fresh `st_value`s.

## Appendix — `allocator-witness.c`

Buildable program: `forensics/rt-split/allocator-witness.c` (same directory). It has two
modes: `default` (shipped configuration; cross-free under libc defaults) and `install`
(a libc-delegating recording allocator installed through libcrypto **before** any
`CRYPTO_*` allocation, so routing can be observed without risk — the wrapper forwards to
libc `malloc`/`realloc`/`free`, so no path can be an invalid free even if routing were
local). All offsets are anchored to the digests above.
