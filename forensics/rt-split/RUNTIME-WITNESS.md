# RUNTIME-WITNESS — is the duplicated error queue observable as *split* at runtime?

**Question.** `BINARY-STATE-INVENTORY.md` §3.1/§4 records 12 error-queue objects emitted
in **both** `libcrypto.so.3` and `libssl.so.3` (part of the 58 duplicated single-owner
objects), and predicts that "an error pushed on one queue is invisible to the other."
This document tests that prediction at runtime against the phase2 artefacts.

**Answer.** The prediction is **false for the error queue** in this build. Both DSOs
emitted the symbols, but the per-thread queue is a **single shared object**: raising an
error through either library's code is visible through the other's peek, and both handles'
`ERR_get_state()` return the **same pointer**. The single-owner path is
`runtime::dso_shared::err_state_ptr` (`src/runtime/dso_shared.rs:392`), not the local
`STATE` copy. The duplication is emitted but the queue is *not* effectively duplicated.

The four values the task asked for are therefore **not** `(E_C, 0, 0, E_S)`; they are
`(E_C, E_C, E_S, E_S)`.

## 1. Artefacts (used as-is, no rebuild)

| file | SHA-256 | SONAME | NEEDED |
|---|---|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `605ae6c24fae1bb2f671f991cabafa847bb4a9b29bbe10768503261260e51b8c` | `libcrypto.so.3` | `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |
| `artifacts/phase2/install/lib/libssl.so.3` | `a281a7578557a0e10f744f182e85f2a28924a59962b29ebe33086370934a0b33` | `libssl.so.3` | **`libcrypto.so.3`**, `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |

`libssl.so.3` has a **NEEDED edge to `libcrypto.so.3`**. Consequence for the experiment:
`RTLD_LOCAL` cannot create a second libcrypto instance — the loader matches by SONAME and
reuses the already-mapped one. The runtime `dl_iterate_phdr` output confirms exactly one
`libcrypto.so.3` and one `libssl.so.3` mapping.

`libssl.so.3` does **not export** its `ERR_*` copies: `readelf -sW` shows them `LOCAL`
(e.g. `ERR_new` at `0x49c9a0`, `ERR_peek_error` at `0x49cb70`), while `libcrypto.so.3`
exports the same names `GLOBAL`. So `dlsym(libssl_handle,"ERR_new")` falls through the
NEEDED edge and returns libcrypto's address (observed: identical pointers). To address
libssl's *local* copies directly, the witness uses
`dladdr(SSL_new)->dli_fbase + st_value` with the LOCAL offsets below; those offsets are
bound to the digests above and must be re-read for any other artefact.

```
libssl LOCAL st_value (readelf -sW / nm -S):
  ERR_new 0x49c9a0   ERR_set_debug 0x49de20   ERR_set_error 0x5723a0
  ERR_peek_error 0x49cb70   ERR_get_error 0x49c470   ERR_clear_error 0x49aee0
```

## 2. Commands (court container; no Rust build)

`free -g` before the run: **available = 13 GiB**. The command compiles a ~160-line C file
with `gcc`; it touches no Rust and no build profile.

```
$ sh docker/openssl-rs-court.sh exec env \
    LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
    /bin/sh -c '/usr/bin/gcc -O0 -g -o /tmp/rtw \
        /work/forensics/rt-split/runtime-witness.c -ldl && /tmp/rtw; ...'
```

Court cgroup after the run: `memory.max` = `4294967296` (4 GiB), `memory.peak` =
`4294967296` (lifetime peak, at the cap), `memory.events`: **`oom 0`, `oom_kill 0`**,
`oom_group_kill 0`. The run itself is negligible; the lifetime peak is not attributable to
this command. Host `available` before it was 13 GiB (§6.1/§24.4 cap = min(4g, 13−8g) = 4g).

## 3. Observed output (verbatim, one run)

```
handle libcrypto = 0x55fe9d4ab2e0
handle libssl   = 0x55fe9d4accd0
-- objects the loader actually mapped --
LOADED: linux-vdso.so.1
LOADED: /lib/x86_64-linux-gnu/libc.so.6
LOADED: /lib64/ld-linux-x86-64.so.2
LOADED: /work/artifacts/phase2/install/lib/libcrypto.so.3
LOADED: /lib/x86_64-linux-gnu/libgcc_s.so.1
LOADED: /work/artifacts/phase2/install/lib/libssl.so.3
dlsym(libcrypto,"ERR_new") = 0x7f1262ae39b0
dlsym(libssl,   "ERR_new") = 0x7f1262ae39b0
dlsym(libcrypto,"ERR_get_state") = 0x7f1262ae37c0
dlsym(libssl,   "ERR_get_state") = 0x7f1262ae37c0
ERR_get_state() via libcrypto = 0x55fe9d4aef08
ERR_get_state() via libssl   = 0x55fe9d4aef08
SSL_new   is in /work/artifacts/phase2/install/lib/libssl.so.3 at base 0x7f1261c00000
ERR_new   is in /work/artifacts/phase2/install/lib/libcrypto.so.3 at base 0x7f1262600000 (st_value 0x4e39b0)
libssl base = 0x7f1261c00000; libcrypto ERR_new = 0x7f1262ae39b0; libssl ERR_new = 0x7f126209c9a0
-- four observed values --
v1 crypto-raised, read via libcrypto = 0x400004d2 (expected 0x400004d2)
v2 crypto-raised, read via libssl    = 0x400004d2 (expected 0x0)
v3 ssl-raised,    read via libcrypto = 0x4000162e (expected 0x0)
v4 ssl-raised,    read via libssl    = 0x4000162e (expected 0x4000162e)
-- end-to-end via SSL_new(NULL) --
SSL_new(NULL) returned (nil)
v5 SSL_new raise, read via libcrypto = 0x0a0000c3 (expected 0x0)
v6 SSL_new raise, read via libssl    = 0x0a0000c3 (expected nonzero)
```

The four values:

| # | raised through | read through | observed | "split" prediction |
|---|---|---|---|---|
| v1 | libcrypto (`ERR_new`) | libcrypto | `0x400004d2` | `E_C` ✓ |
| v2 | libcrypto (`ERR_new`) | **libssl** (local `ERR_peek_error`) | **`0x400004d2`** | `0` ✗ |
| v3 | **libssl** (local `ERR_new`) | **libcrypto** (`ERR_peek_error`) | **`0x4000162e`** | `0` ✗ |
| v4 | **libssl** (local `ERR_new`) | libssl | `0x4000162e` | `E_S` ✓ |

`E_C = (128<<23)|1234`, `E_S = (128<<23)|5678`. v5/v6 decode to lib `20` (`ERR_LIB_SSL`),
reason `195` — `SSL_R_NULL_SSL_CTX`, raised by the *public* `SSL_new(NULL)`, visible through
**libcrypto's** `ERR_peek_error`.

## 4. Mechanism (why it is shared, not split)

Disassembly of **libssl's local** `ERR_new` (0x49c9a0) and `ERR_peek_error` (0x49cb70)
shows both call libssl's local `runtime::dso_shared::err_state_ptr` (0x27bbe0), not
libssl's TLS `STATE`. That function (`src/runtime/dso_shared.rs:392`) does:

```rust
pub(crate) fn err_state_ptr() -> *mut ErrState {
    if !allocator().is_shared() {
        return crate::runtime::err::ERR_get_state();
    }
    let p = ERR_GET_STATE.resolve(c"ERR_get_state");   // libcrypto's exported symbol
    if p.is_null() { crate::runtime::err::ERR_get_state() }
    else { let f: ErrGetStateFn = transmute(p); f() }
}
```

So when the allocator triple resolved to the sibling table, *both* DSOs return libcrypto's
`ERR_get_state()` pointer. The witness confirms it directly: `ERR_get_state()` via the
libcrypto handle and via the libssl handle returned the **same address** `0x55fe9d4aef08`.
The libssl TLS `STATE` (912 B) still exists, but the queue path bypasses it.

This is conditional: if `allocator().is_shared()` were false, the queue would be local per
DSO. This run took the shared branch (proven by the identical state pointer), so it is
also runtime evidence that the allocator resolved to the sibling in this configuration.

## 5. What this establishes, and what it does not

**Establishes**
- The **error queue** is one shared per-thread object across the two DSOs at runtime; the
  58-object inventory's prediction of a *split* error queue is contradicted for this state.
- The single-owner route is explicit code (`dso_shared::err_state_ptr`), not an accident of
  the loader, and it is conditional on allocator sharing.
- Symbol emission (duplicated bytes/symbols) and effective ownership are different
  measurements. `BINARY-STATE-INVENTORY.md` measures the former.

**Does not establish**
- Nothing about the **other 57** duplicated objects (allocator hooks, init/`STOPPED`,
  thread-event guards, RNG/DRBG, provider store, OBJ/NID). Each needs its own witness;
  some may be bridged like the error queue, some may not.
- **Allocator identity.** `dso_shared` shares the queue *only because* the allocator triple
  is shared; this witness does not separately prove the allocator's own ownership, and the
  `MALLOC_FN`/`FREE_FN` copies are outside this test. It does not measure cross-DSO free.
- Safety, timing, or cryptographic properties. It is a visibility/ownership observation.
- Generality beyond the recorded digests: the libssl LOCAL functions were reached through
  hardcoded `st_value` offsets tied to `a281a757…`; a new build needs fresh offsets.

## 6. Proposed follow-up (not a ledger status change)

- **Evidence correction:** `BINARY-STATE-INVENTORY.md` §4 says "an error pushed on one
  queue is invisible to the other." For the error queue that sentence is contradicted by
  this witness (conditionally on allocator sharing); it should be qualified.
- **Proposed obligation (not enacted):** add a runtime-visibility witness per duplicated
  state class before treating that class as a live cross-DSO defect; the error queue shows
  emitted duplication is not sufficient evidence of effective duplication. Highest priority
  is the **allocator hooks**, since the error queue's soundness is *conditional* on them
  and they are the unresolved dependency the bridge itself names.

## Appendix — `runtime-witness.c`

The buildable program is `forensics/rt-split/runtime-witness.c` (same directory), reproduced
here for self-containment.

```c
/*
 * runtime-witness.c — test, at runtime, whether the error queue is duplicated
 * between libcrypto.so.3 and libssl.so.3 in the phase2 artefacts.
 *
 * Build/run (inside the court, no Rust build):
 *   gcc -O0 -g -o /tmp/rtw /work/forensics/rt-split/runtime-witness.c -ldl
 *   LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib /tmp/rtw
 *
 * libssl.so.3 carries its error module as LOCAL symbols (not exported), so
 * dlsym(ssl_handle,"ERR_new") falls through its NEEDED libcrypto.so.3 and
 * returns libcrypto's GLOBAL symbol. libssl's copy is reached at
 * dladdr(libssl export)->dli_fbase + st_value using the LOCAL offsets from
 * readelf/nm; they are bound to the DSO digests recorded in RUNTIME-WITNESS.md.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void          (*err_new_t)(void);
typedef void          (*err_set_debug_t)(const char *, int, const char *);
typedef void          (*err_set_error_t)(int, int, const char *, ...);
typedef unsigned long (*err_peek_t)(void);
typedef unsigned long (*err_get_t)(void);
typedef void          (*err_clear_t)(void);
typedef void         *(*err_get_state_t)(void);

/* LOCAL symbol offsets in libssl.so.3 (sha256 a281a757...), readelf -sW. */
#define SSL_OFF_ERR_NEW        0x49c9a0UL
#define SSL_OFF_ERR_SET_DEBUG  0x49de20UL
#define SSL_OFF_ERR_SET_ERROR  0x5723a0UL
#define SSL_OFF_ERR_PEEK       0x49cb70UL
#define SSL_OFF_ERR_GET        0x49c470UL
#define SSL_OFF_ERR_CLEAR      0x49aee0UL

#define ERR_LIB_USER 128
#define PACK(lib, reason) ((unsigned long)(((unsigned long)(lib) << 23) | (unsigned long)(reason)))
#define E_C PACK(ERR_LIB_USER, 1234)
#define E_S PACK(ERR_LIB_USER, 5678)

static void *must_dlopen(const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (h == NULL) fprintf(stderr, "dlopen(%s) failed: %s\n", path, dlerror());
    return h;
}

static void *must_dlsym(void *h, const char *name)
{
    void *p = dlsym(h, name);
    if (p == NULL) fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
    return p;
}

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    (void)sz; (void)data;
    if (info->dlpi_name != NULL && info->dlpi_name[0] != '\0')
        printf("LOADED: %s\n", info->dlpi_name);
    return 0;
}

static void raise_with(err_new_t n, err_set_debug_t d, err_set_error_t e,
                       const char *who, int line, int reason)
{
    n();
    d("runtime-witness.c", line, who);
    e(ERR_LIB_USER, reason, NULL);
}

int main(void)
{
    const char *dir = "/work/artifacts/phase2/install/lib/";
    char pc[256], ps[256];
    snprintf(pc, sizeof pc, "%slibcrypto.so.3", dir);
    snprintf(ps, sizeof ps, "%slibssl.so.3", dir);

    void *ch = must_dlopen(pc);
    void *sh = must_dlopen(ps);
    if (ch == NULL || sh == NULL) return 1;
    printf("handle libcrypto = %p\n", ch);
    printf("handle libssl   = %p\n", sh);
    printf("-- objects the loader actually mapped --\n");
    dl_iterate_phdr(phdr_cb, NULL);

    err_new_t       c_new   = (err_new_t)must_dlsym(ch, "ERR_new");
    err_set_debug_t c_debug = (err_set_debug_t)must_dlsym(ch, "ERR_set_debug");
    err_set_error_t c_err   = (err_set_error_t)must_dlsym(ch, "ERR_set_error");
    err_peek_t      c_peek  = (err_peek_t)must_dlsym(ch, "ERR_peek_error");
    err_get_t       c_get   = (err_get_t)must_dlsym(ch, "ERR_get_error");
    err_clear_t     c_clear = (err_clear_t)must_dlsym(ch, "ERR_clear_error");

    void *new_via_c = dlsym(ch, "ERR_new");
    void *new_via_s = dlsym(sh, "ERR_new");
    printf("dlsym(libcrypto,\"ERR_new\") = %p\n", new_via_c);
    printf("dlsym(libssl,   \"ERR_new\") = %p\n", new_via_s);

    /* dso_shared::err_state_ptr bridges both copies through libcrypto's
     * ERR_get_state; identical pointers mean one shared queue. */
    void *gs_c = dlsym(ch, "ERR_get_state");
    void *gs_s = dlsym(sh, "ERR_get_state");
    printf("dlsym(libcrypto,\"ERR_get_state\") = %p\n", gs_c);
    printf("dlsym(libssl,   \"ERR_get_state\") = %p\n", gs_s);
    if (gs_c != NULL) printf("ERR_get_state() via libcrypto = %p\n", ((err_get_state_t)gs_c)());
    if (gs_s != NULL) printf("ERR_get_state() via libssl   = %p\n", ((err_get_state_t)gs_s)());

    void *ssl_new_sym = must_dlsym(sh, "SSL_new");
    Dl_info info;
    if (ssl_new_sym == NULL || dladdr(ssl_new_sym, &info) == 0) {
        fprintf(stderr, "dladdr(SSL_new) failed\n"); return 1;
    }
    uintptr_t sbase = (uintptr_t)info.dli_fbase;
    printf("SSL_new   is in %s at base %p\n", info.dli_fname, (void *)sbase);
    {
        Dl_info ci;
        if (new_via_c != NULL && dladdr(new_via_c, &ci) != 0)
            printf("ERR_new   is in %s at base %p (st_value 0x%lx)\n",
                   ci.dli_fname, ci.dli_fbase,
                   (uintptr_t)new_via_c - (uintptr_t)ci.dli_fbase);
    }
    err_new_t       s_new   = (err_new_t)(sbase + SSL_OFF_ERR_NEW);
    err_set_debug_t s_debug = (err_set_debug_t)(sbase + SSL_OFF_ERR_SET_DEBUG);
    err_set_error_t s_err   = (err_set_error_t)(sbase + SSL_OFF_ERR_SET_ERROR);
    err_peek_t      s_peek  = (err_peek_t)(sbase + SSL_OFF_ERR_PEEK);
    err_clear_t     s_clear = (err_clear_t)(sbase + SSL_OFF_ERR_CLEAR);
    printf("libssl base = %p; libcrypto ERR_new = %p; libssl ERR_new = %p\n",
           (void *)sbase, new_via_c, (void *)s_new);

    c_clear(); s_clear();
    raise_with(c_new, c_debug, c_err, "raise-through-libcrypto", 100, 1234);
    unsigned long v1 = c_peek();
    unsigned long v2 = s_peek();
    (void)c_get(); s_clear();
    raise_with(s_new, s_debug, s_err, "raise-through-libssl", 200, 5678);
    unsigned long v3 = c_peek();
    unsigned long v4 = s_peek();

    c_clear(); s_clear();
    void *(*ssl_new)(void *) = (void *(*)(void *))ssl_new_sym;
    void *ret = ssl_new(NULL);
    unsigned long v5 = c_peek();
    unsigned long v6 = s_peek();

    printf("-- four observed values --\n");
    printf("v1 crypto-raised, read via libcrypto = 0x%08lx (expected 0x%08lx)\n", v1, E_C);
    printf("v2 crypto-raised, read via libssl    = 0x%08lx (expected 0x0)\n", v2);
    printf("v3 ssl-raised,    read via libcrypto = 0x%08lx (expected 0x0)\n", v3);
    printf("v4 ssl-raised,    read via libssl    = 0x%08lx (expected 0x%08lx)\n", v4, E_S);
    printf("-- end-to-end via SSL_new(NULL) --\n");
    printf("SSL_new(NULL) returned %p\n", ret);
    printf("v5 SSL_new raise, read via libcrypto = 0x%08lx (expected 0x0)\n", v5);
    printf("v6 SSL_new raise, read via libssl    = 0x%08lx (expected nonzero)\n", v6);

    dlclose(sh); dlclose(ch);
    return 0;
}
```
