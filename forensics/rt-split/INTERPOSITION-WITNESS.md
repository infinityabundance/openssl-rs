# INTERPOSITION-WITNESS — does allocator interposition switch the shared state off?

**Question.** `RUNTIME-WITNESS.md` and `ALLOCATOR-WITNESS.md` showed the error queue and the
allocator funnel are **shared**, but originally only while `allocator().is_shared()` held *and*
the exported `CRYPTO_malloc` / `CRYPTO_realloc` / `CRYPTO_free` were the `dlsym(RTLD_DEFAULT)`
answers. A third-party interposer — a jemalloc wrapper, a leak checker, an accounting shim — is
exactly the operator that flips an `RTLD_DEFAULT` comparison. This witness tests that
configuration: an `LD_PRELOAD` shim that interposes the allocator entry points, and a second
program that observes both classes under it.

**Headline (after the fix).** Sharing **holds** under interposition. The resolver no longer
compares the caller-controlled global scope against the sibling; it obtains the sibling's handle
by SONAME with `RTLD_NOLOAD` and takes the definition from that handle. The shim is still entered
for direct `dlsym(RTLD_DEFAULT, …)` consumer calls and some `SSL_CTX_new` references, but libssl's
LOCAL `CRYPTO_malloc` and the shared error queue now reach libcrypto's single table. Observed
under the shim: `triple all-sibling: 1`, `c2 recorder fired=1`, `queue shared: 1`, and
`SSL_CTX_new` routes 2327 allocations to the installed recorder (it was 48 under the pre-fix
build). The pre-fix observation is preserved in §9.

## 1. Artefacts and digests

Rebuilt by `forensics/tools/build_phase2.sh` from the working tree at source HEAD `e25b3a414`
plus the `src/runtime/dso_shared.rs` change described in §2 (not committed). Digests with
`sha256sum`.

| file | SHA-256 |
|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `47af1d79f45c4a931d8490a0301ac73aefc1a96b795358dda375c99385d2eaee` |
| `artifacts/phase2/install/lib/libssl.so.3` | `4071cace3162f678a94834224f7e58d589798cd8efc4163c2611cbb5c7690c22` |
| `forensics/rt-split/crypto-interposer.c` (source) | `62a5af007fb51a43fbd8c9b35c9c343341107f9b0697ef6a58bffc0147adfb4d` |
| `forensics/rt-split/interposition-probe.c` (source) | `85c6a831d32ca7b75ad5d32b7aae6774b4eddaa3fdabda972c29d7cbce8cb542` |
| `/tmp/crypto-shim.so` (built this run) | `431a64a8592ad6e769f2ab16ded37116c8475bb96dc730f37167937ad23ee639` |
| `/tmp/ip` (built this run) | `5319d81c55d4303fa02f41273a2cbbc4648316ed76ee39b7a3963ef4e353adb5` |

The two `st_value` anchors were re-read from these exact DSOs with `readelf -sW` (head-bounded):
`libssl.so.3` carries the runtime as **LOCAL** symbols; `libcrypto.so.3`'s exported entry
points are **GLOBAL**.

## 2. The change

`src/runtime/dso_shared.rs` resolved a shared symbol by comparing
`dlsym(RTLD_DEFAULT, name)` with `dlsym(libcrypto_handle, name)`. Under `LD_PRELOAD` the left
side is the interposer, so the comparison failed and both classes fell back to their DSO-local
copies. The resolver now:

1. obtains the sibling handle by SONAME, `dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_NOLOAD)`;
   the handle names the object already loaded in this process, which the global scope cannot
   change. A plain `RTLD_LAZY` `dlopen` is used only when `RTLD_NOLOAD` finds nothing, and its
   answers are never authoritative;
2. takes the definition with `dlsym(sibling_handle, name)` instead of `RTLD_DEFAULT`;
3. defines sharing as **the sibling handle resolved and the symbol is non-null**;
4. additionally treats a symbol whose `dladdr` containing object is this DSO (`is_this_object`,
   anchored on a private function) as **local**. This is required for soundness: under the shim a
   reference to libcrypto's own `CRYPTO_malloc` is resolved through the GOT to the interposer, so
   address identity would misclassify libcrypto's own definition as a foreign sibling and the
   allocator would recurse into itself. The first version of this change did exactly that and
   hung in the shim run; the `dladdr` same-object test removes it.

**Standalone case.** With no authoritative (`RTLD_NOLOAD`) handle, the on-demand handle is
admitted only when its own definition is exactly what `dlsym(RTLD_DEFAULT, name)` also names.
A standalone crate links its own copy and does not list a host `libcrypto.so.3`; the on-demand
handle therefore fails the identity comparison and routing stays local. Detected as: no
authoritative handle **and** `sibling != global` (or a null symbol). The unit test below pins the
decision, and `the_bridge_is_inert_without_a_sibling_libcrypto` asserts local routing in the
static test binary.

**Unit test.** `the_sibling_handle_path_is_preferred_over_the_global_scope` exercises the pure
decision function with fabricated addresses (no interposer): authoritative + differing global
answer ⇒ sibling; on-demand + differing global ⇒ local; null symbol ⇒ local; same-object
(a.k.a. local definition) ⇒ local.

## 3. Offsets used (digest-bound)

```
libssl.so.3 LOCAL st_value (sha256 4071cace…), readelf -sW:
  CRYPTO_malloc 0x2047f0   CRYPTO_realloc 0x2049c0   CRYPTO_free 0x204710
  MALLOC_FN 0x8be918   REALLOC_FN 0x8be908   FREE_FN 0x8be910
  ERR_new 0x3147d0   ERR_set_debug 0x315df0   ERR_set_error 0x578310
  ERR_peek_error 0x314a30   ERR_clear_error 0x312800

libcrypto.so.3 LOCAL st_value (sha256 47af1d79…), hook objects:
  MALLOC_FN 0x904928   REALLOC_FN 0x904918   FREE_FN 0x904920

libcrypto.so.3 GLOBAL st_value (sha256 47af1d79…), exported entry points:
  CRYPTO_malloc 0x24a800   CRYPTO_realloc 0x24a9d0   CRYPTO_free 0x24a720
  CRYPTO_set_mem_functions 0x24c4d0   OPENSSL_cleanse 0x24e3f0
```

The probe reaches libssl's LOCAL copies through `dladdr(SSL_new)->dli_fbase + st_value` and
libcrypto's exported copies through `dlsym(libcrypto_handle, …)`.

## 4. Build and run (court container; no Rust build, no cargo)

`free -g` immediately before: **available = 37 GiB**, so the operative cap is
`min(4g, 37−8g) = 4g` (§6.1 / §24.4). Compiler: `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`.

```
$ OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
  sh docker/openssl-rs-court.sh exec env \
    LD_LIBRARY_PATH=/work/artifacts/phase2/install/lib \
    /bin/sh -c '/usr/bin/gcc -shared -fPIC -O0 -g -o /tmp/crypto-shim.so \
        /work/forensics/rt-split/crypto-interposer.c -ldl \
      && /usr/bin/gcc -O0 -g -o /tmp/ip \
        /work/forensics/rt-split/interposition-probe.c -ldl \
      && /tmp/ip control \
      && LD_PRELOAD=/tmp/crypto-shim.so /tmp/ip shim'
```

Court cgroup: `memory.max` = `4294967296` (4 GiB); `memory.events` reported no `oom`/`oom_kill`
for the run. Host `available` before and after: 37 GiB.

The shim (`crypto-interposer.c`) exports `CRYPTO_malloc`, `CRYPTO_realloc`, `CRYPTO_free` and
`OPENSSL_cleanse`, forwarding each to `dlsym(RTLD_NEXT, …)`, and records entry counts exposed
through `shim_get_counts()`. It falls back to the already-loaded `libcrypto.so.3` handle if
`RTLD_NEXT` cannot see it; `rtl_next_missing=0` shows the `RTLD_NEXT` path itself worked. The
probe (`interposition-probe.c`) installs a libc-delegating recording allocator through
libcrypto's `CRYPTO_set_mem_functions` **before any OpenSSL API call** (later installs return 0
because init latches `ALLOW_CUSTOMIZE`), so no path is an invalid free.

## 5. Observed output (selected verbatim lines)

Control — no `LD_PRELOAD`:

```
-- allocator routing precondition (dso_shared::resolve_shared_symbol) --
  CRYPTO_malloc: sibling-handle=0x7efd6504a800 global=0x7efd6504a800 nonnull=1
  CRYPTO_realloc: sibling-handle=0x7efd6504a9d0 global=0x7efd6504a9d0 nonnull=1
  CRYPTO_free: sibling-handle=0x7efd6504a720 global=0x7efd6504a720 nonnull=1
  triple all-sibling: 1 (1 => is_shared() would be true)
a1 direct RTLD_DEFAULT CRYPTO_malloc: shim 0->0 entered=0 ; recorder fired=1
a3 libcrypto EVP_MD_CTX_new: shim 0->0 entered=0 ; recorder fired=1 (md=0x55fa3e23e3e0)
a4 libssl SSL_CTX_new: shim 0->0 entered=0 ; recorder fired=2327 (ctx=0x55fa3e241730)
c2 libssl LOCAL CRYPTO_malloc: recorder malloc fired=1 ; shim 0->0 entered=0 (b=0x55fa3e241730)
queue shared: 1 (1 => libcrypto's peek sees libssl's local raise)
```

Shim — `LD_PRELOAD=/tmp/crypto-shim.so` (selected lines; the interposer's `shim entered`
stderr lines are omitted):

```
== interposition-probe mode=shim ==
shim present: yes (rt-split CRYPTO_* interposer v1)
-- allocator routing precondition (dso_shared::resolve_shared_symbol) --
  CRYPTO_malloc: sibling-handle=0x7f3f11c4a800 global=0x7f3f12598381 nonnull=1
  CRYPTO_realloc: sibling-handle=0x7f3f11c4a9d0 global=0x7f3f125983e8 nonnull=1
  CRYPTO_free: sibling-handle=0x7f3f11c4a720 global=0x7f3f1259845b nonnull=1
  triple all-sibling: 1 (1 => is_shared() would be true)
a1 direct RTLD_DEFAULT CRYPTO_malloc: shim 0->1 entered=1 ; recorder fired=1
a2 libcrypto BN_new: shim 2->2 entered=0 ; recorder fired=0 (bn=0x55ab30c80420)
a3 libcrypto EVP_MD_CTX_new: shim 2->2 entered=0 ; recorder fired=1 (md=0x55ab30c803d0)
a4 libssl SSL_CTX_new: shim 2->11 entered=1 ; recorder fired=2327 (ctx=0x55ab30c83740)
c2 libssl LOCAL CRYPTO_malloc: recorder malloc fired=1 ; shim 11->11 entered=0 (b=0x55ab30c83740)
queue shared: 1 (1 => libcrypto's peek sees libssl's local raise)
-- shim counters (final) --
malloc=10 realloc=0 free=1 cleanse=0 rtl_next_missing=0
```

## 6. The three answers

**(a) Is the shim entered at all?** Yes, but not universally:

| site | shim entered | evidence |
|---|---|---|
| consumer direct call via `dlsym(RTLD_DEFAULT)` | **yes** | a1: `shim 0->1`, recorder `1` |
| libssl internal (`SSL_CTX_new`) | **yes** (then the funnel is shared) | a4: `shim 2->11`, recorder `2327` |
| libcrypto internal (`BN_new`) | **no** | a2: `2->2`, recorder `0` |
| libcrypto internal (`EVP_MD_CTX_new`) | **no** | a3: `2->2` |
| libssl LOCAL `CRYPTO_malloc` at `0x2047f0` | **no**, it routes to the sibling | c2: `11->11`, recorder `1` |

A `CRYPTO_malloc` `LD_PRELOAD` shim is **not a no-op and not universal**; crucially, libssl's
LOCAL entry point now forwards to the one table libcrypto installed instead of bypassing it.

**(b) Is an error raised through libssl's LOCAL path still visible through libcrypto's peek?**
**Yes.** `queue shared: 1` in both modes; `libcrypto sees 0x4000162e`, matching libssl. The error
queue survives the interposed configuration.

**(c) Does libssl's LOCAL `CRYPTO_malloc` still reach the allocator libcrypto installed?**
**Yes.** `c2 recorder fired=1` under the shim (it was `0` pre-fix), and `SSL_CTX_new` routes the
same 2327 allocations to the recorder as the control. The shared funnel of `ALLOCATOR-WITNESS.md`
is preserved under interposition.

## 7. Verdicts for the two witnessed classes

**Error queue (`RUNTIME-WITNESS`): `shared`.** `allocator().is_shared()` is true even under the
`LD_PRELOAD` interposer because the sibling is obtained by handle, not by global-scope identity.
`err_state_ptr()` returns libcrypto's exported `ERR_get_state`; observed `queue shared: 1`.

**Allocator funnel (`ALLOCATOR-WITNESS`): `shared`.** The triple resolves to libcrypto's own
entry points, and both DSOs route through them; observed `c2 fired=1`, `SSL_CTX_new` 2327.

## 8. Consumer consequence

A consumer that `LD_PRELOAD`s an allocator wrapper (jemalloc shim, leak checker, accounting or
pool allocator) **and** installs its table through `CRYPTO_set_mem_functions` no longer flips the
process into the split configuration:

1. libssl's local `CRYPTO_malloc`/`CRYPTO_free` reach the consumer's table (via libcrypto), so
   allocations inside libssl are visible to the wrapper.
2. A block allocated through libcrypto's table and freed through libssl's entry point names the
   same table; no cross-table free.
3. The error queue stays shared across both DSOs.

The shim is still entered for direct global-scope calls (its own advertised behaviour); any
accounting built only on interposed `CRYPTO_*` still misses libcrypto's internal allocations,
as in §6(a).

## 9. Pre-fix state (preserved)

On the previous pair (`libcrypto` `605ae6c2…`, `libssl` `a281a757…`) the same probe observed the
opposite: `dlsym(RTLD_DEFAULT,CRYPTO_*) != dlsym(libcrypto_handle,CRYPTO_*)` for all three
(`equal=0`), `triple all-sibling: 0`, `is_shared()` false, `c2 recorder fired=0`,
`queue shared: 0`, and `SSL_CTX_new` routed 2327→48+9. That measurement was correct for the old
predicate and is the reason this change exists; it is not evidence about the new DSOs.

## 10. What this establishes, and what it does not

**Establishes**
- The resolver evaluates at runtime and now **succeeds** under a realistic `LD_PRELOAD` `CRYPTO_*`
  interposer: the sibling handle resolves and all three symbols are non-null.
- Both witnessed classes are **shared** under the shim, observed (not inferred): the queue via
  `ERR_peek_error`, the allocator via a recorder installed in libcrypto firing on libssl's LOCAL
  entry point and on `SSL_CTX_new`.
- Soundness of the self-recursion guard: without the `dladdr` same-object test, the shim run
  recursed (observed hang); with it, it completes.
- The library suite passes (2817 passed / 0 failed / 56 ignored) and the built DSOs pass the
  phase-2 ABI courts (11/11).

**Does not establish**
- An actual invalid free or crash: the recorder delegates to libc, so no non-libc table was
  installed and no UB was provoked.
- Anything about the other duplicated state classes (init/`STOPPED`, thread events, RNG/DRBG,
  provider store); each still needs its own witness.
- Generality beyond the recorded digests: all `st_value` offsets are bound to
  `47af1d79…`/`4071cace…`; a rebuilt pair needs fresh offsets.
- Safety, timing or cryptographic properties beyond allocator/queue routing identity.

## Appendix — buildable sources

`crypto-interposer.c` and `interposition-probe.c` in this directory (digests in §1) are the
shim and the second program. They build with the command in §4 and touch no Rust and no cargo.
`/tmp/crypto-shim.so` and `/tmp/ip` are ephemeral build products, recorded by digest for this
run only.
