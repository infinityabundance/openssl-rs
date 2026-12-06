# INTERPOSITION-WITNESS — does allocator interposition switch the shared state off?

**Question.** `RUNTIME-WITNESS.md` and `ALLOCATOR-WITNESS.md` showed the error queue and the
allocator funnel are **shared**, but only while `allocator().is_shared()` holds: the sibling
`libcrypto.so.3` is present and the exported `CRYPTO_malloc` / `CRYPTO_realloc` / `CRYPTO_free`
are the `dlsym(RTLD_DEFAULT)` answers (not interposed). A third-party interposer — a jemalloc
wrapper, a leak checker, an accounting shim — is exactly the operator that flips that condition.
This witness tests the flipped configuration: an `LD_PRELOAD` shim that interposes the allocator
entry points, and a second program that observes both classes under it.

**Headline.** Sharing **switches off** under interposition. Both witnessed classes are
`conditional`: `shared` in the shipped configuration, `split` under an `LD_PRELOAD` `CRYPTO_*`
interposer. The allocator consequence is the realistic failure mode: libssl's local
`CRYPTO_malloc`/`CRYPTO_free` stop reaching the table libcrypto installed, so a consumer's
custom allocator is bypassed inside libssl and a cross-DSO allocate/free names two tables.

## 1. Artefacts and digests

The artefact pair is used as-is (not rebuilt), so the digest-bound `st_value` offsets from the
prior witnesses remain valid. Digests re-verified with `sha256sum`.

| file | SHA-256 |
|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `605ae6c24fae1bb2f671f991cabafa847bb4a9b29bbe10768503261260e51b8c` |
| `artifacts/phase2/install/lib/libssl.so.3` | `a281a7578557a0e10f744f182e85f2a28924a59962b29ebe33086370934a0b33` |
| `forensics/rt-split/crypto-interposer.c` (source) | `62a5af007fb51a43fbd8c9b35c9c343341107f9b0697ef6a58bffc0147adfb4d` |
| `forensics/rt-split/interposition-probe.c` (source) | `16d96911d72dc23d654c15ea9ab721affd65532a740453a6b8b23c1020f30946` |
| `/tmp/crypto-shim.so` (built this run) | `431a64a8592ad6e769f2ab16ded37116c8475bb96dc730f37167937ad23ee639` |
| `/tmp/ip` (built this run) | `e504c609345fce78c8f8762a0dfd86b8b540eb7f30eabd8572465244b9560ae7` |

The two `st_value` anchors were re-read from these exact DSOs with `readelf -sW` (head-bounded):
`libssl.so.3` carries the runtime as **LOCAL** symbols; `libcrypto.so.3`'s exported entry
points are **GLOBAL**.

## 2. Offsets used (digest-bound)

```
libssl.so.3 LOCAL st_value (sha256 a281a757…), readelf -sW:
  CRYPTO_malloc 0x3d8f10   CRYPTO_realloc 0x3d90e0   CRYPTO_free 0x3d8e30
  CRYPTO_get_mem_functions 0x3d8ea0   CRYPTO_set_mem_functions 0x3dabe0
  OPENSSL_cleanse 0x3ddaf0
  MALLOC_FN 0x8bb408   REALLOC_FN 0x8bb3f8   FREE_FN 0x8bb400
  ERR_new 0x49c9a0   ERR_set_debug 0x49de20   ERR_set_error 0x5723a0
  ERR_peek_error 0x49cb70   ERR_clear_error 0x49aee0

libcrypto.so.3 LOCAL st_value (sha256 605ae6c2…), hook objects:
  MALLOC_FN 0x902418   REALLOC_FN 0x902408   FREE_FN 0x902410

libcrypto.so.3 GLOBAL st_value (sha256 605ae6c2…), exported entry points:
  CRYPTO_malloc 0x41ff20   CRYPTO_realloc 0x4200f0   CRYPTO_free 0x41fe40
  CRYPTO_get_mem_functions 0x41feb0   CRYPTO_set_mem_functions 0x421bf0
  OPENSSL_cleanse 0x424b00
```

The probe reaches libssl's LOCAL copies through `dladdr(SSL_new)->dli_fbase + st_value` and
libcrypto's exported copies through `dlsym(libcrypto_handle, …)`.

## 3. Build and run (court container; no Rust build, no cargo)

`free -g` immediately before: **available = 36 GiB**, so the operative cap is
`min(4g, 36−8g) = 4g` (§6.1 / §24.4). Compiler: `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`.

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

Court cgroup after the run: `memory.max` = `4294967296` (4 GiB), `memory.peak` =
`4294967296` (lifetime peak at the cap, not attributable to this ~20-line `gcc` run),
`memory.events`: **`oom 0`, `oom_kill 0`, `oom_group_kill 0`**. Host `available` before and
after: 36 GiB.

The shim (`crypto-interposer.c`) exports `CRYPTO_malloc`, `CRYPTO_realloc`, `CRYPTO_free` and
`OPENSSL_cleanse`, forwarding each to `dlsym(RTLD_NEXT, …)`, and records entry counts exposed
through `shim_get_counts()`. It falls back to the already-loaded `libcrypto.so.3` handle if
`RTLD_NEXT` cannot see it; `rtl_next_missing=0` shows the `RTLD_NEXT` path itself worked. The
probe (`interposition-probe.c`) installs a libc-delegating recording allocator through
libcrypto's `CRYPTO_set_mem_functions` **before any OpenSSL API call** (later installs return 0
because init latches `ALLOW_CUSTOMIZE`), so no path is an invalid free.

## 4. Observed output (verbatim)

Control — no `LD_PRELOAD`:

```
== interposition-probe mode=control ==
shim present: no
libssl   base = 0x7f3a0fc00000
libcrypto base = 0x7f3a10600000
-- allocator routing precondition (dso_shared::is_sibling_definition) --
  CRYPTO_malloc: RTLD_DEFAULT=0x7f3a10a1ff20 sibling-handle=0x7f3a10a1ff20 equal=1
  CRYPTO_realloc: RTLD_DEFAULT=0x7f3a10a200f0 sibling-handle=0x7f3a10a200f0 equal=1
  CRYPTO_free: RTLD_DEFAULT=0x7f3a10a1fe40 sibling-handle=0x7f3a10a1fe40 equal=1
  triple all-sibling: 1 (1 => is_shared() would be true)
hook slots before install: libcrypto MALLOC_FN=(nil) FREE_FN=(nil) ; libssl MALLOC_FN=(nil) FREE_FN=(nil)
install recorder via libcrypto CRYPTO_set_mem_functions: rc=1
hook slots after install:  libcrypto MALLOC_FN=0x55c66e70e219 FREE_FN=0x55c66e70e28a ; libssl MALLOC_FN=(nil) FREE_FN=(nil)
-- (a) shim entry --
dlsym(RTLD_DEFAULT,CRYPTO_malloc) = 0x7f3a10a1ff20
dlsym(libcrypto_handle,CRYPTO_malloc) = 0x7f3a10a1ff20
global == libcrypto-own: 1 (0 => interposed)
a1 direct RTLD_DEFAULT CRYPTO_malloc: shim 0->0 entered=0 ; recorder fired=1
a2 libcrypto BN_new: shim 0->0 entered=0 ; recorder fired=0 (bn=0x55c67c83b430)
a3 libcrypto EVP_MD_CTX_new: shim 0->0 entered=0 ; recorder fired=1 (md=0x55c67c83b3e0)
a4 libssl SSL_CTX_new: shim 0->0 entered=0 ; recorder fired=2327 (ctx=0x55c67c83e730)
-- (c) allocator funnel --
c1 libcrypto CRYPTO_malloc via handle: recorder malloc fired=1 (a=0x55c67c83e730)
c2 libssl LOCAL CRYPTO_malloc: recorder malloc fired=1 ; shim 0->0 entered=0 (b=0x55c67c83e730)
note: the recorder delegates to libc, so no invalid free is provoked
-- (b) error queue --
ssl-LOCAL raise: libcrypto sees 0x4000162e, libssl-LOCAL sees 0x4000162e (expect 0x4000162e)
queue shared: 1 (1 => libcrypto's peek sees libssl's local raise)
== end mode control ==
```

Shim — `LD_PRELOAD=/tmp/crypto-shim.so` (the interposer's stderr lines are unbuffered and
appear first; the probe's stdout is block-buffered):

```
shim entered: CRYPTO_malloc
shim entered: CRYPTO_free
shim entered: CRYPTO_malloc
shim entered: CRYPTO_malloc
shim entered: CRYPTO_malloc
shim entered: CRYPTO_malloc
shim entered: CRYPTO_malloc
shim entered: CRYPTO_malloc
shim entered: CRYPTO_malloc
shim entered: CRYPTO_malloc
shim entered: CRYPTO_malloc
== interposition-probe mode=shim ==
shim present: yes (rt-split CRYPTO_* interposer v1)
libssl   base = 0x7f51be000000
libcrypto base = 0x7f51bea00000
-- allocator routing precondition (dso_shared::is_sibling_definition) --
  CRYPTO_malloc: RTLD_DEFAULT=0x7f51bf518381 sibling-handle=0x7f51bee1ff20 equal=0
  CRYPTO_realloc: RTLD_DEFAULT=0x7f51bf5183e8 sibling-handle=0x7f51bee200f0 equal=0
  CRYPTO_free: RTLD_DEFAULT=0x7f51bf51845b sibling-handle=0x7f51bee1fe40 equal=0
  triple all-sibling: 0 (1 => is_shared() would be true)
hook slots before install: libcrypto MALLOC_FN=(nil) FREE_FN=(nil) ; libssl MALLOC_FN=(nil) FREE_FN=(nil)
install recorder via libcrypto CRYPTO_set_mem_functions: rc=1
hook slots after install:  libcrypto MALLOC_FN=0x560861b00219 FREE_FN=0x560861b0028a ; libssl MALLOC_FN=(nil) FREE_FN=(nil)
-- (a) shim entry --
dlsym(RTLD_DEFAULT,CRYPTO_malloc) = 0x7f51bf518381
dlsym(libcrypto_handle,CRYPTO_malloc) = 0x7f51bee1ff20
global == libcrypto-own: 0 (0 => interposed)
a1 direct RTLD_DEFAULT CRYPTO_malloc: shim 0->1 entered=1 ; recorder fired=1
a2 libcrypto BN_new: shim 2->2 entered=0 ; recorder fired=0 (bn=0x560896ffe420)
a3 libcrypto EVP_MD_CTX_new: shim 2->2 entered=0 ; recorder fired=1 (md=0x560896ffe3d0)
a4 libssl SSL_CTX_new: shim 2->11 entered=1 ; recorder fired=48 (ctx=0x560897001740)
-- (c) allocator funnel --
c1 libcrypto CRYPTO_malloc via handle: recorder malloc fired=1 (a=0x560897001740)
c2 libssl LOCAL CRYPTO_malloc: recorder malloc fired=0 ; shim 11->11 entered=0 (b=0x560897001740)
note: the recorder delegates to libc, so no invalid free is provoked
-- (b) error queue --
ssl-LOCAL raise: libcrypto sees 0x00000000, libssl-LOCAL sees 0x4000162e (expect 0x4000162e)
queue shared: 0 (1 => libcrypto's peek sees libssl's local raise)
-- shim counters (final) --
malloc=10 realloc=0 free=1 cleanse=0 rtl_next_missing=0
== end mode shim ==
```

## 5. The three answers

**(a) Is the shim entered at all?** Yes, but not universally — which refines the
"silently not applied" finding into a precise split of call sites:

| site | shim entered | evidence |
|---|---|---|
| consumer direct call via `dlsym(RTLD_DEFAULT)` | **yes** | a1: `shim 0->1`, recorder `1` |
| libssl internal (`SSL_CTX_new`) | **yes** | a4: `shim 2->11` (9 calls) |
| libcrypto internal (`BN_new`) | **no** | a2: `2->2` |
| libcrypto internal (`EVP_MD_CTX_new`) | **no** | a3: `2->2` |
| libssl LOCAL `CRYPTO_malloc` at `0x3d8f10` | **no** | c2: `11->11` |

So a `CRYPTO_malloc` `LD_PRELOAD` shim is **not a no-op and not universal**. Consumer
references and some libssl references reach it; libcrypto's own internal allocations and
libssl's LOCAL definition bypass it. `rtl_next_missing=0` confirms the shim's `RTLD_NEXT`
forwarding resolved the real implementation (so the zero counts above are bypasses, not a
failed forward). A leak checker built only on an interposed `CRYPTO_malloc` will miss
libcrypto's internal allocations.

**(b) Is an error raised through libssl's LOCAL path still visible through libcrypto's peek?**
No, under interposition. Control: `libcrypto sees 0x4000162e` (shared). Shim:
`libcrypto sees 0x00000000`, `libssl-LOCAL sees 0x4000162e` (split). The error queue witness
therefore **does not survive** the interposed configuration.

**(c) Does libssl's LOCAL `CRYPTO_malloc` still reach the allocator libcrypto installed?**
No, under interposition. Control: the recorder installed in libcrypto fires for libssl's LOCAL
`CRYPTO_malloc` (`c2 recorder fired=1`) — the shared funnel of `ALLOCATOR-WITNESS.md`. Shim:
`c2 recorder fired=0`, and the shim is not entered (`11->11`); libssl's LOCAL entry point uses
its own `MALLOC_FN` slot, which is still `(nil)`, so the block comes from libc `malloc`
regardless of libcrypto's installed table. The `SSL_CTX_new` counts corroborate a partial
funnel: control routed 2327 allocations to the installed recorder; under the shim only 48 did
(plus 9 through the shim), the rest taking libssl's local path. (`BN_new` neither entered the
shim nor fired the recorder in either mode, so it is not a discriminating sample in this build;
`EVP_MD_CTX_new` and `SSL_CTX_new` are.)

## 6. Verdicts for the two witnessed classes

**Error queue (`RUNTIME-WITNESS`): `conditional`.**
Shared while `allocator().is_shared()`; **split** when the allocator triple is interposed.
Condition named: `dso_shared::is_sibling_definition` requires
`dlsym(RTLD_DEFAULT, "CRYPTO_*") == dlsym(libcrypto_handle, "CRYPTO_*")`. Under `LD_PRELOAD`
the left side is the shim and the right side is libcrypto's own definition (`equal=0` for all
three), so `sibling_allocator` returns null, `is_shared()` is false, and
`err_state_ptr()` returns the DSO-local `ERR_get_state()`. `ERR_GET_STATE.resolve` fails closed
to `ABSENT` under the same check, so no shared state is used. Observed: `queue shared: 0`.

**Allocator funnel (`ALLOCATOR-WITNESS`): `conditional`.**
Shared without interposition; **split** under interposition. Same condition (`is_shared()` is
false; `equal=0` for the triple). Observed: libssl's LOCAL `CRYPTO_malloc` no longer reaches
libcrypto's installed table (`recorder fired=0`), and libssl's `SSL_CTX_new` funnel is largely
diverted from that table (2327 → 48+9).

## 7. Consumer consequence (the realistic failure mode)

A consumer that `LD_PRELOAD`s an allocator wrapper (jemalloc shim, leak checker, accounting or
pool allocator) and also installs its table through `CRYPTO_set_mem_functions` flips the
process into the split configuration:

1. **Bypass / blind spot.** libssl's local `CRYPTO_malloc`/`CRYPTO_free` allocate from libc,
   not from the consumer's table. Allocations made inside libssl are invisible to the wrapper
   and are not accounted for.
2. **Cross-table free.** A block allocated by libcrypto through the consumer's table and freed
   by libssl's local free (or the reverse) names two allocators. That is an invalid free unless
   the consumer's allocator happens to be libc-free-compatible.
3. **Split error queue.** An error raised inside libssl is invisible to `ERR_peek_error` on
   libcrypto's handle, and vice versa.

The shared-routing evidence of `RUNTIME-WITNESS.md` and `ALLOCATOR-WITNESS.md` is therefore
**valid only for the non-interposed configuration**; it must not be cited as a general
cross-DSO safety claim. Nothing here changes the shipped artefact; this witness only measures
the configuration.

## 8. What this establishes, and what it does not

**Establishes**
- The predicate that gates sharing (`is_sibling_definition`) is genuinely evaluated at runtime
  and genuinely fails under a realistic `LD_PRELOAD` `CRYPTO_*` interposer: `equal=0` for all
  three entry points.
- Both witnessed classes flip from `shared` to `split` in that configuration, observed (not
  inferred): the queue via `ERR_peek_error`, the allocator via a recorder installed in
  libcrypto firing / not firing on libssl's LOCAL entry point.
- A `CRYPTO_malloc` interposer is entered for consumer and some libssl call sites but bypassed
  by libcrypto's internal call sites and by libssl's LOCAL definition.
- The residual risk named in `ALLOCATOR-WITNESS.md` §6 ("if routing resolved `LOCAL` while a
  custom allocator had been installed through libcrypto ... would be a cross-allocator defect")
  is reachable with ordinary consumer behaviour (an allocator interposer), not exotic.

**Does not establish**
- An actual invalid free or crash: the recorder delegates to libc, so no non-libc table was
  installed and no UB was provoked. The mismatch is demonstrated at the routing level.
- Anything about the other duplicated state classes (init/`STOPPED`, thread events, RNG/DRBG,
  provider store); each still needs its own witness.
- Generality beyond the recorded digests: all `st_value` offsets are bound to
  `605ae6c2…`/`a281a757…`; a rebuilt pair needs fresh offsets.
- Safety, timing or cryptographic properties beyond allocator/queue routing identity.

## Appendix — buildable sources

`crypto-interposer.c` and `interposition-probe.c` in this directory (digests in §1) are the
shim and the second program. They build with the command in §3 and touch no Rust and no cargo.
`/tmp/crypto-shim.so` and `/tmp/ip` are ephemeral build products, recorded by digest for this
run only.
