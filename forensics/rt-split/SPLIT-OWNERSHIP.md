# Runtime ownership on the split pair — 2026-12-06

Source `7749baa8d`. This is the question the split campaign exists to answer:
when libssl no longer contains its own copies of the cryptographic
implementations, does it still share the single owner's mutable state?

Read with `SPLIT-MILESTONE.md` and `SPLIT-L7.md`.

## Artifact pair under test

| component | identity |
|---|---|
| split `libssl.so.3` | 6,999,760 B, `sha256 3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a` |
| `libcrypto.so.3` (default, same source) | `sha256 147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` |
| default monolithic `libssl.so.3` (same source, for contrast) | 17,071,224 B, `sha256 0b1f22b8728c232fff0a27b0dd15a4256946e3032692daa139613c42ee893ee1` |

`ldd -r` on the split libssl: **0** undefined symbols, `DT_NEEDED
libcrypto.so.3` resolving in-prefix. Archive gate check: `SHA256`,
`OBJ_create`, `ERR_new` definitions **0**, `SSL_new` **1**.

## Result — single owner on split, 7/7

| witness | probes | split-pair verdict | monolithic (recorded) |
|---|---|---|---|
| runtime | per-thread error queue | **shared** — same `ERR_new` address from both handles; `ERR_get_state()` returns the same pointer | shared |
| allocator | allocator funnel / `MALLOC_FN` slots | **shared** — `CRYPTO_malloc`/`realloc`/`free` identical across handles | shared |
| obj | OBJ/NID database | **shared, single owner** — `OBJ_create` then `OBJ_txt2nid` agree; nid 1501 created through libcrypto is visible from libssl | **split** |
| rng | primary and secondary DRBGs | **shared, single** — `RAND_get0_primary`/`public`/`private` identical across handles | primary shared, per-thread secondaries split |
| provider | provider store | **shared, single** — `OSSL_PROVIDER_load`/`available` identical; no local store | shared |
| init-thread | initialisation and thread events | **bridged** — libssl imports `openssl_rs_init_crypto@OPENSSL_RS_INTERNAL_1.0` (and `_default`) and `CRYPTO_THREAD_lock_new`; defines no init body and registers no thread events | init conditional, thread events split |
| interposition | allocator interposition | **shared** — recorder installed through libcrypto fired **2326** times across `SSL_new`→`SSL_CTX_new`, i.e. libssl's allocations do reach the installed allocator | shared |

**No `shared → split` regression.** Two improvements over the monolithic pair:

- **OBJ is no longer bridged; the split is eliminated by construction.** The
  monolithic pair needed a bridge because libssl carried a second NID table.
  The split libssl defines no `OBJ_create` at all, so there is nothing to
  disagree.
- **Initialisation is now an explicit pair contract**, not an implicit
  side-effect ordering: libssl imports `openssl_rs_init_crypto`.

## Limitation — the witness programs themselves are digest-bound

All seven witness programs embed `st_value` offsets captured from earlier
artifacts. On the split libssl the probed symbols are *undefined by
construction* (the whole point of the split), so the LOCAL-offset halves of
each program dereferenced meaningless addresses: 6/7 `SIGSEGV`, the allocator
`install` path `SIGILL`, and init-thread's local-init child `SIGSEGV`.

Therefore **7/7 full witness programs did not complete and 7/7 LOCAL-offset
assertions are `NOT_RUN`**. The verdicts above rest on the executed halves
(`dlsym` identity comparison, the interposition recorder, and link-level
ownership from `readelf`), which are the parts that remain meaningful for a
split artifact.

This is a defect in the instrument, not a finding about the library, and it must
be repaired the same way the gated-coercion and probe-compile defects were: by
making the witness detect "the symbol is undefined here" and report `N/A by
construction` instead of dereferencing a stale offset.

## What this establishes and what it does not

Establishes: for this exact artifact pair, libssl holds no second error queue,
allocator table, DRBG, provider store, OBJ/NID table, or thread-event and
initialisation state. Those live once, in libcrypto, and libssl reaches them.

Does not establish:

- any safety, constant-time or compatibility result, and not
  `SAFE_COMPATIBLE`;
- anything about protocol behaviour (that is `SPLIT-L7.md`, and it is one
  consumer configuration);
- anything about other artifact pairs — the internal node is a pair contract,
  and these witnesses are bound to these two digests;
- that the `NOT_RUN` LOCAL-offset assertions would pass if repaired.

---

## Addendum 2026-12-06 — witness repair: guarded symbol resolution and exit status

The limitation above is retained as history. This addendum records the repair.

### What crashed

All seven witnesses embedded `st_value` constants read from earlier DSOs and
formed `dli_fbase + constant` before checking that the named symbol was defined
in the target DSO. On the split libssl every probed LOCAL symbol is undefined by
construction, so 6/7 programs died `SIGSEGV`, the allocator `install` mode died
`SIGILL`, and init-thread's local-init child died `SIGSEGV`. The LOCAL-offset
halves were therefore `NOT_RUN` while the verdicts rested only on the `dlsym`
identity, recorder and `readelf` halves.

### Repair

`forensics/rt-split/witness-sym.h` (new, C instrument helper, not linked into
the crate) reads the target DSO's own `.symtab` first and `.dynsym` second, by
exact C name or Rust-v0 mangled fragment, and returns the symbol's **definition
status** and **st_value**:

- defined in this DSO: the DSO's `st_value` forms the address; the embedded
  constant is never dereferenced and is only reported if it disagrees (drift);
- present only as `SHN_UNDEF`, or absent, or no readable symbol table, or more
  than one distinct defined value: prints
  `N/A by construction: <symbol> (<status> in <dso>)` and the caller skips the
  probe. No address is formed;
- GOT slots (which have no symbol name) remain embedded. They are read only
  when the DSO defines the init symbol **and** the offset lies in a file-backed
  `PT_LOAD` segment, and the value is compared with the runtime-resolved init.
  A mismatch is reported as `N/A`, never asserted. On the split libssl the
  offsets are outside every segment and are not read at all.

Every former unconditional use of a LOCAL offset is now conditional on a
successful lookup. The `dlsym`-through-`DT_NEEDED` identity, recorder and
link-level checks are unchanged. No assertion was deleted; the LOCAL checks are
retained and reported `N/A` rather than skipped silently.

### Exit-status contract (all seven; recorded by `run-witnesses.sh`)

| status | meaning |
|---|---|
| `0` | every applicable assertion passed |
| `1` | an applicable assertion failed, or a scenario child died |
| `77` | nothing applicable (all probes `N/A by construction`) |

An assertion is an invariant that must hold on any pair (for example: the same
`ERR_new`/`OBJ_create` address through both handles; one shared error queue;
`SSL_new(NULL) == NULL` and raises; `SSL_CTX_new` reaches the installed
recorder; a returned context is non-NULL). A *verdict label* such as
"shared"/"split" is an observation, not an assertion; asserting a particular
verdict would convert a finding into an instrument failure.

### Re-run — 2026-12-06, source `f31217f33`

Pair A (split): `libssl.so.3` `sha256 3dbc6e45…` + `libcrypto.so.3`
`sha256 147b7b72…`. Pair B (monolithic): `libssl.so.3` `sha256 0b1f22b8…` +
the same `libcrypto.so.3`. Both runs: no witness died on a signal; no `SIGSEGV`
or `SIGILL`.

| witness (run) | split verdict | split exit | mono verdict | mono exit | split `N/A` lines |
|---|---|---:|---|---:|---:|
| runtime | shared — identical `ERR_new` address, one queue | 0 | shared — same | 0 | 7 |
| allocator (default) | shared through imports; LOCAL cross-free `N/A` | 0 | shared funnel; cross-free through LOCAL copy `ok` | 0 | 19 |
| allocator (install) | install `rc=1`; LOCAL funnel `N/A` | 0 | install `rc=1`; LOCAL calls fire recorder (1/1) | 0 | 21 |
| obj | LOCAL half `N/A`; both handles → one owner | 0 | shared — both copies see NID 1501 | 0 | 9 |
| rng | LOCAL half `N/A`; `RAND_*` → one owner | 0 | shared — all DRBG objects identical | 0 | 12 |
| provider | LOCAL half `N/A`; `OSSL_PROVIDER_*` → one owner | 0 | shared — one store via default-libctx | 0 | 8 |
| init-thread | bridged via imports; local statics/init `N/A` | 0 | LOCAL init present; `init#1=1`, `local#1=1`, `ASYNC=1` | 0 | 134 |
| interposition (control) | recorder fired 2326 through `SSL_CTX_new`; LOCAL funnel `N/A` | 0 | recorder fired 2326; LOCAL funnel fired 1 | 0 | 11 |
| interposition (shim) | same; shim entered `SSL_CTX_new` | 0 | same; shim entered `SSL_CTX_new` | 0 | 11 |

Monolithic verdicts differ from the older `OBJ-WITNESS.md`/`RNG-WITNESS.md`
notes because pair B is the `0b1f22b8` monolithic artifact, not the digest those
documents recorded.

`N/A by construction` symbols on the split pair, by witness:

- runtime: `ERR_new`, `ERR_set_debug`, `ERR_set_error`, `ERR_peek_error`,
  `ERR_clear_error`.
- allocator: `CRYPTO_malloc/realloc/free/get_mem_functions/set_mem_functions`,
  `OPENSSL_cleanse`, the five `ERR_*` names, `libssl MALLOC_FN/REALLOC_FN/FREE_FN`.
- obj: `OBJ_create`, `OBJ_txt2nid`, `OBJ_new_nid`.
- rng: `OSSL_LIB_CTX_get0_global_default`, `RAND_get0_{primary,private,public}`,
  `RAND_status`, `RAND_seed`, `RAND_add`, `RAND_bytes`.
- provider: `OSSL_LIB_CTX_get0_global_default`, `OSSL_PROVIDER_{available,load,unload}`,
  `get_provider_store`.
- init-thread: `OPENSSL_init_crypto`, `OPENSSL_cleanup`, `ASYNC_init_thread`
  (libssl LOCAL), and all 14 libssl init/thread statics.
- interposition: `CRYPTO_malloc/free`, the five `ERR_*` names, `libssl MALLOC_FN/FREE_FN`.

On the monolithic pair there are **0** `N/A` lines: every embedded offset was
superseded by the DSO's own `st_value` and the full LOCAL half ran, so no
previously-executed coverage was dropped.

### What this establishes, and what it does not

The instruments now describe the split artifact instead of crashing on it, and
their exit status is machine-readable. A witness verdict remains a
**runtime-state observation** for one exact artifact pair — it is not a safety
result, not a `SAFETY_DISCHARGED` judgement, and not evidence that the `NOT_RUN`
LOCAL-offset assertions would pass if the symbols were present.
