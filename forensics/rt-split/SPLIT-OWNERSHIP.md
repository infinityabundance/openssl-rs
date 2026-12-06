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
