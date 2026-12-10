# Runtime ownership on the split pair — 2026-12-06

Source `c9eac5264` — the earliest branch commit whose tree carries the
committed gates and therefore produces the cited artifact. This corrects an
earlier header that named `7749baa8d` as if it were a different source: the run
was made at measurement point `7749baa8d`, whose build inputs (`src/`,
`build.rs`, `Cargo.toml`, `Cargo.lock`) are unchanged from `c9eac5264`. This is
the question the split campaign exists to answer:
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

## Result — no independent owner found in any of the seven witness classes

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

---

## Addendum 2026-12-06 (2) — assertion-class analysis: the limitation is inherent, not a gap

This answers `SPLIT-EVIDENCE-REBIND-OWNERSHIP`. It is a **source classification**
of the seven witnesses (`witness-sym.h` + the `.c` programs at HEAD `2f3fd3f05`),
read against the already-recorded split-pair re-run above. Nothing was executed
for this section; the counts below are `witness_check` *sites* in source, not
observations.

### Assertion classes

Each `witness_check` site is one assertion. Four mechanisms are distinguished:

- **SI** — symbol-identity: two pointers obtained by `dlsym` from the two handles
  (or the same handle twice) are compared. Works on any pair.
- **BEH** — behavioural: a function is called and its effect/return is observed.
  Works on any pair.
- **BEH†** — behavioural, but only reachable because a function pointer or
  address was first obtained by **offset-dereference against libssl**; on the
  split pair that setup is `N/A`, so the assertion is `NOT_RUN`.
- **OD** — offset-dereference: an address is formed from a symbol's `st_value`
  in a specific DSO (and a field/static/GOT slot there is read). Split into
  `OD(c)` when the target is libcrypto (still defined, so applicable) and
  `OD(s)` when the target is the split libssl (undefined by construction).
- **OW** — ownership/`readelf`: `witness_lookup` reports whether the symbol is
  defined in a DSO. The witnesses *branch* on this (printing `N/A by
  construction`) but never wrap it in a `witness_check`; it is an observation,
  not a counted assertion.

| witness | SI | BEH | BEH† | OD(c) | OD(s) | checks |
|---|---:|---:|---:|---:|---:|---:|
| runtime | 3 | 3 | 4 | 0 | 0 | 10 |
| allocator | 4 | 2 | 5 | 1 | 2 | 14 |
| obj | 3 | 3 | 1 | 0 | 0 | 7 |
| rng | 4 | 3 | 5 | 0 | 0 | 12 |
| provider | 3 | 3 | 2 | 1 | 0 | 9 |
| init-thread | 0 | 5 | 3 | 3 | 1 | 12 |
| interposition | 0 | 5 | 2 | 2 | 0 | 9 |
| **total** | **17** | **24** | **22** | **7** | **3** | **73** |

On the split pair the 22 `BEH†` and 3 `OD(s)` assertions are the posted `N/A`
lines. The 7 `OD(c)` assertions still execute: they target libcrypto, which the
split pair shares in full. In particular the provider store accessor
(`provider18get_provider_store`, `provider-witness.c:168`) and the allocator
`FREE_FN` slot (`allocator-witness.c:322`) are read at a libcrypto `st_value`
and assert successfully on the split pair.

### Per state class: can the proof stand on SI + BEH + OW alone?

| state class | surviving evidence on the split pair | proof lost if OD is forbidden? |
|---|---|---|
| error queue | SI: `ERR_new` and `ERR_get_state` resolve to one address through both handles (`runtime-witness.c:181–185`). BEH: `SSL_new(NULL)==NULL` and the raise it performs is visible via libcrypto's `ERR_peek_error` (`:243–244`). OW: 0 `ERR_*` definitions in libssl. | No. The four-value cross-copy read (`:238–241`) is lost, but that only re-observes the one queue from the other side. |
| allocator | SI: `CRYPTO_malloc/realloc/free` and `OPENSSL_cleanse` identical through both handles (`allocator-witness.c:255–257`). BEH: `get_mem_functions` reports non-NULL (`:265`), `set_mem_functions` returns 1 (`:300`), and the recorder fires through libssl's `SSL_CTX_new` (`interposition-probe.c:316`). OW: 0 allocator definitions in libssl. | No. The libssl-LOCAL funnel counters and LOCAL cross-free (`allocator-witness.c:333–344,364`) are lost; they have no subject because libssl defines no funnel. |
| OBJ/NID | SI: `OBJ_create`/`OBJ_txt2nid` identical through both handles (`obj-witness.c:137–138`). BEH: an OID created through libcrypto is resolved by libcrypto; built-in and short-name lookups succeed (`:198–200`). OW: 0 `OBJ_*` definitions in libssl. | No. `s_created`'s cross-copy lookup (`:202`) is lost; it tests a second NID table that readelf says is absent. |
| RNG | SI: `RAND_get0_{primary,public,private}` identical through both handles (`rng-witness.c:166–168`). BEH: the three contexts are non-NULL (`:180`), `RAND_bytes/status/seed` succeed (`:255,235–236`). OW: 0 `RAND_*` definitions in libssl. | No. `sp==cp` object identity (`:214`) is lost; it compares against a libssl DRBG that readelf says does not exist. |
| provider store | SI: `OSSL_PROVIDER_{available,load}` identical through both handles (`provider-witness.c:166–167`). BEH: load/available/unload through libcrypto succeed and are ordered (`:197`). OW: 0 provider definitions in libssl. | No. `cs==ss` (`:251–252`) is lost; and `have_c_store` (`:168`) is an applicable OD(c) assertion that survives anyway. |
| thread events | BEH: `OPENSSL_init_crypto` and `ASYNC_init_thread` return 1 and re-init is idempotent (`init-thread-witness.c:210,342`). OW: 0 `thread_events*` statics in libssl; libssl imports `CRYPTO_THREAD_lock_new`. OD(c): the three libcrypto static reads (`:212,272,311`) still execute. | Ownership: no. The split holds one registration site, proven by readelf. Caveat: the *count* of registrations is only directly read from libcrypto statics, so without OD the claim weakens from "registered once" to "one site, and it initialises". |
| init | BEH: init/re-init return 1, `OPENSSL_init_ssl` returns 1, post-cleanup reuse returns 0 (`init-thread-witness.c:210,228,270,273`). OW: libssl defines no init body and imports `openssl_rs_init_crypto@OPENSSL_RS_INTERNAL_1.0`. | No. The libssl LOCAL-init scenarios (`:246,293,352`) are lost; they exercise a body readelf says libssl does not carry. |

### Verdict: **inherent** (all seven classes)

The distinction the item asks for is whether the artifact *cannot support* the
assertion or whether the assertion is merely *redundant*. On this pair both hold,
and the first is decisive:

1. **Cannot support.** The archive gate records 0 definitions of `SHA256`,
   `OBJ_create` and `ERR_new` in the split libssl; the re-run lists every probed
   LOCAL symbol as `undefined`/`absent` there. A libssl-targeted offset-deref
   assertion has no `st_value` to form an address from. This is not a witness
   defect that a better witness could avoid on the same artifact.
2. **Also redundant.** The state exists once, in libcrypto (readelf), so a
   cross-copy identity comparison has no second copy to compare against. The
   property "single owner" is fully carried by SI (both handles resolve to the
   one owner), BEH (the owner's behaviour is observed through the real entry
   points, including `SSL_CTX_new` reaching the installed recorder), and OW (no
   second definition in libssl).

Therefore the item should be closed with this rationale. The **surviving
assertion set** to name is: the 17 SI, 24 BEH and 7 applicable OD(c) assertions
in the table, plus the OW status observations already printed by `witness-sym.h`.
The 22 BEH† and 3 OD(s) assertions are retained as `N/A by construction` and are
correctly not applicable to a split libssl.

### Smallest hardening (not a gap-filler)

The only thing missing is that the readelf result is printed, not counted. The
smallest assertion that would make the split ownership evidence
self-certifying is, per probed symbol on the split side:

    witness_check(&ws, witness_lookup(path, needle, &s) != WITNESS_SYM_DEFINED);

This passes on the split pair and fails on a monolithic libssl. It must therefore
run only in a **split-only mode**, because the uniform exit-status contract
requires an assertion to hold on any pair and § `Limitation` forbids converting a
verdict into an instrument failure. That condition is why the harness prints the
status today; adding the counted form is optional hardening, not a missing
mechanism, and it would not establish anything the SI/BEH/OW set does not
already establish.

### Non-claims

These counts are source-structural, not executed. This addendum does not run the
witnesses, does not re-measure the pair, and does not revise the re-run table or
any verdict above. It resolves only the classification question: the split
configuration can carry ownership evidence, and the LOCAL-offset assertions
against libssl are inapplicable by construction rather than lost by design.

---

## Addendum 2026-12-09 — independent-review conditions C1–C6 recorded

Records the conditions of the independent review
`docs/OWNERSHIP-INHERENT-REVIEW-2026-12-08.md` §E (verdict
**ACCEPT-WITH-CONDITIONS**; the reviewer is not the author). With all six
recorded here, `SPLIT-EVIDENCE-REBIND-OWNERSHIP` closes as INHERENT.

- **C1 — real carrier.** The full `.symtab` result, not only the three-name
  gate: `no-crypto-implementation` 0/645 and `no-duplicate-definitions` 0
  (`split_artifact_check.py:27-33`, `SPLIT-MILESTONE.md:197`), plus the
  object-state observation that 165 `OBJECT` symbols are defined in both DSOs
  with **0** in a writable section (`.got*` excluded as relocation slots;
  `.data.rel.ro` counted writable, still 0). No mutable static is duplicated
  between split libssl and libcrypto.
- **C2 — narrowed wording.** The surviving conclusion is: "no dynamically
  visible second definition, plus a single owner at the dynamic entry points for
  the seven probed classes; no writable duplicated static in either DSO's symbol
  table". Any unqualified "no second copy" is withdrawn. Carry the `:244`
  thread-event narrowing: the registration *count* is read only from libcrypto
  statics, so without OD the claim weakens from "registered once" to "one site,
  and it initialises".
- **C3 — identity.** The libssl-side finding binds to the present `3dbc6e45…`;
  the behavioural verdicts used `147b7b72…` and `0b1f22b8…`, both **absent**;
  the tracked gate uses `0ba5490f…`. The digest, not the source id, is the
  binding. Source-commit reconciliation (`:3-8`, `:137`, `:192`): `c9eac5264`
  (earliest gate-bearing commit whose tree carries the cited artifact) and
  measurement point `7749baa8d` (identical build inputs `src/`, `build.rs`,
  `Cargo.toml`, `Cargo.lock`) plus re-run source `f31217f33` reference the
  recorded pair (split libssl `3dbc6e45…` + libcrypto `147b7b72…`; monolithic
  libssl `0b1f22b8…`); the witnesses are at HEAD `2f3fd3f05`.
- **C4 — residuals.** RNG per-thread secondary topology differs from monolithic
  (a §17 divergence elimination, not "no difference"); the allocator hook storage
  is split monolithically / absent on the split side; `dso_shared` is absent in
  split libssl and depends on `RT-BRIDGE-RETIREMENT`.
- **C5 — close by the right name.** Closed as **INHERENT — no executed
  LOCAL-offset assertion, surviving set named** (48 = 17 SI + 24 BEH + 7 OD(c)).
  Never "an executed assertion now exists".
- **C6 — non-claims.** Carry `:72-80` and `:287-294`: this is not a safety,
  constant-time or other-pair result.
