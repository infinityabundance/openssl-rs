# FRC-3 allocation-failure differential — P-256 ECDSA signing

**Question.** Every FRC-3 receipt records `allocation-failure equivalence: NOT_RUN`.
The typed path removed generic allocation opportunities (coordinate write-backs in
B2, the nonce `BIGNUM` in B3, the inverse in B1). This document measures what that
did to allocation-failure behaviour, across three subjects, instead of assuming
either "equivalent" or "fewer opportunities therefore fine".

**This batch changes no crate source.** It adds a measurement harness and its
evidence under `evidence/frc3/alloc-failure/`. `git status` on the working tree
contains exactly `?? evidence/frc3/alloc-failure/`.

---

## 0. Identity

| | value |
|---|---|
| source HEAD (the measurement was taken against this tree) | `f8c58f07` (`staging`, `origin/staging`) |
| subject A — authority | upstream OpenSSL **3.6.4**, `forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3`, sha256 `611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2`, GNU build-id `5b4871ce9d78edeafc96f143d7d6697d943ad804` — prebuilt; **not rebuilt** |
| subject B — pre-refinement candidate | stripped DSO `606b63c3…`, `evidence/frc3/dso/lib/libcrypto.so.3`, sha256 `606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348`, build-id `a01fb20392f806b7bfbf99931d03db9b919bb428`; source head `409727b0` per `evidence/frc3/dso/MANIFEST.json` |
| subject C — current candidate | stripped DSO `8e48150a…`, `court/frc4/fix/lib/libcrypto.so.3`, sha256 `8e48150adca1ca1e17b5f0a6c5d0378fff70f552b4e1003f13c9fb406e453511`, build-id `9102166a617bb2aa89b714dae9e0df84e19a6d57`; source `196889d8` per `evidence/frc4/CANDIDATE-8e48150a.json` |
| digest verification | the driver hashes the resolved DSO path before accepting a row (`scripts/sweep.py::verify_identity`); a mismatch aborts the run |
| machine record | `evidence/frc3/alloc-failure/sweep.json` (schema `openssl-rs/frc3/alloc-failure-differential/v1`) |
| raw rows | `evidence/frc3/alloc-failure/raw/<subject>/<op>.<mode>.{baseline,sweep,valgrind-baseline}.json[l]` |
| valgrind logs | `evidence/frc3/alloc-failure/valgrind/` (161 failing-run logs + 4 leak-probe logs) |
| harness binaries | `evidence/frc3/alloc-failure/build/` (digests in `build/build.binaries`) |
| toolchain | `cc (Debian 12.2.0-14+deb12u1) 12.2.0`, `valgrind-3.19.0`, GNU addr2line 2.40, court image `openssl-rs-court-tools:1`, cgroup cap 4 GiB, `available` 18–20 GiB before each command |

All runs were performed inside `docker/openssl-rs-court.sh` named
`openssl-rs-frc3-allocfail`, one heavy command at a time.

---

## 1. The injection mechanism — what the code actually supports

This is the first question the brief asks, and the answer is not the one the
campaign assumed.

### 1.1 `OPENSSL_MALLOC_FAILURES` / `OPENSSL_MALLOC_FD` — supported by neither subject

* **The crate does not implement them.** `grep -rn OPENSSL_MALLOC src/` returns
  **0 matches**. `src/runtime/mem.rs` transcribes `CRYPTO_malloc`,
  `CRYPTO_zalloc`, `CRYPTO_realloc`, the `*_array` helpers and
  `CRYPTO_set_mem_functions`, but has no `FAILTEST` equivalent, no
  `OPENSSL_MALLOC_FAILURES`, no `OPENSSL_MALLOC_FD` and no
  `OPENSSL_MALLOC_SEED`.
* **The pinned authority binary does not honour them either.** The retained
  OpenSSL 3.6.4 is configured `no-crypto-mdebug`:
  `forensics/authorities/prefix/openssl-3.6.4-production/include/openssl/configuration.h:53-54`
  defines `OPENSSL_NO_CRYPTO_MDEBUG`, so in `crypto/mem.c` the `#else` branch
  applies and `#define FAILTEST() /* empty */`. Corroboration: the same build
  does not export `CRYPTO_get_alloc_counts` (`nm -D … | grep -c` → 0).
  The probe recorded in `sweep.json` → `native_crosscheck.A/sign` aimed the
  native mechanism at the first post-warm-up allocation with spec
  `5813@0;1@100;0@0`; the operation succeeded with an empty error queue, i.e.
  the variable had no effect. (`status: not_supported`.)

If it *had* been enabled, the accepted syntax (from `crypto/mem.c::parseit`) is
`count[@percent];count[@percent];…`, e.g. `100@0;100@25;0@0`, with
`OPENSSL_MALLOC_FD=<fd>` for a per-allocation trace and
`OPENSSL_MALLOC_SEED=<n>` to fix the roll. None of that is reachable here.

### 1.2 `CRYPTO_set_mem_functions` — supported by all three subjects, and used

This is OpenSSL's documented application allocator interface, and it is the
mechanism the code actually supports:

* authority: `crypto/mem.c` — `malloc_impl` dispatch, installed before the first
  allocation (`allow_customize`);
* crate: `src/runtime/mem.rs::CRYPTO_set_mem_functions` + `malloc_request` — the
  same dispatch, evaluated against `ALLOW_CUSTOMIZE`, "the authority's own
  `CRYPTO_set_mem_functions`" semantics.

The harness installs a counting/failing allocator as the **first** library call
and asserts the return value is 1. Every allocation routed through the library's
seam arrives with `(size, __FILE__, __LINE__)`, so each failure is attributed to
its source coordinate. This mechanism covers A, B and C symmetrically.

### 1.3 The second axis: raw libc heap (`LD_PRELOAD`)

`CRYPTO_set_mem_functions` cannot reach a Rust `Box`/`Vec` allocation, and the
typed path keeps a large part of its state in exactly those (see §3). To measure
*all* heap requests, a second run mode preloads an interposer on
`malloc/calloc/realloc/aligned_alloc/posix_memalign/memalign/free`
(`harness/alloc_preload.c`). It has no source coordinates, so the failing
request is attributed by capturing a 24-frame backtrace and symbolising the
offsets against the matching unstripped DSO (`scripts/symbolize.py`, addr2line).

**This axis is not combinable with valgrind.** Memcheck replaces the allocator
the interposer must intercept; under memcheck the interposer observed **0**
requests while the operation succeeded (measured; `raw/B/sign.preload.*`). Leak
verdicts therefore come from the seam axis, and the raw axis carries an
in-process live-block delta plus a repeated-failure stress run instead.

### 1.4 Coverage

| mechanism | A | B | C | injected? |
|---|---|---|---|---|
| `CRYPTO_set_mem_functions` (seam) | yes | yes | yes | **yes — primary** |
| raw `LD_PRELOAD` heap | yes | yes | yes | **yes — supplementary** |
| `OPENSSL_MALLOC_FAILURES` | compiled out | not implemented | not implemented | no; probe recorded as `not_supported` |
| `#[cfg(test)]` crate hook (`runtime::alloc::test_fail`) | n/a | release DSO: absent | release DSO: absent | no — would not cover A either |

The `#[cfg(test)]` mechanism exists in the crate
(`src/runtime/alloc.rs::test_fail`) but is compiled out of the shipped DSO; using
it would require a test-profile build, would not cover A, and would change the
subject. It is noted, not used.

---

## 2. Method

**Subjects / entry points.** A, B, C; `ECDSA_do_sign`, `ECDSA_do_sign_ex`,
`ECDSA_sign_setup`, `ECDSA_sign` (caller buffer). A fixed P-256 key (RFC 6979
A.2.5 `d`) and a fixed 32-byte digest (SHA-256("sample")), so every subject signs
the same input. The nonce is still drawn by the library's RNG; `--repeat 10`
established that the allocation count does not depend on the drawn value (one
exception: the raw count of `ECDSA_sign` in B/C can be 26 or 27 because the DER
length, and therefore a `Vec` capacity step, depends on the values).

**Warm-up.** Each process builds the key, runs one successful operation (so the
group's Montgomery context, BN_CTX pool, provider/digest fetch and DRBG seeding
are built), then resets the counters. Only the measured operation is swept.

**Failure index semantics.** For the seam axis the index counts *non-zero*
`CRYPTO_malloc`/`CRYPTO_realloc` requests, matching `FAILTEST()`'s position after
`CRYPTO_malloc`'s `num == 0` early return. For the raw axis it counts every
request the interposer observes. Exactly the i-th request returns NULL; all
later requests succeed; frees are never failed.

**Recorded per index.** return value; whether the returned object is NULL;
`r`/`s` presence and bit length; `kinv`/`rp` slot state; `*siglen`; how many bytes
of the caller buffer changed; the full error queue in order (packed code, lib,
reason, file, line); number of allocations after the failure; a live-block
snapshot; and, on the seam axis, a valgrind `--leak-check=full` run with the same
index. Success arms are additionally **verified**: `ECDSA_do_verify` for
`sign`/`sign_ex`, `d2i` + `ECDSA_do_verify` for the caller-buffer form.

**Controls.** Index `N+1` is a no-failure control; it must match the baseline.
The seam allocation count was stable across 10 repetitions for every subject and
entry point; the raw count was stable except `sign_buf` in B/C (26/27).

---

## 3. What the typed path actually removed

Counts of allocations made by one successful operation, after warm-up:

| entry point | A seam | B seam | C seam | A raw | B raw | C raw |
|---|---:|---:|---:|---:|---:|---:|
| `ECDSA_do_sign` | 29 | **5** | **5** | 29 | **21** | **21** |
| `ECDSA_do_sign_ex` | 29 | 5 | 5 | 29 | 21 | 21 |
| `ECDSA_sign_setup` | 21 | **2** | **2** | 21 | **26** | **26** |
| `ECDSA_sign` (buffer) | 36 | 5 | 5 | 36 | 26/27 | 26/27 |

Read this carefully: **"fewer allocations" is true only of the application's
allocator.** On the total raw heap, `ECDSA_sign_setup` performs *more*
allocations in B/C than in A (26 vs 21), because the `BIGNUM`/`BN_CTX` objects
moved from `CRYPTO_*` blocks to Rust `Box`/`Vec`. A caller that budgets or
observes through `CRYPTO_set_mem_functions` under-counts by 16 (sign) and 24
(sign_setup); the process still pays them.

### 3.1 The five seam allocations `ECDSA_do_sign` still performs, and their A counterparts

| A idx | B/C idx | size | site (A; B/C) | attribution |
|---:|---:|---:|---|---|
| 1 | 1 | 16 | `crypto/ec/ec_asn1.c:1189` (both) | `ECDSA_SIG_new` |
| 10 | 2 | 48 | `crypto/ec/ec_lib.c:729` (both) | `EC_POINT_new` |
| 17 | 3 | 72 | `crypto/evp/digest.c:131` (both) | digest context (nonce KDF) |
| 18 | 4 | 33 | A `crypto/bn/bn_rand.c:319`; B/C `crypto/bn/bn_rand.c:0` | nonce KDF byte buffer |
| 19 | 5 | 216 | A `…/digests/sha2_prov.c:84`; B/C `…/digests/digestcommon.c:0` | provider digest context |

### 3.2 The 24 seam coordinates A has and B/C do not (`ECDSA_do_sign`)

A indices 2–9, 11–16 and 20–29, i.e. every `bn_lib.c:246` (`BIGNUM` object),
`bn_lib.c:277/279` (limb storage), `bn_ctx.c:126` (`BN_CTX` object) and
`bn_ctx.c:273/324` (`BN_CTX` pool growth). These are the `BIGNUM`, `BN_CTX` and
limb allocations the typed path no longer performs: the design receipts attribute
their disappearance to B1's typed inverse, B2's coordinate write-backs, B3's typed
nonce and the Rust-owned `BigNum`/`BnCtx`/`Vec<Limb>` representation.

`ECDSA_sign_setup` retains 2 of 21 (`EC_POINT_new` at `ec_lib.c:729`, nonce KDF
buffer at `bn_rand.c`); `ECDSA_sign` retains 5 of 36 (the same five as
`do_sign`; the DER-encode `packet.c` allocations are gone from the seam).

---

## 4. Seam-axis differential (what an application-supplied allocator sees)

### 4.1 The seven shared failure coordinates are equivalent on return value and error codes

| A idx | B/C idx | entry point | A return | B return | C return | packed error codes, in order | same? |
|---:|---:|---|---|---|---|---|---|
| 1 | 1 | sign | NULL | NULL | NULL | `[126615808, 134742058]` ×3 | **identical** |
| 10 | 2 | sign | NULL | NULL | NULL | `[126615808, 134742032, 134742058]` ×3 | **identical** |
| 17 | 3 | sign | NULL | NULL | NULL | `[126615808, 134217886, 134742058]` ×3 | **identical** |
| 18 | 4 | sign | NULL | NULL | NULL | `[126615808, 134217886, 134742058]` ×3 | **identical** |
| 19 | 5 | sign | NULL | NULL | NULL | `[126615808, 50331782, 134217886, 134742058]` ×3 | **identical** |
| 5 | 1 | sign_setup | 0 | 0 | 0 | `[126615808, 134742032]` ×3 | **identical** |
| 12 | 2 | sign_setup | 0 | 0 | 0 | `[126615808, 134217886]` ×3 | **identical** |

Codes: `126615808` = `ERR_LIB_CRYPTO`/`ERR_R_MALLOC_FAILURE`;
`134…` = `ERR_LIB_EC` with `ERR_R_BN_LIB` (524291), `ERR_R_EC_LIB` (524304),
`ERR_R_ECDSA_LIB` (524330) or `EC_R_RANDOM_NUMBER_GENERATION_FAILED` (158);
`50331782` = `ERR_LIB_EVP`/`EVP_R_INITIALIZATION_ERROR` (134).

At all seven: failure is reported, the output object is NULL, no `r`/`s` or
`kinv`/`rp` escapes, no partial write, and the valgrind delta is zero (§6).

**One caller-visible difference in the error *record*.** The
`ERR_R_MALLOC_FAILURE` entry's `file`/`line` is the allocation call site. It is
byte-identical at A[1]/B[1] and A[17]/B[3]. At the other five it differs:

| coordinate | A file:line | B/C file:line |
|---|---|---|
| `EC_POINT_new` | `../../src/openssl-3.6.4/crypto/ec/ec_lib.c:729` | `crypto/ec/ec_lib.c:729` (prefix only) |
| nonce KDF buffer | `../../src/openssl-3.6.4/crypto/bn/bn_rand.c:319` | `crypto/bn/bn_rand.c:0` |
| provider digest ctx | `../../src/openssl-3.6.4/providers/implementations/digests/sha2_prov.c:84` | `…/digests/digestcommon.c:0` |

An application that reads only `ERR_GET_LIB`/`ERR_GET_REASON` sees no difference;
one that reads `ERR_get_error_all`'s file/line does. This is a §17
"implementation-defined, state the scope and test it" divergence, recorded, not a
defect (line `0` is the crate's own convention for a site it does not name).

### 4.2 The 24 A-only coordinates: what the caller observes instead

Every one of A's 24 extra coordinates fails the operation; B/C have no
allocation there and do not fail. Outcome classes in the retained run:

| A indices | site class | A outcome | B/C outcome at that logical point |
|---|---|---|---|
| 2–6 | `BIGNUM`/`BN_CTX` objects (`bn_lib.c:246`, `bn_ctx.c:126`) | NULL; `[MALLOC, EC_R_BN_LIB]` | success (no allocation) |
| 7,8,9 | `BIGNUM` object | NULL; `[MALLOC, EC_R_BN_LIB, EC_R_ECDSA_LIB]` | success |
| 11,12,13 | `BIGNUM` object | NULL; `[MALLOC, EC_R_EC_LIB, EC_R_ECDSA_LIB]` | success |
| 14,15,16 | limb storage (`bn_lib.c:277/279`) | NULL; `[MALLOC, EC_R_ECDSA_LIB]` | success |
| 20 | `BN_CTX` pool growth (`bn_ctx.c:273`) | **success**, valid signature, `[MALLOC, BN_R_TOO_MANY_TEMPORARY_VARIABLES]` | success, empty queue |
| 21,22,23,24 | Montgomery limb storage | NULL; BN/EC errors | success |
| 25–29 | limb storage | NULL; `[MALLOC, EC_R_BN_LIB(, EC_R_ECDSA_LIB)]` | success |

The consequence is exact and must be stated in the caller's terms: **an
application whose allocator refuses a block at one of these coordinates gets a
NULL/0 from the authority and a signature from B/C.** That is a reduction in
failure surface, not a change on the success path. It is not "equivalent"; it is
a divergence observed at 24 (sign), 19 (sign_setup) and 31 (sign_buf) coordinates.

### 4.3 The authority's own recovery rows are not reproduced (and cannot be)

Two coordinates show a behaviour of the authority that a faithful port should be
careful about: `ECDSA_do_sign` index 20 and `ECDSA_sign_setup` index 13 are
`BN_CTX` pool growth (`bn_ctx.c:273`). The authority **continues and succeeds**,
leaving `ERR_R_MALLOC_FAILURE` + `BN_R_TOO_MANY_TEMPORARY_VARIABLES` on the
queue. The returned signature **verifies** (`verified=1`, r/s 250/255 bits); for
sign_setup both `kinv` and `rp` are returned non-NULL.

B/C never reach that state because they perform no `CRYPTO_malloc` there. So a
caller that treats a non-empty error queue as failure sees the authority "fail"
and B/C "succeed cleanly"; a caller that trusts the return value sees agreement.
This is an authority quirk that is *not reproduced*, because the allocation
opportunity no longer exists on the seam. Recorded under §17; not a defect.

### 4.4 `ECDSA_sign` and the authority's DER-encode defect

A indices 30–36 are `i2d_ECDSA_SIG`'s `packet.c` allocations. In the authority,
`ossl_ecdsa_sign` writes `*siglen = i2d_ECDSA_SIG(...)` and **returns 1
unconditionally** (`crypto/ec/ecdsa_ossl.c`, transcribed at
`src/ec/ecdsa_ossl.rs:207-235`). The retained run shows the consequence:

| A idx | `ECDSA_sign` return | `*siglen` | caller buffer (seam axis) |
|---:|---:|---:|---|
| 30–34 | 1 | `0xFFFFFFFF` (= `(unsigned)-1`) | untouched |
| 35 | 1 | `0xFFFFFFFF` | 2 bytes changed |
| 36 | 1 | `0xFFFFFFFF` | 35 bytes changed |
| 37 (control) | 1 | 71 | 71 bytes, verifies |

So the authority reports **success** with a negative length and, at the tail
indices, a partially written caller buffer. The crate transcribes the same
code, but its `i2d` performs no seam allocation, so this state is unreachable
through `CRYPTO_set_mem_functions` in B/C. On the raw axis B/C instead *abort*
(§5.3) — a different, and worse, outcome. No caller-visible state in this class
is shared between A and B/C.

---

## 5. Raw-heap differential (the Rust-owned interior)

### 5.1 Site inventory, `ECDSA_do_sign` in B/C (21 requests; 5 are the seam)

| raw idx | size | attribution (`addr2line` on the unstripped DSO) |
|---:|---:|---|
| 1, 11, 17, 19, 20 | 16/48/72/33/216 | seam sites of §3.1 (`runtime/mem.rs::malloc_request`) |
| 2,3,6,9,10,12,13,14 | 32 | `runtime::alloc::try_boxed::<BigNum>` (`runtime/alloc.rs:98`) |
| 5 | 72 | `runtime::alloc::try_boxed::<BnCtx>` (`runtime/alloc.rs:98`) |
| 4,7,8,15,16 | 128 | `alloc::raw_vec::RawVecInner::finish_grow` (Vec growth) |
| 18 | 8 | `Vec<u8>::push` in `context::namemap::ossl_namemap_name2num` (`context/namemap.rs:664`) |
| 21 | 32 | `ec::smpl::store_coordinate` from `p256::fixed_base::try_sign_scalar_typed` |

The `try_boxed` sites are the fallible helpers: a failure returns `None` and the
operation reports an EC/BN error. The `finish_grow` sites at 4/7/8/15/16 are
`Vec` growth reached through the fallible helpers as well (the caller frame was
not recovered by the unwinder).

### 5.2 Failures that are reported but with a different error queue

When a Rust-owned allocation fails, the crate reports the *enclosing* EC/BN
error but **not** `ERR_R_MALLOC_FAILURE`, because the request never reaches
`CRYPTO_malloc`. Example (`B/sign/preload` i=2, a `BigNum` box):

* A at the corresponding instruction: `[ERR_R_MALLOC_FAILURE, EC_R_BN_LIB]`
* B/C: `[EC_R_BN_LIB]` only.

At `sign_setup` raw indices 10, 11, 12 the difference is total: `ret=0` with an
**empty error queue**. The site is `bn::limbs::grow_cleansed`
(`src/bn/limbs.rs:148`) reached through `BN_set_bit`; the failure makes
`BN_set_bit` return 0 and `ecdsa_sign_setup` returns 0, but nothing is raised.
The authority at the same logical point queues `ERR_R_MALLOC_FAILURE`.

### 5.3 Failures that abort the process (SIGABRT)

The following infallible-allocation sites abort B/C. Retained stderr:
`memory allocation of N bytes failed` and exit signal 6.

| entry point | raw idx | failing request | caller chain (symbolised) |
|---|---:|---|---|
| `do_sign` | 18 | 8 B, `Vec<u8>::push_mut` | `namemap.rs:664` ← `evp/fetch.rs:1176` ← `p256/fixed_base.rs:1308` (`draw_typed_nonce`) ← `ecdsa_ossl.rs:500` |
| `ECDSA_sign` | 18 | 8 B, same | same nonce-fetch path |
| `ECDSA_sign` | 22–26 | 8–136 B, `Vec` growth | `ec/ecdsa_ossl.rs:232` → `ec/asn1.rs:260/264` (`encode_der_dsa_sig`) |
| `sign_setup` | 21 | 32 B, `Vec<usize>::push_mut` | `ecdsa_ossl.rs:623` → `ec/smpl.rs:864` (`ossl_ec_GFp_simple_point_get_affine_coordinates`) |

The authority never aborts on a failed allocation: every A row returns an error.
This is a caller-visible regression, not a "fewer allocations" divergence. It is
recorded as a finding (§9), not fixed here.

### 5.4 Failures that are recovered

`sign_setup` raw indices 15, 16, 17 fail inside
`bn::bignum::ossl_bn_mask_bits_fixed_top` (`src/bn/bignum.rs:2201/2204/2207`)
during the nonce draw. The function returns 0, the draw is rejected by the
`BN_ucmp(r, range) < 0` test and redrawn (14 further allocations), and
`sign_setup` returns 1 with an empty error queue. The mask return value is
ignored — as it is in the authority, where the mask cannot fail because it does
not allocate. This sweep does not measure nonce distribution, so no
distributional claim is made.

---

## 6. Leak results

**Seam axis, valgrind `--leak-check=full --show-leak-kinds=definite,indirect`,
161 failing runs.** For every failing index of every subject and entry point:

* `definitely lost` delta against the same subject's no-failure baseline = **0**;
* `Invalid read` / `Invalid write` / `Invalid free` / `Mismatched free` /
  `uninitialised` / `Invalid jump` counts = **0**.

Baselines differ by subject, and the reason is a **pre-existing, failure-independent
leak in B/C**:

| subject | definitely lost on a *successful* run |
|---|---:|
| A | 0 |
| B | 32 + 8 indirect |
| C | 32 + 8 indirect |

Valgrind attributes it to `BN_value_one` called from
`ec::smpl::ossl_ec_GFp_simple_point_set_affine_coordinates`
(`src/ec/smpl.rs:826`) during `EC_KEY_new_by_curve_name`. The crate's
`BN_value_one` allocates a fresh `BigNum` (`vec![1]`) per call
(`src/bn/bignum.rs:761`), and the caller never frees it; the authority's
`BN_value_one` is a static. A dedicated probe confirms it is **per call**, not a
cache: 1 key → 32 + 8 bytes, 3 keys → 96 + 24 bytes, A → 0 at both
(`valgrind/leak-probe/{A,C}.n{1,3}.log`). This is not allocation-failure related;
it is reported because it was discovered while establishing the leak baseline.

**Raw axis.** Valgrind cannot be combined with the injection (§1.3). Two
independent screens were used: an in-process live-block delta, and a
12-iteration stress run of the same failing index. No index shows a positive
per-operation increment (`sweep.json` → `stress.per_op_leak`); the live count is
flat from the second iteration, i.e. the residual is one-time retained state
(error-stack storage), not a per-operation leak. This screen does **not** detect
use-after-free or invalid writes; that is a stated limitation, not a pass.

---

## 7. Retry / recovery evidence

* Authority: the `BN_CTX` pool-growth coordinates recover and still sign —
  `ECDSA_do_sign`/`ECDSA_do_sign_ex`/`ECDSA_sign` index 20 and
  `ECDSA_sign_setup` index 13 (§4.3). These are the rows where a successful,
  verifying signature coexists with `ERR_R_MALLOC_FAILURE` on the queue.
* B/C: sign_setup raw 15–17 recover by redrawing the nonce (§5.4).
* No other index produces a signature: every other failing row returns NULL/0.
  `allocs_after_failure` is recorded per row; it counts the library's own
  post-failure allocations (error-stack growth in particular) and is not by
  itself evidence of a retry.

---

## 8. Verdict and scope

**Claim that is supported.** For P-256 ECDSA signing through the legacy
`EC_KEY` entry points, at the **seven seam allocation coordinates B/C still
perform**, the allocation-failure behaviour of B and C is identical to the
authority in return value, output-object state, packed error codes and their
order, retry/absence of retry, and absence of leaks — with one difference: the
`ERR_R_MALLOC_FAILURE` record's file/line differs at five of the seven (§4.1).
B and C are identical to each other at **every** measured index on both axes.

**Claim that is refuted.** "Fewer allocation opportunities therefore
equivalent." Equivalence does not hold as a general statement:

1. **24 (sign), 19 (sign_setup), 31 (sign_buf) authority failure coordinates no
   longer exist for an application allocator.** At those points A fails and
   B/C succeed. That is a documented reduction (§17), with the exact caller
   consequence stated in §4.2 — not a defect, but also not equivalence.
2. **The application's allocator sees 5 allocations where the process performs
   21** (sign) and **2 where it performs 26** (sign_setup). An application that
   accounts for, or constrains, library memory through
   `CRYPTO_set_mem_functions` under-counts by 16 and 24 blocks respectively.
   For `sign_setup` the *total* heap allocation count went up, not down.
3. **On the raw heap, B/C can abort where A returns an error** (§5.3), and can
   return failure with an empty error queue (§5.2). These are caller-visible
   regressions relative to the authority.
4. **The authority's own failure quirks are not reproduced**: success with a
   stale `ERR_R_MALLOC_FAILURE` (§4.3) and success with `*siglen = (unsigned)-1`
   plus a partial buffer on a DER-encode failure (§4.4). The first cannot be
   reached because the coordinate is gone; the second is replaced on the raw
   axis by an abort.

**On the success path** no caller-visible API state differs: every success row
whose output was a well-formed signature **verified** (`ECDSA_do_verify` = 1),
including the authority's recovery rows. The only success rows that could not be
verified are the authority's `*siglen = (unsigned)-1` rows (§4.4); those are not
a usable signature and have no B/C counterpart. The difference is confined to
the allocator-visible trace, the failure coordinates, the error queue on failure,
and the leak noted in §6.

**Scope.** P-256 only; one fixed key and digest; `ECDSA_do_sign`,
`ECDSA_do_sign_ex`, `ECDSA_sign_setup`, `ECDSA_sign`; single-threaded; legacy
`EC_KEY` API (not the provider/`EVP_DigestSign` path); authority OpenSSL 3.6.4;
B/C at the digests above. Not covered: P-384/P-521, RSA/DSA, provider signing,
multi-threaded or re-entrant use, FIPS/secure-heap modes, `OPENSSL_MALLOC_FD`
traces, nonce distribution, constant-time behaviour.

---

## 9. Findings to route (not fixed in this batch)

These are measured; they are not conversion work and were not repaired here.

| # | finding | evidence | class |
|---|---|---|---|
| F1 | Per-call 40-byte leak: `BN_value_one()` allocates a fresh `BigNum` that `ossl_ec_GFp_simple_point_set_affine_coordinates` (`src/ec/smpl.rs:826`) never frees. 32+8 B per `EC_KEY_new_by_curve_name`. | `valgrind/leak-probe/C.n{1,3}.log`; every B/C baseline log | memory leak introduced by the conversion |
| F2 | **Process abort** (SIGABRT) on a failed infallible Rust allocation: `namemap.rs:664` `Vec<u8>::push` (sign index 18), `ec/asn1.rs:260/264` `Vec` growth in `encode_der_dsa_sig` (`ECDSA_sign`), `smpl.rs:864` `Vec<usize>::push` (sign_setup). A returns an error at every one. | `raw/*/*.preload.sweep.jsonl` rows with `process_status=no-run-line`; stderr trace | violates §3/§4: allocation failure must be reported, not abort |
| F3 | Failure with an **empty error queue**: `BN_set_bit` limb growth (`bn/limbs.rs:148`) makes `ECDSA_sign_setup` return 0 with no error (raw indices 10–12). | `raw/B/sign_setup.preload.sweep.jsonl` | silent failure; caller cannot distinguish causes |
| F4 | Missing `ERR_R_MALLOC_FAILURE` whenever the failed allocation is Rust-owned (only the enclosing EC/BN error is raised). | §5.2 | §17 error-queue divergence |
| F5 | Authority behaviour not reproduced: success + stale `ERR_R_MALLOC_FAILURE`; `*siglen=(unsigned)-1` + partial buffer on DER-encode failure. | §4.3, §4.4 | §17; the first is unreachable in B/C, the second is replaced by F2 |

F2 is the one that should block any `allocation-failure equivalence` claim for
the two candidate DSOs: it is a caller-visible behaviour *worse* than the
authority's, reachable by ordinary process memory pressure, and it is exactly
the class §3 says must not be handled by an abort boundary.

---

## 10. Gate

Run in the court (`openssl-rs-frc3-allocfail`, 4 GiB cap, `CARGO_BUILD_JOBS=4`):

| check | command | result |
|---|---|---|
| format | `cargo fmt --all -- --check` | **pass** (exit 0, no output) |
| lints | `cargo clippy --all-targets -- -D warnings` | **pass** (exit 0) |
| library tests | `cargo test --lib -- --test-threads=4` | **2640 passed; 0 failed; 56 ignored** — at the stated floor |

No crate source changed, and no test-only hook was added, so the gate is
unchanged from `f8c58f07`; it is recorded because the brief requires it.

---

## 11. Reproduce

```sh
export OPENSSL_RS_COURT_NAME=openssl-rs-frc3-allocfail
export OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1
export OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g
bash docker/openssl-rs-court.sh up
bash docker/openssl-rs-court.sh exec sh  evidence/frc3/alloc-failure/scripts/build.sh
bash docker/openssl-rs-court.sh exec python3 evidence/frc3/alloc-failure/scripts/sweep.py all
bash docker/openssl-rs-court.sh exec python3 evidence/frc3/alloc-failure/scripts/symbolize.py
bash docker/openssl-rs-court.sh exec python3 evidence/frc3/alloc-failure/scripts/report_data.py
```

The sweep is ~150 valgrind runs plus ~150 raw sweeps; it completed in a few
minutes at the 4 GiB cap with no OOM (`memory.events: oom=0 oom_kill=0`).

---

## 12. What this sweep cannot establish

* **It is not a `SAFE_COMPATIBLE` claim.** It is one compatibility axis
  (allocation failure) for one algorithm and four entry points.
* **The raw-heap axis cannot be combined with valgrind**, so use-after-free on
  the Rust interior is NOT_RUN; only the live-block delta and the stress screen
  were done.
* **The raw axis fails one request at a time.** It does not model sustained
  memory pressure, where several concurrent allocations fail, or partial
  `realloc` semantics.
* **The `OPENSSL_MALLOC_FAILURES` cross-check is NOT_RUN**, because the pinned
  authority is built `no-crypto-mdebug` and the crate never implemented it.
  The install-mode hook is source-equivalent to `FAILTEST`'s error path
  (`goto err` → `ossl_report_alloc_err(file, line)`), but that equivalence was
  not observed against the retained binary.
* **No claim about nonce distribution, constant-time behaviour, or
  cryptographic correctness beyond `ECDSA_do_verify` on the success rows.**
* **Provider/`EVP_DigestSign`, other curves, multi-threaded use, FIPS and secure
  heap are not covered.** The `sign_buf` raw allocation count is value-dependent
  (26 or 27), so its last index is not a stable failure coordinate.
* **B and C were measured, not diffed at source level**; their equality here is
  an allocation-behaviour measurement on two binaries, not a claim that they are
  identical in every respect (the FRC-4 changes are in `fixed_base` and
  `constant_time`, outside the allocation sites measured).

---

## 13. Post-fix — the allocation-failure batch (2026-11-29)

This section was added after the fixes. Sections 0–12 above are the pre-fix
measurement and are left unchanged.

### 13.1 Identity

| | value |
|---|---|
| source HEAD | `f8c58f07` (`staging`), plus the uncommitted source changes listed in 13.2 |
| post-fix DSO (stripped) | `court/frc4/postfix/lib/libcrypto.so.3`, sha256 `2d546e10774a1d60216836b648c4296f62ac1235eb4ad7f475a53fdd081c9072`, GNU build-id `d5353a71e6c634b94d31e4c30d11099488416c75` |
| post-fix DSO (unstripped, symbolisation subject) | `court/frc4/postfix/candidate/libcrypto.so.3`, sha256 `fb1817fd2b9144b8a280e58d84f006c31242cfff129a7958a7395c936a44ffef` |
| archive | `court/frc4/postfix-target/release/libopenssl_rs.a`, sha256 `f3d87c809c0bfd5d43cccfb8646e1af40227d1f62cbf791f3d7d9215d048b091` |
| build profile | release, `CARGO_PROFILE_RELEASE_DEBUG=1`, `CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=4`, no features/dependencies |
| measurement record | `evidence/frc3/alloc-failure/postfix/postfix-sweep.json` (driver `scripts/postfix_verify.py`) |
| gate | **2645 passed; 0 failed; 56 ignored** on the final tree (reduced test profile `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`; see `evidence/incidents/2026-11-29-2/RECEIPT.md`) |

This DSO is a measurement artefact, not a committed candidate. Its build profile
differs from subject C's (`debug = 2`); every result below is bound to the
digest above.

### 13.2 What changed

| # | change | files |
|---|---|---|
| F1 | `ossl_ec_GFp_simple_point_set_affine_coordinates` now owns the `BN_value_one()` object it passes in, refuses on a NULL one, and releases it with `BN_free` after the callee has copied it. `set_Jprojective` only reads `z`. | `src/ec/smpl.rs` |
| F2 (namemap) | the lookup key is a 63-byte stack `NameKey`; `HashMap<Vec<u8>, _>` is read through `Borrow<[u8]>`, so a lookup allocates nothing. Insertion copies the key with `try_clone_slice` before any map mutation. The pre-fix 8-byte `Vec<u8>::push` no longer exists. | `src/context/namemap.rs` |
| F2 (DER) | `encode_der_length`, `encode_der_integer` and `encode_der_dsa_sig` reserve with `try_reserve` and answer `false` on refusal. `i2d_ECDSA_SIG` turns that into `-1`; `ossl_ecdsa_sign` then returns 1 with `*siglen = (unsigned)-1`, the authority's own §4.4 shape, instead of aborting. | `src/ec/asn1.rs` |
| F2 (marks) | `BN_CTX_start` grows `marks` with `try_reserve`; a refusal poisons the frame (`unmarked_frames`), `BN_CTX_get` refuses temporaries in it, and `BN_CTX_end` unwinds the poison instead of popping an outer mark. | `src/bn/ctx.rs` |
| F2 (sibling) | `ossl_ec_GFp_simple_point_get_affine_coordinates` now rejects a NULL from **any** of its four `BN_CTX_get` calls, as `ecp_smpl.c` does; the pre-fix code checked only `z_3`. Discovered by the re-sweep (rows 22–24 used to succeed with a stale MALLOC). | `src/ec/smpl.rs` |
| F3 | the fallible helpers report `ERR_R_MALLOC_FAILURE` on refusal, so a refused `BN_set_bit` limb growth leaves the authority's error instead of an empty queue. | `src/runtime/alloc.rs`, `src/runtime/mem.rs` |
| F4 | `try_boxed`, `try_zeroed`, `try_clone_slice` and `try_reserve` report `ERR_LIB_CRYPTO`/`ERR_R_MALLOC_FAILURE` before the enclosing EC/BN error. A narrow `quiet_refusals` scope suppresses the record for the fixed-top mask's crate-only scratch, whose refusal is recovered by the nonce redraw (the authority's mask allocates nothing). | `src/runtime/alloc.rs`, `src/bn/bignum.rs` |

### 13.3 Re-swept coordinates (post-fix DSO)

Raw `LD_PRELOAD` axis, every index of every entry point. **No row aborted**:
`process_status = ok` at 20/20 (`sign`), 26/26 (`sign_setup`) and 24/24
(`sign_buf`) indices; the no-failure control at `n+1` succeeds.

| former finding | coordinate | post-fix result |
|---|---|---|
| F2 namemap | `sign` 8-byte lookup | allocation gone; `sign` raw count 21 → 20, `sign_buf` 26/27 → 24 (`sign_setup` unchanged at 26) |
| F2 DER | `sign_buf` 21–24 (the encoder's reserve calls; sizes are value-dependent) | `ret_int=1`, `*siglen=0xFFFFFFFF`, `buf_changed=0`, errors `[126615808]` — no abort; the authority's §4.4 shape |
| F2 marks | `sign_setup` 21, 32-byte mark growth | `ret_int=0`, errors `[126615808, 134742032]` (MALLOC, EC_R_EC_LIB) |
| F2 sibling | `sign_setup` 22–25, `BN_CTX_get` boxes | `ret_int=0`, errors `[126615808, 134742032]` (pre-fix these succeeded with the failure unreported) |
| F3 | `sign_setup` 10–12, 40-byte `grow_cleansed` | `ret_int=0`, errors `[126615808]` (pre-fix: empty queue) |
| F4 | every Rust-owned refusal | the first code is `126615808` at every failing row |
| recovered mask | `sign_setup` 15–17, 40/40/32-byte `ossl_bn_mask_bits_fixed_top` scratch | `ret_int=1`, errors `[]` — the quiet scope keeps the successful redraw clean |
| F1 leak | `EC_KEY_new_by_curve_name` × {1, 3}; successful `sign`, `sign_setup`, `sign_buf` | valgrind: definitely lost **0**, indirectly lost **0** at all five runs (`postfix/valgrind/`); pre-fix key creation lost 32+8 and 96+24 bytes |

**Seam-axis regression.** The seven coordinates §4.1 found identical were
re-run against A and the post-fix DSO: return values, packed codes and order are
identical at all seven (`same: true` in `postfix-sweep.json`). The fix did not
move the codes/order that already matched.

The two raw indices whose sizes differ from the pre-fix record are the intended
reductions: the namemap lookup allocation is gone, and the DER encoder now
reserves each buffer once instead of growing it (`sign_buf` is now 24
allocations at every drawn nonce, where it was 26 or 27).

### 13.4 What remains uncovered

* **The 24 / 19 / 31 authority-only seam coordinates are still absent** (§4.2).
  They are the allocations the typed path removes; their disappearance is a
  recorded reduction in failure surface, not equivalence.
* **`OPENSSL_MALLOC_FAILURES` / `OPENSSL_MALLOC_FD` are still `NOT_RUN`** — the
  pinned authority is `no-crypto-mdebug` and the crate does not implement them.
* **The raw axis still cannot be run under valgrind.** No use-after-free /
  invalid-write evidence exists for the Rust interior; only the live-block delta
  and the per-index return/error records above.
* **The authority's recovery quirks are still not reproduced.** §4.3 (success
  with a stale `ERR_R_MALLOC_FAILURE` from a `BN_CTX` pool-growth refusal) has no
  crate counterpart because the coordinate no longer exists; the crate's pool
  growth refusal is fatal and reported.
* **The recovered crate-only mask scratch still allocates.** Its refusal is
  suppressed, not eliminated: it replaces no authority allocation, so the record
  is withheld to avoid a stale error. The allocation itself remains visible on
  the raw axis.
* **The `ERR_R_MALLOC_FAILURE` record's `file`/`line` is the crate's own
  coordinate** (`crypto/bn/bn_lib.c`, line 0) for Rust-owned blocks; the
  authority's is the caller's `__FILE__`/`__LINE__`. `ERR_GET_LIB`/`ERR_GET_REASON`
  agree; a caller reading `ERR_get_error_all`'s file/line does not.
* **Unchanged scope limits:** P-256 only, one fixed key and digest, single
  threaded, legacy `EC_KEY` API; P-384/P-521, RSA/DSA, provider signing,
  multi-threaded/re-entrant use, FIPS and secure-heap, nonce distribution and
  constant-time behaviour are not covered. This is a compatibility axis, not a
  `SAFE_COMPATIBLE` or soundness claim.

### 13.5 The claim this supports

For the measured scope, the **regressions** the differential recorded are
discharged: a refused Rust-owned allocation no longer aborts the process at any
measured raw index; a refusal that fails the operation leaves
`ERR_R_MALLOC_FAILURE` before the enclosing EC/BN error; `BN_set_bit`'s growth
refusal leaves an error; and the per-call `BN_value_one` leak is gone. On the
seven shared seam coordinates the pre-existing codes and order are unchanged.

**“Allocation-failure equivalence” in the strong sense is not claimed.** The
failure surface is still smaller than the authority's at 24/19/31 seam
coordinates, the record's file/line differs, the authority's recovery quirks are
not reproduced, and the raw axis has no valgrind verdict. The supported
statement is: *on the measured P-256 ECDSA coordinates, the post-fix DSO's
allocation-failure behaviour is no worse than the authority's in the ways
measured, and the specific abort / empty-error / leak regressions are fixed.*
