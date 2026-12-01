# FRC-3 allocation-failure differential — candidate `2ec587d7`

**Question this answers.** The allocation-failure differential was last swept
against `642d3e74` (source `df5952ee`). The frozen candidate `2ec587d7` (source
`d6b0c395`) carries the item 7.7 encoder-failure decision and the BN_CTX poison
transition system, both of which touch allocation behaviour. This batch re-runs
the same two-axis differential, over all four entry points and every failure
index, against the exact stripped DSO. It adds no crate source and no test; the
driver is scratch under the gitignored `court/`.

Machine record: `evidence/frc3/ALLOC-FAILURE-2ec587d7.json`. Raw rows:
`evidence/frc3/alloc-failure/2ec587d7/raw/<subject>/`. Valgrind logs:
`evidence/frc3/alloc-failure/2ec587d7/valgrind/`.

---

## 0. Identity and digest chain

| item | value |
|---|---|
| source commit | `d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac` |
| source tree | `f6cf959b7db1307ed4af89086adff6ff6bcba14a` |
| source family root (923 inputs) | `24857a21b5e47d75a0ad315d6c40466a49a1f143a190dd2f9b1ac1c7a1bb8430` |
| cargo-index family root (31) | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` |
| packaging family root (15) | `abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a` |
| manifest root | `7e9228d29a2755130df6f619ae76a8e42e38372055123bace8e4a35ed161462f` |
| **stripped DSO (subject D)** | **`2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`** (12,421,144 B) |
| unstripped DSO | `4af90245311f17a3206d80cb8d8baaf017e592ed327117c6e68880502945c0c6` (73,255,816 B) |
| GNU build-id | `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` (identical in both forms) |
| authority (subject A) | `611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2`, build-id `5b4871ce9d78edeafc96f143d7d6697d943ad804` |

**Subject digest verified before and after.** `identity-before.json` and
`identity-after.json` are byte-equal for A, the stripped DSO and the unstripped
DSO (sha256 and build-id), and the driver refuses to write the record if they
differ. The loaded library path and its sha256 were also checked against the
table at each of the 16 baseline launches (the sweep rows inherit the same
`LD_LIBRARY_PATH` and each process reports the loaded library).

Measurement subject: the stripped DSO `2ec587d7` via `court/frc4/u1d6b0/lib`;
the unstripped DSO is the symbolisation subject for `addr2line` only. Harness
binaries are content-addressed in `build/build.binaries`:

| binary | sha256 |
|---|---|
| `alloc_failure.A` | `31ad00e9efcc56d8e92a16610f9f1ac1b0aaf70d127cfcb1b68b47fca0451358` |
| `alloc_failure.D` | `e22d69b0bfb2169b680617ce37873b74d24ffd56441cb8b8d9494e110b32a943` |
| `leak_probe.D` | `d40b8e91e1ccfce85d34507b2e5b8589298eb528ee6aaeb60116f39996d92418` |
| `alloc_preload.so` | `89f8f50c32130d1072f363b765105e7a5a990de49474c9e1c3de1edb389a8c11` |

`alloc_failure.A` and `alloc_failure.D` reproduce the digests of the previous
batch's build exactly; the interposer is rebuilt and carries a new digest.

---

## 1. Method

Identical to the retained differential (§2 of
`evidence/frc3/ALLOC-FAILURE-DIFFERENTIAL.md`), and to the `642d3e74` re-run:

* **seam axis** — `CRYPTO_set_mem_functions` installed before any allocation;
  the failure index counts non-zero `CRYPTO_malloc`/`CRYPTO_realloc` requests;
* **raw axis** — an `LD_PRELOAD` interposer on `malloc/calloc/realloc/
  aligned_alloc/posix_memalign/memalign/free`; the failed request is symbolised
  against the candidate's unstripped DSO with `addr2line`.

Entry points: `ECDSA_do_sign` (`sign`), `ECDSA_do_sign_ex` (`sign_ex`),
`ECDSA_sign_setup` (`sign_setup`), `ECDSA_sign` into a caller buffer
(`sign_buf`), with the fixed P-256 key of RFC 6979 A.2.5 and
SHA-256("sample"). Each process warms up with one successful operation. Every
sweep runs indices `1..N` **plus `N+1`** (the no-failure control). Success
controls verify (`ECDSA_do_verify`; `d2i` + verify for the buffer form).

The harness passes `NULL` `r`/`kinv` to `ECDSA_do_sign_ex` and the key's `d` is
four limbs, so none of these entries reaches the five-limb refusal.

---

## 2. Allocation counts (both axes)

| entry point | A seam | D seam | A raw | D raw | 642d3e74 seam/raw | 2d546e10 raw |
|---|---:|---:|---:|---:|---:|---:|
| `ECDSA_do_sign` | 29 | **5** | 29 | **20** | 5 / 20 | 20 |
| `ECDSA_do_sign_ex` | 29 | **5** | 29 | **20** | 5 / 20 | not measured |
| `ECDSA_sign_setup` | 21 | **2** | 21 | **26** | 2 / 26 | 26 |
| `ECDSA_sign` | 36 | **5** | 36 | **24** | 5 / 24 | 24 |

Every count was stable across 10 repetitions in both modes. Seam counts and
raw counts are unchanged from `642d3e74`; the seam request sequence is
byte-identical (size, file, line) to both `642d3e74` and the pre-fix `8e48150a`
build for **all four** entry points (`seam_install_sequence_vs_prefix` in the
machine record, 8/8 `true`).

---

## 3. Seam axis — the seven shared coordinates still match

All seven coordinates match the authority in return value and in packed error
codes **and order** (`same: true` at 7/7):

| A idx | D idx | entry | A return | D return | packed codes, in order |
|---:|---:|---|---|---|---|
| 1 | 1 | sign | NULL | NULL | `[126615808, 134742058]` |
| 10 | 2 | sign | NULL | NULL | `[126615808, 134742032, 134742058]` |
| 17 | 3 | sign | NULL | NULL | `[126615808, 134217886, 134742058]` |
| 18 | 4 | sign | NULL | NULL | `[126615808, 134217886, 134742058]` |
| 19 | 5 | sign | NULL | NULL | `[126615808, 50331782, 134217886, 134742058]` |
| 5 | 1 | sign_setup | 0 | 0 | `[126615808, 134742032]` |
| 12 | 2 | sign_setup | 0 | 0 | `[126615808, 134217886]` |

Codes: `126615808` = `ERR_LIB_CRYPTO`/`ERR_R_MALLOC_FAILURE`;
`134742019` = `ERR_LIB_EC`/`ERR_R_BN_LIB`; `134742032` = `ERR_R_EC_LIB`;
`134742058` = `ERR_R_ECDSA_LIB`; `134217886` = `EC_R_RANDOM_NUMBER_GENERATION_FAILED`;
`50331782` = `ERR_LIB_EVP`/`EVP_R_INITIALIZATION_ERROR`.

At all seven, failure is reported, the output object is NULL, no `r`/`s` or
`kinv`/`rp` escapes, and the output buffer is untouched. The previously recorded
`ERR_R_MALLOC_FAILURE` `file`/`line` divergence is unchanged and remains a
recorded §17 implementation-defined divergence: it is byte-identical at
A[1]/D[1] and A[17]/D[3]; elsewhere D reports `crypto/ec/ec_lib.c:729`,
`crypto/bn/bn_rand.c:0`, `…/digestcommon.c:0` where A reports the prefixed
authority paths and real lines. `ERR_GET_LIB`/`ERR_GET_REASON` agree at all
seven.

---

## 4. Raw axis — every index, no abort

`process_status = ok` at **all 353 measured indices** across the 16 sweeps
(A and D × four entry points × two axes), including every failing index and
every control. There is **no SIGABRT and no other abnormal exit at any index**.

Controls (`N+1`) succeed and verify at every sweep: `sign`/`sign_ex`
`ret_nonnull=1, verified=1`, empty queue; `sign_setup` `ret=1`, empty queue;
`sign_buf` `ret=1, verified=1`, `siglen=72` on both axes in the retained run
(71 on an earlier invocation) — the DER length depends on the drawn nonce.

D `sign` raw request sizes (20 requests; seam sites at 1, 11, 17, 18, 19):

`[16, 32, 32, 128, 72, 32, 40, 32, 32, 32, 48, 32, 32, 32, 40, 40, 72, 33, 216, 32]`

Outcome classes (`sign` and `sign_ex` identical; every failing row returns
NULL, writes no `r`/`s`, and has `allocs_after_failure` recorded per row):

| D raw idx | size | site | error codes |
|---:|---:|---|---|
| 1, 11, 17, 18, 19 | 16/48/72/33/216 | seam sites (`runtime/mem.rs::malloc_request`) | the seven shared sets above |
| 2, 3, 6, 9, 10, 12, 13, 14 | 32 | `runtime::alloc::try_boxed::<BigNum>` | `[MALLOC, BN_LIB]`; 9/10 append `EC_R_ECDSA_LIB` |
| 5 | **72** | `try_boxed::<BnCtx>` | `[MALLOC, BN_LIB]` |
| 4, 7, 8, 15, 16, 20 | 128/40/32/40/40/32 | `RawVecInner::finish_grow` | `[MALLOC, BN_LIB]` or `[MALLOC, ECDSA_LIB]` as unwound |

`sign_setup` (26) keeps its two seam requests at 6 (48, `EC_POINT_new`) and 13
(33, nonce KDF). Indices 10–12 are the 40-byte `grow_cleansed` refusals that
report `ERR_R_MALLOC_FAILURE` alone; 15–17 are the recovered mask scratch
(`ret=1`, empty queue, nonce redrawn); 18–26 are `try_boxed`/growth refusals
reporting `[MALLOC, EC_LIB]` (26 reports `BN_LIB`). `sign_buf` (24) is the
`sign` sequence plus four DER-encoder reserves at 21–24 (§5).

---

## 5. The serialized-failure path — item 7.7 confirmed on the DSO

The i2d decision (`RESIDUALS-FINAL.md` item 7.7) is the only behavioural change
this sweep expects. It is confirmed in both directions:

**Authority's measured bug (seam axis, A indices 30–36).** The authority's
DER/packet encoder allocation fails at `crypto/packet.c:110`/`:380` (40 B):
`ECDSA_sign` returns **1** with `*siglen = 0xFFFFFFFF` and
`ERR_R_MALLOC_FAILURE` (`126615808`) queued. The buffer is untouched at 30–34
and **partially written** at 35 (2 B) and 36 (36 B). This is the exact
success-with-bogus-length shape item 7.7 recorded.

**Candidate's fixed behaviour (raw axis, D indices 21–24).** The crate encoder
reserves through the fallible Rust allocator, so the equivalent failures are
`RawVecInner::finish_grow` at the tail of `sign_buf`:

| D raw idx | failed size | ret | `*siglen` | buffer changed | allocs after failure | error codes | status |
|---:|---:|---:|---:|---:|---:|---|---|
| 21 | 36 | **0** | **0** | 0 | 1 | `[126615808]` | ok |
| 22 | 74 | **0** | **0** | 0 | 1 | `[126615808]` | ok |
| 23 | 8 | **0** | **0** | 0 | 1 | `[126615808]` | ok |
| 24 | 72 | **0** | **0** | 0 | 1 | `[126615808]` | ok |

So on this candidate the refusal is **reported**: return 0, `*siglen = 0`, the
caller buffer untouched, `ERR_R_MALLOC_FAILURE` queued once, and no abort. This
is the deliberate §17 divergence, not incompatibility: the authority's
success-with-`UINT_MAX` is a known-vulnerability mechanism (a caller can copy
four gigabytes from an `ECDSA_size`-sized buffer) and is not reproduced.

The four encoder request sizes are value-dependent (the DER length tracks the
drawn nonce): the retained run drew `36/74/8/72`; an earlier complete invocation
of the same driver drew `37/72/8/72`, with the same return/`*siglen`/buffer/
error behaviour at all four indices. This is the run-to-run variation recorded
here, not a code difference.

**Axis asymmetry, stated explicitly.** The candidate has **no seam coordinate
for this path**: its `sign_buf` seam baseline is the same five allocations as
`sign` (none in the encoder), because the encoder's buffer is Rust-owned. The
authority's coordinate is CRYPTO-owned and therefore seam-visible. The
candidate-side confirmation is consequently raw-axis only; no seam-axis result
is claimed for item 7.7.

---

## 6. Leak results

* **Seam axis, valgrind `--leak-check=full`:** 17 failing-index runs against D
  (`sign` 5, `sign_ex` 5, `sign_setup` 2, `sign_buf` 5) plus the four no-failure
  baselines. `definitely lost` delta against the same subject's baseline = **0**
  at all 17; `Invalid read`, `Invalid write`, `Invalid free`, `Mismatched free`,
  `uninitialised`, `Invalid jump` = **0** total.
* **Per-call key-setup leak probe:** `EC_KEY_new_by_curve_name` × {1, 3} under
  valgrind → definitely lost **0**, indirectly lost **0** at both.
* **Raw axis** (cannot run under valgrind): the in-process live-block delta is
  recorded per row, and the 12-iteration stress screen (90 failing indices ×
  12 operations) shows **no** per-operation leak; the live count is flat from
  the second iteration at every index. This does not detect use-after-free.

---

## 7. What changed against `642d3e74` — all differences explained

Nothing vanished and no new failure coordinate appeared. The differences are:

| difference | scope | explanation |
|---|---|---|
| `try_boxed::<BnCtx>` **80 → 72 B** | raw sign 5, sign_ex 5, sign_setup 2 | the BN_CTX poison moved into the `used` field and the 8-byte `unmarked_frames` field was removed (`5ec57e74`, `0651ffa6`, `cfcc7b35`); same index, same symbol, same outcome — a layout change, not a coordinate change |
| `sign_buf` raw 22/24 failed size 72→74, 70→72 | encoder tail | the DER length is value-dependent and the nonce differs between runs; 21/23 are unchanged (36/8), and an earlier invocation of this driver drew `37/72/8/72` with the same outcomes |
| **`ret_int` 1→0, `*siglen` `UINT_MAX`→0 at raw 21–24** | encoder tail | the item 7.7 fix, the intended change |

Seam counts `5/5/2/5`, raw counts `20/20/26/24`, the seam sequence, and every
other per-index outcome match `642d3e74` exactly. The driver's per-index
comparison over all four raw sweeps found **8 mismatches in total**: the
`failed_size` on the shared `BnCtx` index in each of the four sweeps (4), plus
the four DER rows' return/`*siglen` change (4, two of which also carry a
value-dependent size change).
The `sign_buf` control succeeded and verified in both invocations (it drew
`siglen` 72 here and 71 earlier), which is the same value dependence.

---

## 8. Memory

| quantity | value |
|---|---|
| host `available` immediately before | **29 GiB** |
| cap (cgroup `memory.max`) | **4 GiB** = 4,294,967,296 B (`min(4g, 29g−8g)`; floor 2g met, §24.4) |
| host reserve | **≈ 28.6 GiB** (`available − peak`); `available` still 29 GiB after |
| whole-run cgroup `memory.peak` | **386,252,800 B** (0.36 GiB) |
| `RLIMIT_DATA` (per process) | 4,194,304 KiB = 4 GiB; **no `RLIMIT_DATA` abort** |
| `memory.events` | `oom 0`, `oom_kill 0`, `oom_group_kill 0` |

Court `openssl-rs-alloc2ec` (tools image, 4 GiB cap), one heavy command at a
time, `CARGO_BUILD_JOBS` N/A (no Rust build). Three driver invocations were
needed: the first completed all 16 sweeps and then aborted at a report-formatting
typo before writing JSON; the second produced a complete record; the third — the
retained one — repeated the sweep after the encoder-row filter was corrected to
stop treating the preceding BigNum growth at index 20 as an encoder request. All
three printed the same baselines and counts; only the value-dependent DER sizes
varied, as recorded in §5. No test discovery ran.

---

## 9. Gate

**`NOT_RUN`.** No crate source and no test file changed; the driver and report
helper live under the gitignored `court/` and the retained outputs are evidence.
The brief's test floor applies only to a source/test change. The gate for
`d6b0c395` is the one recorded at its own commit (`2674 passed / 0 failed / 56
ignored`); this record does not inherit it.

`evidence/frc/PACKAGE.json` was regenerated with `--write` and checked with
`--check` (exit 0); see the package receipt.

---

## 10. Reproduce

```sh
export OPENSSL_RS_SUBAGENT=1
export OPENSSL_RS_COURT_NAME=openssl-rs-alloc2ec
export OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1
export OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g
# cap = min(4g, available - 8g), floor 2g; 4g at 29g available
bash docker/openssl-rs-court.sh up

bash docker/openssl-rs-court.sh exec bash court/frc4/u1d6b0_build.sh
bash docker/openssl-rs-court.sh exec python3 court/frc4/u1d6b0_sweep.py
bash docker/openssl-rs-court.sh exec python3 court/frc4/u1d6b0_report.py
```

The sweep is 16 baselines, 353 measured processes, 140 valgrind invocations
(132 failing-index runs + 8 no-failure baselines) and the stress screen; a few
minutes at the 4 GiB cap, peak 0.36 GiB.

---

## 11. What this sweep does not establish

* It is **not** a `SAFE_COMPATIBLE` claim and not a soundness claim: one
  compatibility axis, P-256 only, four legacy entry points.
* **`OPENSSL_MALLOC_FAILURES` / `OPENSSL_MALLOC_FD` remain `NOT_RUN`** — the
  pinned authority is `no-crypto-mdebug` and the crate does not implement them.
* **The raw axis cannot run under valgrind**, so use-after-free and invalid-write
  evidence for the Rust interior is `NOT_RUN`; only the live-block delta and
  the stress screen exist.
* **The item 7.7 fix has a second call site** — the EVP provider deterministic
  entry (`ossl_ecdsa_deterministic_sign`). It is not one of the four requested
  entries and was not swept here; its behaviour rests on the committed crate
  tests, not on this DSO measurement.
* **The 24 / 19 / 31 authority-only seam coordinates remain absent** — a
  recorded reduction in failure surface, not equivalence.
* **The authority's recovery quirks are still not reproduced** (success with a
  stale `ERR_R_MALLOC_FAILURE` from a `BN_CTX` pool-growth refusal): the
  coordinate does not exist here.
* **The recovered crate-only mask scratch still allocates**; its refusal is
  suppressed, not eliminated.
* **The five-limb refusal is not exercised** by these four entries (NULL
  caller-supplied `r`/`kinv`; the crate-generated scalar is four limbs).
* **Scope limits unchanged:** one fixed key and digest, single-threaded, legacy
  `EC_KEY` API; P-384/P-521, RSA/DSA, provider signing, FIPS and secure-heap
  modes, nonce distribution and constant-time behaviour are not covered.
