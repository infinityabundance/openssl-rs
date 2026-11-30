# FRC-3 allocation-failure differential — canonical candidate `642d3e74`

**Question this answers.** The canonical candidate `6179ff38` was measured before the
last crate-source change and its allocation-failure behaviour was never swept. This
batch rebuilds the canonical candidate from `df5952ee`, reproduces it, scans it for
test seams, and runs the same two-axis allocation-failure differential the FRC-3
batch used (`evidence/frc3/ALLOC-FAILURE-DIFFERENTIAL.md`). It adds no crate source
and no test; the driver is scratch under the gitignored `court/`.

Machine record: `evidence/frc3/ALLOC-FAILURE-642d3e74.json`. Every raw row is under
`evidence/frc3/alloc-failure/df59/`.

---

## 0. Identity and digest chain

| item | value |
|---|---|
| source commit | `df5952ee512fc09400c4b36dbc6ac386002cbd87` |
| source tree | `6f1107c7432494054bd5dad83087209ff53ea05f` |
| source family root (923 inputs) | `58c6d79ada3701b0054094a9a67ec40a446678b5e7bb3b784497cc311ce1301e` |
| cargo-index family root (31) | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` |
| packaging family root (15) | `abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a` |
| manifest root (all three) | `4431f0128b2c9c0c26df3383ce3b7499f1fddc543805bc3403323f386efda2d8` |
| archive | `1429d2280508b84d2275f0c9177ce502d65e62abc25cfc4b4bca6149af3cb506` (170,687,008 B) |
| rlib | `9233c82737626cfd0b7fa8f9a0715dda7a04058839010a01ff1dc93aaaebcaae` (183,666,982 B) |
| unstripped DSO | `68e753eeaf68a9d53e7c31b231fb637f6a429475464ac864ad3815bb2c8aaf14` (73,154,584 B) |
| detached DWARF | `3f10ce9f29dd830042602464d2d8cf79201b20392f62027a3c245e20012fa63c` (63,712,064 B) |
| **stripped DSO (candidate)** | **`642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52`** (12,435,784 B) |
| GNU build-id | `d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35` (identical in unstripped, detached DWARF and stripped) |

Build: `forensics/tools/frc_canonical_build.sh`, release profile, `debug = 2`,
remapped root/target/shell, deterministic `ar`, `SOURCE_DATE_EPOCH=1609459200`,
`CARGO_BUILD_JOBS=4`, offline. Outputs are in fresh directories
`court/frc4/canddf59{,-target}` and `court/frc4/canddf59b{,-target}`; no earlier
receipt points at either.

**Sections (split/strip).** `VERIFIED`: sections removed are exactly the eight
debug sections (`.debug_abbrev`, `.debug_aranges`, `.debug_frame`, `.debug_info`,
`.debug_line`, `.debug_loc`, `.debug_ranges`, `.debug_str`); none added, none
non-debug removed. The five executable sections are identical between the
unstripped and stripped forms:

| section | sha256 (both forms) |
|---|---|
| `.init` | `8ed74c341b152dad59c63b632e97f605ce77f14f67aa8f5128feaa23fa8fc9f3` |
| `.plt` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` |
| `.plt.got` | `b3f57237cfdacefd19cd43220e93ae30f569327804ff0fce354f22a5efb856a0` |
| `.text` | `18c4d1f8d2a5d71bbb903b5427e0c399025ff5521e7d7b1eee14ff2b29c88f94` |
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` |

**Reproduction.** A second build from a different target directory reproduced the
archive, rlib, unstripped DSO, DWARF and stripped DSO byte-for-byte:
`IDENTICAL`, 10 checks, 0 mismatches (`evidence/frc4/REPRODUCTION-642d3e74.json`).
The build-id is identical in all three forms of both builds.

**The receipt was emitted by the build.** `frc_canonical_build.sh` invoked
`forensics/tools/frc_candidate_receipt.py --write` as its last step and wrote
`evidence/frc4/CANDIDATE-642d3e74.{json,md}` from the artifacts it had just
produced. The second build invoked the same script with `--reproduce-of`, wrote
`evidence/frc4/REPRODUCTION-642d3e74.json`, and filled the reproduction slot of the
recorded receipt. There was no later transcription step. The previous batch's
process change (the receipt is a build artifact) did take.

**Which source change this candidate adds.** `6179ff38` records source commit
`20468859`; between `20468859` and `df5952ee` the only crate-source change is
`44990410` (`src/ec/ecdsa_ossl.rs`, `src/ec/p256/fixed_base.rs`, the five-limb
private-scalar refusal). `df5952ee` itself is documentation only, and `20468859` is
the representation-invariance commit that `6179ff38` already contains. The sweep
below is therefore the first allocation-failure measurement of the five-limb change;
it is also a measurement of the representation-invariance commit's allocation
behaviour, which `6179ff38` carried but never swept.

---

## 1. Seam scan

`forensics/tools/frc_seam_scan.py` over the unstripped DSO, stripped DSO, archive,
the `.text` section alone and the detached DWARF names:

| subject | symtab | dynsym | strings | raw bytes |
|---|---:|---:|---:|---:|
| unstripped | 0 | 0 | 0 | 0 |
| stripped | 0 | 0 | 0 | 0 |
| archive | 0 | 0 | 0 | 0 |
| `.text` (5,322,238 B) | — | — | — | 0 |
| DWARF names | — | — | — | 0 |

Positive controls fired (`ossl_ecdsa_deterministic_sign` 1, `ECDSA_do_sign` 2,
`crypto/bn/bn_lib.c` 1); the retained test binary negative control fired
(symtab 533, strings 1572, raw 1995). Verdict `ABSENT`
(`evidence/frc4/SEAM-SCAN-642d3e74.json`).

---

## 2. Method

Identical to the retained differential (§2 of
`evidence/frc3/ALLOC-FAILURE-DIFFERENTIAL.md`), with subjects:

* **A** — pinned OpenSSL 3.6.4 authority, sha256 `611e511d…`, build-id `5b4871ce…`;
* **D** — this candidate, stripped `642d3e74…`, build-id `d4d2ffc5…`.

Two axes:

* **seam** — `CRYPTO_set_mem_functions` installed first; failure index counts
  non-zero `CRYPTO_malloc`/`CRYPTO_realloc` requests;
* **raw** — an `LD_PRELOAD` interposer on `malloc/calloc/realloc/aligned_alloc/
  posix_memalign/memalign/free`; failing request symbolised against the candidate's
  unstripped DSO with `addr2line`.

Entry points: `ECDSA_do_sign`, `ECDSA_do_sign_ex`, `ECDSA_sign_setup`, `ECDSA_sign`
(caller buffer), each with fixed P-256 key `d` (RFC 6979 A.2.5) and digest
SHA-256("sample"). Every sweep runs indices `1..N` plus `N+1` (the no-failure
control); each process warms up with one successful operation first. Success
controls verify (`ECDSA_do_verify`, and `d2i` + verify for the buffer form).

The harness passes `NULL` for the caller-supplied `r`/`kinv` of
`ECDSA_do_sign_ex`, and the key's `d` is four limbs, so **none of these four entries
reaches the five-limb refusal**. That is relevant to §7.

---

## 3. Allocation counts

| entry point | A seam | D seam | A raw | D raw | 2d546e10 raw | pre-fix 8e48150a seam / raw |
|---|---:|---:|---:|---:|---:|---:|
| `sign` | 29 | **5** | 29 | **20** | 20 | 5 / 21 |
| `sign_ex` | 29 | **5** | 29 | **20** | not measured | 5 / 21 |
| `sign_setup` | 21 | **2** | 21 | **26** | 26 | 2 / 26 |
| `sign_buf` | 36 | **5** | 36 | **24** | 24 | 5 / 27 |

Every count was stable across 10 repetitions in both modes. `sign_buf`'s raw count
is 24 at every drawn nonce (the pre-fix 26/27 value dependence is gone); its DER
buffer *sizes* remain value-dependent — sampled `siglen` 70/71/72 across five draws,
all `verified=1`, all with 24 allocations.

`ECDSA_do_sign`'s five seam coordinates are unchanged in size and source
coordinate from the differential's §3.1 table:

| D seam idx | size | coordinate |
|---:|---:|---|
| 1 | 16 | `crypto/ec/ec_asn1.c:1189` (`ECDSA_SIG_new`) |
| 2 | 48 | `crypto/ec/ec_lib.c:729` (`EC_POINT_new`) |
| 3 | 72 | `crypto/evp/digest.c:131` (nonce KDF digest context) |
| 4 | 33 | `crypto/bn/bn_rand.c:0` (nonce KDF byte buffer; line 0 is the crate's unnamed-site convention) |
| 5 | 216 | `providers/implementations/digests/digestcommon.c:0` (provider digest context) |

The full seam sequence for all four entry points is byte-identical (size, file,
line) to the pre-fix `8e48150a` build's retained baseline sequence.

---

## 4. Seam-axis differential — the seven shared coordinates

All seven match the authority in return value, output-object state and packed error
codes **in order** (`same: true` at 7/7):

| A idx | D idx | entry | A return | D return | packed codes, in order |
|---:|---:|---|---|---|---|
| 1 | 1 | sign | NULL | NULL | `[126615808, 134742058]` |
| 10 | 2 | sign | NULL | NULL | `[126615808, 134742032, 134742058]` |
| 17 | 3 | sign | NULL | NULL | `[126615808, 134217886, 134742058]` |
| 18 | 4 | sign | NULL | NULL | `[126615808, 134217886, 134742058]` |
| 19 | 5 | sign | NULL | NULL | `[126615808, 50331782, 134217886, 134742058]` |
| 5 | 1 | sign_setup | 0 | 0 | `[126615808, 134742032]` |
| 12 | 2 | sign_setup | 0 | 0 | `[126615808, 134217886]` |

The `ERR_R_MALLOC_FAILURE` record's `file`/`line` still differs at five of the seven
exactly as recorded in differential §4.1 (D: `crypto/ec/ec_lib.c:729`,
`crypto/bn/bn_rand.c:0`, `…/digestcommon.c:0`; A: the prefixed authority paths and
real lines). `ERR_GET_LIB`/`ERR_GET_REASON` agree at all seven. This is a recorded
`§17` implementation-defined divergence, not a change: the two unchanged records
(`ec_asn1.c:1189`, `evp/digest.c:131`) still match byte-for-byte.

---

## 5. Raw-axis differential

No row aborted: `process_status = ok` at all indices of all 16 sweeps
(A and D × four entry points × two axes). `sign`/`sign_ex` raw failures 1–20,
`sign_setup` 1–26, `sign_buf` 1–24. Controls (`N+1`) succeed and verify at every
sweep: e.g. D `sign` control verified 1, `sign_buf` control `ret=1`, `verified=1`,
empty queue.

D `sign` raw site inventory (20 requests; the five seam requests are 1, 11, 17, 18,
19):

`[16, 32, 32, 128, 80, 32, 40, 32, 32, 32, 48, 32, 32, 32, 40, 40, 72, 33, 216, 32]`

Failure classes (all return NULL/0; `sign_ex` is identical to `sign`):

| D raw idx | size | site | error codes |
|---:|---:|---|---|
| 1, 11, 17, 18, 19 | 16/48/72/33/216 | seam sites (`runtime/mem.rs::malloc_request`) | the seven shared/`ERR` sets |
| 2, 3, 6, 9, 10, 12, 13, 14 | 32 | `runtime::alloc::try_boxed::<BigNum>` | `[MALLOC, EC_R_BN_LIB…]` |
| 5 | 80 | `try_boxed::<BnCtx>` | `[MALLOC, EC_R_BN_LIB]` |
| 4, 7, 8, 15, 16, 20 | 128/40/32/40/40/32 | `RawVecInner::finish_grow` (fallible growth) | `[MALLOC, EC_R_*]` |

`sign_setup` (26) keeps two seam requests at 6 (48, `EC_POINT_new`) and 13 (33,
nonce KDF); indices 10–12 are the 40-byte `grow_cleansed` failures that now report
`ERR_R_MALLOC_FAILURE`; 15–17 are the recovered mask scratch (`ret=1`, empty queue,
nonce redrawn); 18–26 are `try_boxed`/growth refusals reporting `[MALLOC, EC_R_EC_LIB]`.
`sign_buf` (24) is the `sign` sequence plus four DER-encoder requests (37/74/8/72
at 21–24; sizes value-dependent).

---

## 6. Leak results

* **Seam axis, valgrind `--leak-check=full`:** 17 failing-index runs against D
  (`sign` 5, `sign_ex` 5, `sign_setup` 2, `sign_buf` 5). `definitely lost` delta
  against the same subject's no-failure baseline = **0** at all 17; `Invalid read`,
  `Invalid write`, `Invalid free`, `Mismatched free`, `uninitialised`, `Invalid
  jump` = **0**. (Authority reference: 115 runs, delta 0.)
* **Per-call key-setup leak probe:** `EC_KEY_new_by_curve_name` × {1, 3} under
  valgrind → definitely lost **0**, indirectly lost **0** at both. The pre-fix
  `BN_value_one` per-call leak remains fixed.
* **Raw axis** (cannot run under valgrind): in-process live-block delta and the
  12-iteration stress screen show **no** per-operation leak at any index; the live
  count is flat from the second iteration. This does not detect use-after-free; that
  remains `NOT_RUN`.

---

## 7. New or vanished coordinates — none

The five-limb refusal (`44990410`) returns **before** `BN_mod_mul_montgomery` and
allocates nothing, exactly where the authority returns before its own `BN_CTX`
work. The representation-invariance change (`20468859`) altered divisor/modulus
handling but not an allocation site. Observation confirms both:

* seam counts `5 / 5 / 2 / 5` are unchanged from the pre-fix `8e48150a` build and
  from `2d546e10`;
* raw counts `20 / 20 / 26 / 24` equal `2d546e10` (`20 / 26 / 24`; `sign_ex` was not
  measured there) and the pre-fix seam counts;
* the seam sequence is byte-identical to `8e48150a` for all four entry points;
* per-index outcomes match `2d546e10` at **every** `sign` and `sign_setup` index
  (return value, object state, error code sequence, `failed_size`); the only
  `sign_buf` differences are the value-dependent DER lengths (74/72 vs 72/70 B at
  indices 22/24; `siglen` 72 vs 71 at the control), which the five-draw sample above
  shows vary between draws of the *same* candidate.

**One limit on that comparison.** `postfix_verify.py` retained `2d546e10`'s counts
and per-index outcomes but not its baseline site-size sequence, so the size-by-size
sequence is compared against `8e48150a` (identical for the seam axis) and against
the counts/outcomes for `2d546e10`. No new coordinate was found; a size-only change
at a raw index would appear as a `failed_size` mismatch, and none appears outside
the value-dependent DER rows.

Therefore: **neither of the last two source changes added or removed an allocation
failure coordinate on the measured entry points**, and none vanished.

---

## 8. Memory

Reported as four separate quantities (plus `RLIMIT_DATA`):

| quantity | value |
|---|---|
| host `available` immediately before | **11 GiB** |
| cap (cgroup `memory.max`) | **3 GiB** = 3,221,225,472 B (`min(4g, 11g−8g) = 3g`; floor 2g met) |
| host reserve | **≈ 8.4 GiB** (`available − peak`); `available` still 11 GiB after the work |
| build #1 observed peak (sampled) | 2,413,604,864 B (2.25 GiB) |
| build #1 cgroup `memory.peak` | 2,437,300,224 B (2.27 GiB) |
| build #2 observed peak (sampled) | 2,659,975,168 B (2.48 GiB) |
| build #2 cgroup `memory.peak` | 2,687,414,272 B (2.50 GiB) |
| whole-run cgroup `memory.peak` (includes valgrind sweep) | 2,766,864,384 B (2.58 GiB) |
| `RLIMIT_DATA` (per process) | 4,194,304 KiB = 4 GiB; **no `RLIMIT_DATA` abort** |
| `memory.events` | `oom 0`, `oom_kill 0`, `oom_group_kill 0` |

The court was dedicated (`openssl-rs-frc4df59`, tools image, 3 GiB cap), one heavy
command at a time, `CARGO_BUILD_JOBS=4`. Swap on the host was full (45/45 GiB) and
is recorded as an independent risk, not as something this run consumed.

---

## 9. Gate

**`NOT_RUN`.** No crate source and no test file changed. The sweep driver
(`court/frc4/df59_sweep.py`) and its analysis/report helpers live under the
gitignored `court/`; the retained outputs are evidence only. The brief's
`2,660 / 0 / 56` floor applies only if a test-only or source change is made, and
none was. The last committed gate for this source is the `44990410` commit's
`2660 / 0 / 56`; it was not re-run here and is not claimed.

`evidence/frc/PACKAGE.json` was regenerated with `--write` and verified with
`--check` (exit 0); see the package receipt.

---

## 10. Reproduce

```sh
export OPENSSL_RS_SUBAGENT=1
export OPENSSL_RS_COURT_NAME=openssl-rs-frc4df59
export OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1
export OPENSSL_RS_COURT_MEM=3g OPENSSL_RS_COURT_MEMSWAP=3g
bash docker/openssl-rs-court.sh up

# build 1 (emits evidence/frc4/CANDIDATE-642d3e74.{json,md})
bash docker/openssl-rs-court.sh exec bash forensics/tools/frc_canonical_build.sh \
  df59 /work/court/frc4/canddf59 /work/court/frc4/canddf59-target \
  --receipt-dir /work/evidence/frc4

# build 2 (reproduction; fills the slot and writes REPRODUCTION-642d3e74.json)
bash docker/openssl-rs-court.sh exec bash forensics/tools/frc_canonical_build.sh \
  df59b /work/court/frc4/canddf59b /work/court/frc4/canddf59b-target \
  --receipt-dir /work/court/frc4/canddf59b/receipts \
  --reproduce-of /work/evidence/frc4/CANDIDATE-642d3e74.json \
  --reproduce-out /work/evidence/frc4

# seam scan
bash docker/openssl-rs-court.sh exec python3 forensics/tools/frc_seam_scan.py \
  --candidate-dir /work/court/frc4/canddf59/candidate \
  --archive /work/court/frc4/canddf59-target/release/libopenssl_rs.a \
  --control /work/court/frc4/canon2-gate-target/debug/deps/openssl_rs-ee91ddf4ed8eb229 \
  --out /work/evidence/frc4/SEAM-SCAN-642d3e74.json

# differential: build alloc_failure.D + leak_probe.D against court/frc4/canddf59/lib,
# then run court/frc4/df59_sweep.py (mirrors alloc-failure/scripts/sweep.py).
# ~16 sweeps, 132 valgrind runs + 205 stress runs; a few minutes at the 3 GiB cap.
```

---

## 11. What this sweep does not establish

* It is **not** a `SAFE_COMPATIBLE` claim and not a soundness claim: one
  compatibility axis (allocation failure), P-256 only, four legacy entry points.
* `OPENSSL_MALLOC_FAILURES` / `OPENSSL_MALLOC_FD` remain `NOT_RUN` (authority is
  `no-crypto-mdebug`; the crate does not implement them).
* The raw axis cannot be combined with valgrind, so use-after-free / invalid-write
  evidence for the Rust interior is `NOT_RUN`; only the live-block delta and the
  stress screen exist.
* The 24 / 19 / 31 authority-only seam coordinates remain absent — a recorded
  reduction in failure surface, not equivalence.
* The five-limb refusal itself is not exercised by these four entries (the harness
  supplies `NULL` `r`/`kinv`, and the crate-generated scalar is four limbs). Its
  allocation-neutrality is established by its position before
  `BN_mod_mul_montgomery` and by the absence of any count/sequence change, not by a
  failure injected inside the refusal.
* P-384/P-521, RSA/DSA, provider signing, multi-threaded/re-entrant use, FIPS and
  secure-heap modes, nonce distribution and constant-time behaviour are not covered.
* No claim is made about `2d546e10`'s baseline size sequence (not retained); the
  per-index outcome comparison and the byte-identical seam sequence are the
  evidence available.
