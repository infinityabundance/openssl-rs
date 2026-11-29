# FRC-3 receipt — first slice: valgrind runs on the venue; memcheck over a secret path and the released CLI

## 1. Identity and venue

| field | value |
|---|---|
| item | FRC-3 of `docs/FRC-TODO.md` (relational timing safety) |
| programme | `docs/FORMAL-REFINEMENT-CERTIFICATION.md` |
| branch | `staging` (working tree; nothing committed or pushed) |
| base commit (HEAD) | `125beefb` |
| venue | development host, valgrind; one heavy command at a time |
| `free -g` before the run | `Mem: 45 22 18 0 4 23` → available **23 GiB**; `Swap: 45 28 17` → Swap free **17 GiB** |
| memory gate | no compile was needed (existing binaries used); the numbers are reported for completeness |

## 2. Tool versions

| command | result |
|---|---|
| `valgrind --version` | `valgrind-3.25.1` |
| `valgrind --tool=lackey --version` | `valgrind-3.25.1` (the `lackey` tool is present) |
| `command -v ctgrind` | `ctgrind NOT FOUND` |

## 3. Runs and results

### 3.1 Released executable — benign subcommand (clean baseline)

    valgrind --error-exitcode=1 --leak-check=full artifacts/phase2/openssl version

- exit code: **0**
- output line: `OpenSSL 3.6.4 25 Aug 2026 (Library: OpenSSL 3.6.4 25 Aug 2026)`
- memcheck summary: `ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)`
- leak summary: `definitely lost: 0`, `indirectly lost: 0`, `possibly lost: 0`,
  `still reachable: 544 bytes in 1 blocks`
- subject digest: `sha256(artifacts/phase2/openssl) =
  0f9acc5caecbb56df3dd9934bbe8ce75d426b8af76aa2f8dc522d946ea7bc050`

### 3.2 Secret path — debug test binary (memory-correctness on a masked select/cswap)

    valgrind --error-exitcode=1 --leak-check=full target/debug/deps/openssl_rs-26ef47f6d2f77d0a --exact ec::p256::tests::select_and_cswap_are_masked --test-threads=1

- exit code: **1** (via `--error-exitcode=1`, because one `possibly lost` block was reported)
- test result: `test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2665 filtered out; finished in 0.05s`
- memcheck summary: `ERROR SUMMARY: 1 errors from 1 contexts (suppressed: 0 from 0)`
- the single error: `48 bytes in 1 blocks are possibly lost`, attributed to
  `std::sync::mpmc::context::Context` in the Rust std test harness
  (`test::console::run_tests_console` → `<Channel<test::event::CompletedTest>>::recv`),
  **not** in the `ec::p256` subject code
- leak summary: `definitely lost: 0`, `indirectly lost: 0`, `possibly lost: 48 bytes
  in 1 blocks`, `still reachable: 544 bytes in 1 blocks`
- subject digest: `sha256(target/debug/deps/openssl_rs-26ef47f6d2f77d0a) =
  1f5a7eafb910bd11efe9dedc6d925c2c49e8ce154f6d8ea84e1db0881edeac15`
- the prebuilt debug test binary was **not rebuilt** in this slice; its digest is
  recorded as-is, and it is a debug-profile artifact, not the released DSO.

## 4. What memcheck does **not** establish about timing

memcheck is a memory error detector (invalid reads/writes, use-after-free, leaks).
It is **not** a leakage model and **not** a constant-time instrument. It does not
observe secret-dependent branches, memory addresses, cache state, speculation, or
latency, and it reports nothing about the relational timing property FRC-3 names.
A zero-error (or one-harness-artifact) memcheck run says **nothing** about whether
the `ec::p256` select/cswap is constant-time. ctgrind (lackey-based) and dudect are
the instruments that would be needed for the timing axis, and **ctgrind is NOT
FOUND** on this venue. No leakage model was stated and no ±timing control was run.

## 5. Verdict

`PARTIAL` first slice. valgrind 3.25.1 **runs on the venue** and reports
`ERROR SUMMARY: 0 errors from 0 contexts` for the released `openssl version`
subcommand, and the secret-path test `ec::p256::tests::select_and_cswap_are_masked`
runs `ok` under memcheck with no definite/indirect leaks (its single `possibly lost`
block is the Rust std test-harness thread-local). This establishes the memory-error
axis only; it establishes **nothing** about FRC-3's relational timing property, and
the timing instruments (ctgrind, dudect) remain absent.

## 6. `NOT_RUN`

- leakage model (each channel in/out) — not stated.
- ctgrind / dudect — absent.
- ± timing controls and residual-channel naming — `NOT_RUN`.
- a memcheck run over the released DSO's secret paths (keygen/sign/scalar-mult) —
  `NOT_RUN` (only `version` and one debug test ran).

---

## 7. Second slice (2026-11-28): in-house Welch t-test timing lab

`ctgrind` and `dudect` remain absent, so the measurement half of a relational
timing test is built in-house as `forensics/tools/timing_lab.py` (dudect-style
Welch t-test with a named leakage model, warmup, per-class tail trimming, and a
negative + positive control). It observes one scalar per operation — wall-clock
time via `time.perf_counter_ns()` — and the machine code of the artefact is
**not analysed**.

### 7.1 Leakage model (named)

| axis | value |
|---|---|
| observation | wall-clock per operation, `perf_counter_ns()`, one scalar |
| threat model | same-core, sequential, user-mode local attacker |
| in scope | aggregate latency: Welch t difference in class means |
| out of scope | cache sets, branch predictor, speculation, machine code, addresses, power/EM, OS scheduling |

A low `|t|` is **not a proof of constant time**; a high `|t|` is a *detectable*
timing difference, not necessarily a secret-dependent leak. For the subprocess
subject, process startup and file I/O sit inside the timed region and dilute the
signal.

### 7.2 Controls (must-fire / must-not-fire)

| control | verdict | t | band |
|---|---|---|---|
| negative (in-tool data-dependent loop) | `LEAK` | −21.84 | 4.5 |
| positive (in-tool fixed-cost loop) | `NO_LEAK_DETECTED` | 2.05 | 4.5 |

The detector fires on the data-dependent loop and stays quiet on the fixed-cost
loop, so the harness discriminates the class it is meant to detect.

### 7.3 Subject — `dgst -sha256` over equal-length inputs

`artifacts/phase2/openssl dgst -sha256 {path}` over 1 048 576-byte inputs,
fixed class = all-zero bytes, random class = random bytes. Digest verified first:
`0f9acc5caecbb56df3dd9934bbe8ce75d426b8af76aa2f8dc522d946ea7bc050` (matches
§3.1).

| class | n (post-trim) | mean | variance |
|---|---|---|---|
| fixed | 394 | 2 321 282 ns | 180 339 249 760 |
| random | 408 | 2 225 866 ns | 186 274 041 794 |

- **t = 3.16, band = 4.5 → verdict `NO_LEAK_DETECTED`** (below the band).
- 1 000 requested samples, warmup 25, trim 0.1, seed 42, min-samples 30.

This is a *qualified instrument result*, not a constant-time proof: `|t| < band`
means no mean difference was detected at this band; it says nothing about
cache-set, branch-predictor or speculative leakage, and the artefact's machine
code was not analysed. The small nonzero t (3.16) is consistent with
subprocess/file noise, but this harness cannot rule out a weak secret-dependent
channel below its detection sensitivity.

### 7.4 Machine load

- CPU pressure `/proc/pressure/cpu`: `some avg10=0.00 avg60=0.00 avg300=0.00`;
  `full avg10=0.00`.
- `MemAvailable` ≈ 20.0 GiB.

Machine record: `evidence/frc3/TIMING.json`.

---

## 8. Third slice (2026-11-29): measurement-integrity fix

### 8.1 Defect

The first timing-lab run executed the subject with
`subprocess.run(..., stdout=DEVNULL, stderr=DEVNULL, check=False)` and never
validated the return code. A subject that failed on every input (or emitted no
meaningful output) could therefore have produced a `CLEAN` verdict — a verdict
about nothing.

### 8.2 Fix

- **Exit-status validation.** Every subject invocation now raises
  `Refusal(TIMING_LAB_SUBJECT_FAILED)` on a nonzero exit, naming the exit code
  and the first stderr bytes. A nonzero exit is a refusal of the whole
  measurement, never a sample.
- **Output verification.** `--expect-stdout <sha256>` (or a predicate callable
  in the API) verifies the subject's stdout for a representative input of
  *both* input classes, outside the timed region. A mismatch is
  `Refusal(TIMING_LAB_OUTPUT_MISMATCH)`.
- **Raw-sample retention.** `--raw-out <path>` keeps the untrimmed per-class
  samples on disk; mean/variance/n are now reported on the raw samples, with the
  trimmed statistic reported only as a secondary sensitivity figure.

### 8.3 Verdict vocabulary

| verdict | meaning |
|---|---|
| `NO_LEAK_DETECTED` | no difference detected by this instrument under this model; **not** a constant-time claim |
| `LEAK` | `\|t\| >= band` (a detectable difference, not necessarily secret-dependent) |
| `INCONCLUSIVE` | the measurement ran but too few samples survived per class; distinct from `NO_LEAK_DETECTED` |
| `REFUSED` | a raised refusal (subject failed, output mismatch, loaded machine, bad trim); no verdict |

### 8.4 Measured subject

The measured subject is **SHA-256 over the released CLI**
(`artifacts/phase2/openssl dgst -sha256 {path}`), **not P-256 signing** and not
any secret-key operation. Its output is the digest of public input bytes. This
neither establishes nor measures constant-time behaviour for P-256 signing or
any other secret path: a `NO_LEAK_DETECTED` result for this subject is a
statement about aggregate wall-clock latency of a public-data digest under the
named model, nothing more.

## Remaining integrity gaps (2026-11-28)

**Fixed: the digest bypass.** `if expect_sha256 and digest and ...` let a `None`
digest — an executable not found at the literal path — pass without enforcing the
requested digest. The path is now resolved through `PATH` when necessary, and a
request whose digest cannot be measured is refused rather than ignored.

**Open: output verification is per class, not per operation.** The predicate runs
on one representative input per class, outside the timed region. Correct
cryptographic outputs differ between inputs, so a single stdout digest cannot
cover both classes in general; the callable predicate can, but it is currently
invoked once per class rather than on every measured sample.

**Open: sample count is not sensitivity.** `INCONCLUSIVE` is decided by a minimum
sample count, which is necessary but not sufficient: a large sample can still be
blind to a small effect. A calibrated sensitivity floor (inject a known delay of
size δ and require detection) is the missing instrument, and it is not
implemented.

Neither open item changes a verdict already recorded here: the SHA-256 subject
reported `NO_LEAK_DETECTED` under a wall-clock model, which is all that was
claimed.

---

## Real instruments (2026-11-28)

`valgrind` is present; `ctgrind` and `dudect` are **not** standalone binaries.
This project's established meaning for both (per
`courts/phase18/timing/README.md`) is: **ctgrind = stock Valgrind + the
`VALGRIND_MAKE_MEM_UNDEFINED` client request**, and **dudect = the vendored
`dudect.h`** single header. Both were therefore exercised as C harnesses linking
the shipped DSO, exactly as the phase-18 timing court does. The result is a
**real finding, not a clean pass**: both instruments detect a message-dependent
timing channel in the P-256 ECDSA signing path.

### 9.1 Tool versions and paths

| tool | version / identity | path |
|---|---|---|
| valgrind | `valgrind-3.25.1` | `/usr/bin/valgrind` |
| valgrind client-request headers | `VALGRIND_MAKE_MEM_UNDEFINED`/`_DEFINED` present | `/usr/include/valgrind/memcheck.h` (L120/L127) |
| ctgrind | no binary, no `ctgrind.h`; technique = stock memcheck + client request | harness `courts/phase18/timing/ecdsa_ct.c` (new); binary `/tmp/ecdsa_ct` sha256 `450efb247101c6668044295288ae1d41089be5088b2ae9d577b5630ea542c32b` |
| dudect | vendored `dudect.h`, commit `dc269651fb2567e46755cfb2a13d3875592968b5` (matches the `git ls-remote` HEAD at measurement time) | `courts/phase18/timing/third_party/dudect/dudect.h`; harness `courts/phase18/timing/ecdsa_dudect.c` (new); binary `/tmp/ecdsa_dudect` sha256 `7c9ccd1ed02e46b5e311f817beee263047c6d2b76f281f001cf02be61007e767` |

Network was available (a `git ls-remote https://github.com/oreparaz/dudect.git`
returned `dc269651… HEAD`), but no clone/build was needed: the vendored
`dudect.h` is already tracked in-tree at exactly that commit.

### 9.2 Artefact identity

- `sha256(artifacts/phase2/install/lib/libcrypto.so.3)` =
  `6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52` (the FRC-3
  target digest).
- `sha256(artifacts/phase2/openssl)` =
  `0f9acc5caecbb56df3dd9934bbe8ce75d426b8af76aa2f8dc522d946ea7bc050`.
- Both harnesses link `libcrypto.so.3` from the shipped tree
  (`-Wl,-rpath,…/artifacts/phase2/install/lib`); `ldd` confirms the only
  `libcrypto.so.3` is the shipped one.

### 9.3 Leakage model (named)

| axis | value |
|---|---|
| secret (tainted) | the 32-byte **message digest** passed to `ECDSA_do_sign` (class 0 = `0x00…`, class 1 = `0xff…`); marked undefined with one client request, `ecdsa_ct.c:97` |
| fixed | the P-256 **private key** (deterministic `{1..32}`) and its precomputed public key — **not** tainted |
| observed (ctgrind) | conditional jumps / moves that depend on the tainted bytes |
| observed (dudect) | per-operation `rdtsc` cycle count (dudect's `cpucycles`), Welch t-test across the two classes |
| in scope | secret-dependent control flow (ctgrind) and aggregate latency difference (dudect) |
| out of scope | cache sets / cache-line addresses, branch-predictor state, speculative execution, the compiled machine code (not analysed), power/EM, OS scheduling |
| **not tainted (residual)** | the ECDSA **nonce k** (RNG-derived via `ossl_bn_gen_dsa_nonce_fixed_top`) and the **private key d** — the actual per-signature/long-term secrets |

A branch on the message is **not**, by itself, a nonce/private-key leak: in the
standard ECDSA threat model the message digest is public. The finding below is
that the sign path's control flow depends on the message bits (and that the
difference is large enough to be statistically detected); it does **not**
demonstrate that the nonce or the private key leaks, because neither was tainted.

### 9.4 Commands (exact)

```sh
cc -O1 -g -I/usr/include/valgrind -Iartifacts/phase2/install/include \
   courts/phase18/timing/ecdsa_ct.c -L artifacts/phase2/install/lib -lcrypto \
   -Wl,-rpath,$PWD/artifacts/phase2/install/lib -o /tmp/ecdsa_ct
cc -O2 -g -Iartifacts/phase2/install/include -Icourts/phase18/timing \
   courts/phase18/timing/ecdsa_dudect.c -L artifacts/phase2/install/lib \
   -lcrypto -lm -Wl,-rpath,$PWD/artifacts/phase2/install/lib -o /tmp/ecdsa_dudect

LD_LIBRARY_PATH=$PWD/artifacts/phase2/install/lib \
  valgrind --tool=memcheck --error-exitcode=99 --leak-check=no --num-callers=24 \
  --log-file=/tmp/ecdsa_ct_ecdsa.log /tmp/ecdsa_ct ecdsa
# controls:
LD_LIBRARY_PATH=$PWD/artifacts/phase2/install/lib \
  valgrind --tool=memcheck --error-exitcode=99 --leak-check=no \
  --log-file=/tmp/ecdsa_ct_cmpcmp.log /tmp/ecdsa_ct cmpcmp
LD_LIBRARY_PATH=$PWD/artifacts/phase2/install/lib \
  valgrind --tool=memcheck --error-exitcode=99 --leak-check=no \
  --log-file=/tmp/ecdsa_ct_cmpnaive.log /tmp/ecdsa_ct cmpnaive

taskset -c 1 env LD_LIBRARY_PATH=$PWD/artifacts/phase2/install/lib \
  /tmp/ecdsa_dudect ecdsa        # 3 × 20 000 = 60 000 measurements
# controls: /tmp/ecdsa_dudect cmpcmp ; /tmp/ecdsa_dudect cmpnaive
```

### 9.5 ctgrind result — **LEAK DETECTED**

`ecdsa` (message tainted), valgrind exit `99`:

- **`Conditional jump or move depends on uninitialised value(s)` × 114**
- `Use of uninitialised value` × 4
- `ERROR SUMMARY: 124 errors from 118 contexts (suppressed: 0 from 0)`

Concentrated in the variable-time BN path, reached from
`ossl_ecdsa_simple_sign_sig` / `ecdsa_sign_setup` (and from
`openssl_rs::bn::bignum::from_bytes` → `BN_bin2bn` on the digest):
`BN_nnmod`, `BN_mod_mul_montgomery`, `BN_to_montgomery`, `BN_ucmp`,
`openssl_rs::bn::limbs::divide_fallible`,
`openssl_rs::ec::smpl::ossl_ec_GFp_simple_is_at_infinity`,
`EC_POINT_get_affine_coordinates`. These are the same `BN_FLG_CONSTTIME`-ungated
variable-time kernels the phase-18 BN court already separated out.

Controls: `cmpcmp` (CRYPTO_memcmp) → **0** errors, exit 0 (must not fire);
`cmpnaive` (early-exit comparator) → `ERROR SUMMARY: 4096 errors from 1
contexts`, exit 99 (must fire). The instrument discriminates.

### 9.6 dudect result — **LEAK DETECTED**

`ecdsa`, pinned core 1, 3 × 20 000 = 60 000 measurements, 0 sign failures:

- batch 1: `max t: +2.95, max tau: 2.09e-02 … maybe constant time`
- batch 2: `max t: +23.03, max tau: 1.62e-01, (5/tau)^2: 9.55e+02. Probably not constant time.`
- `dudect.done … state=0` (`DUDECT_LEAKAGE_FOUND`), exit 0.

Controls: `cmpcmp` → `max t +2.90`, state 1 (no leak, must not fire);
`cmpnaive` → `max t +214062.68`, state 0 (leak, must fire).

### 9.7 Verdict

`LEAK_DETECTED` by both instruments, consistently. The P-256 ECDSA signing path
through the shipped DSO (`6188dbdc…`) is **not** constant-time with respect to
the message digest: ctgrind reports 114 conditional branches on the tainted
message, and dudect detects a statistically significant timing difference
(`max |t| = 23.03`). This contradicts the relational property FRC-3 exists to
establish, so FRC-3 remains **PARTIAL**, not DONE.

**Not established, and named:** the strongest claim available is “a leak was
detected by ctgrind and dudect under the stated model” — it is **not** a claim
about the nonce k or the private key d (neither was tainted), and it is **not**
a constant-time result for any other secret. The channels NOT covered remain:
cache sets, branch-predictor state, speculation, the specific machine code, and
power/EM.

## Secret-side taint: attempted, not established (2026-11-29)

The message-digest result does not answer whether the signer branches on a
secret. This attempt asked that directly and **failed to taint the nonce**; the
failure is the result and is recorded rather than reinterpreted.

### Method

`courts/phase18/timing/nonce_taint_shim.c` interposes on `RAND_bytes` and
`RAND_priv_bytes`, calls the real function, then calls
`VALGRIND_MAKE_MEM_UNDEFINED` on the returned bytes; the nonce and everything
derived from it (`k^-1`, `r*d`, `s`) would then carry taint into memcheck.
`ecdsa_nonce_ct.c` signs with a fixed key and a constant digest, verifies the
signature **outside** the taint region, and reports.

### Measurement

| run | exit | conditional jumps | shim entered |
|---|---|---|---|
| baseline, no preload | 0 | 0 | — |
| `LD_PRELOAD=nonce_taint.so` | 0 | 0 | **no** (`nonce_shim.tainted` never printed) |

The shim was **never entered**: the shipped `libcrypto.so.3` does not call
`RAND_bytes`/`RAND_priv_bytes` through the PLT, so `LD_PRELOAD` cannot interpose
on its randomness. The nonce was therefore defined throughout, and the zero
count means *nothing was tainted*, not *nothing leaks*.

### Why the obvious alternative does not work

`ECDSA_do_sign_ex` accepts a caller-supplied `kinv` and `rp`, but OpenSSL 3's
`BIGNUM` is opaque: tainting a buffer before `BN_bin2bn` does not survive the
conversion (the function writes defined limbs), and there is no public pointer
to the limbs to taint afterwards.

### Corrections this forced

* The `ecdsa_ct.c` comment stating that tainting the digest taints "the RFC 6979
  nonce" is **wrong**. The explanation recorded here — that OpenSSL's
  `ECDSA_do_sign` "draws the nonce from its DRBG" — was itself wrong and is
  **superseded** by `## T12 secret-taint harnesses executed` below: on the
  supplied-digest arm, `ossl_bn_gen_dsa_nonce_fixed_top` (`src/bn/rand.rs`)
  derives each nonce candidate as `SHA-512(counter || zero-padded private key ||
  digest || fresh randomness)`. That construction is message- and key-bound; it
  is neither an independent DRBG draw nor RFC 6979. The message-taint result
  remains a result about the digest only.
* `nonce_taint_shim.c` and `ecdsa_nonce_ct.c` are committed as evidence of the
  attempt, not as a technique that works here.

### Status

**Not assessed.** Nonce and private-key dependence remain open. Settling them
needs either an internal-binding-aware interposer, a provider-level seam, or an
instrumented build of the crate where the nonce buffer can be marked directly.

## Path selection: the sign entry is an indirect thunk (2026-11-29)

Answered statically, and the answer explains the earlier call-graph results.

`ECDSA_do_sign` at `0x2613d0` in `libcrypto.so.3` is eight instructions:

```
2613d0: push   %rax
2613d1: mov    (%rdx),%rax          ; EC_KEY -> ...
2613d4: test   %rax,%rax
2613d7: je     2613ed              ; null -> raise_site
2613d9: mov    0x60(%rax),%rax      ; method table slot
2613dd: test   %rax,%rax
2613e0: je     2613ed
2613e2: mov    %rdx,%r8
2613e5: xor    %edx,%edx
2613e7: xor    %ecx,%ecx
2613e9: pop    %r9
2613eb: jmp    *%rax                ; tail call through the vtable
```

A breadth-first search over the direct-call graph from `ECDSA_do_sign` and from
`ECDSA_do_sign_ex` reaches **no** kernel: the path leaves through a function
pointer, so a direct-call graph cannot follow it. That is the same structural
fact FRC-6 recorded for OpenSSH, now located at the ECDSA entry itself.

**Not established:** whether the resolved pointer is the specialised P-256
implementation or the generic BN path. Settling it needs a dynamic observation of
the resolved target (an `ltrace`/`gdb` breakpoint on the loaded slot, or a
provider-level trace) at the exact artefact, which was not performed. Because the
message-taint reports land in `BN_nnmod`, `BN_mod_mul_montgomery` and
`BN_ucmp`, the generic BN arithmetic is certainly on the path; whether the
specialised kernels are also selected is unknown.

### Resolved signer (2026-11-29)

The preceding "not established" is superseded for a fresh P-256 key at the
shipped DSO. `courts/phase18/timing/resolve_signer.c` calls `EC_KEY_get_method`
on `EC_KEY_new_by_curve_name(NID_X9_62_prime256v1)` and extracts the three sign
callbacks with `EC_KEY_METHOD_get_sign`. Both accessors are exported by
`libcrypto.so.3` (`nm -D`: `EC_KEY_get_method@@OPENSSL_3.0.0` at `0x17eea0`,
`EC_KEY_METHOD_get_sign@@OPENSSL_3.0.0` at `0x17ed60`). The callbacks are local
symbols, so `dladdr` returns a filename and base but **no** `dli_sname`:

| callback | runtime pointer (one run) | offset | static name (`nm`) |
|---|---|---|---|
| `sign` | `0x7f15af2f0e30` | `0x2f0e30` | `ossl_ecdsa_sign` |
| `sign_setup` | `0x7f15af2f0f90` | `0x2f0f90` | `ossl_ecdsa_sign_setup` |
| `sign_sig` | `0x7f15af2f0fd0` | `0x2f0fd0` | `ossl_ecdsa_sign_sig` |

`ECDSA_do_sign` loads `method+0x60`, and the method at that offset equals the
`sign_sig` pointer, so the executed signer is **`ossl_ecdsa_sign_sig`** at
offset `0x2f0fd0` — the generic implementation, not a specialised P-256 entry.
That resolves the method-table target; it does not bind the debug test binary
used by the T12 harnesses, and it does not turn those counts into a claim about
the shipped DSO. Resolver output: `/tmp/resolve_signer.out`.

## T12 secret-taint harnesses executed (2026-11-29; complete counts 2026-11-29)

Three ctgrind runs (stock memcheck plus `VALGRIND_MAKE_MEM_UNDEFINED`) were
executed against the debug-profile test binary
`target/debug/deps/openssl_rs-15836397857dcb1e`, sha256
`96ed8327c491e2df2bf683361db64337ce380aa2719e5caa16f208ab5dbc1899`
(recorded as-is, **not rebuilt**). valgrind 3.19.0 in
`docker/openssl-rs-court-tools:1`, cap 4 GiB (host available 16 GiB).
Runs used `--error-limit=no --track-origins=yes --num-callers=40 --xml=yes`.

| run | tainted inputs | conditional jumps | uninitialised uses | memcheck exit | test result |
|---|---|---|---|---|---|
| `ctgrind_ecdsa_sign_taints_nonce_and_key` | private-scalar limbs; the nonce and `s` inherit the mark | 123 | 8 | 99 | `ok`, 1 passed |
| same, `CTGRIND_CONTROL=1` | as above plus a deliberate branch on a marked key limb | 124 | 8 | 99 | `ok`, 1 passed |
| `ctgrind_ecdsa_sign_ex_taints_nonce_inverse` | caller-supplied `kinv` and the private scalar | 42 | 0 | 99 | `ok`, 1 passed |

Complete `ERROR SUMMARY` lines (reconstructed from the XML `<errorcounts>` plus
the leak records; XML mode emits no text summary line):

- sign:    `ERROR SUMMARY: 344 errors from 167 contexts (suppressed: 0 from 0)`
- control: `ERROR SUMMARY: 348 errors from 168 contexts (suppressed: 0 from 0)`
- ex:      `ERROR SUMMARY: 77 errors from 76 contexts (suppressed: 0 from 0)`

The `ERROR SUMMARY` total is the `<errorcounts>` memcheck-core total plus the
leak records (sign/control: 35 possibly-lost + 1 definitely-lost; ex: 33 + 1);
the `<errorcounts>` memcheck-core totals alone are 308/131, 312/132, 43/42.
The earlier `117/7` and `42/0` figures were the truncated, error-limited view
(Valgrind's default 100-error limit); the table above is complete. Durable
evidence (the three XML files, the derived summary, build identity, and the
resolve_signer output) is under `evidence/frc3/raw/`; the manifest there names
the test binary as the `subject`, not the shipped DSO.

### Three separate populations

1. **Complete signing, tainted key.** `ctgrind_ecdsa_sign_taints_nonce_and_key`
   runs `ECDSA_do_sign` from key generation through nonce generation, `kG`,
   inversion and the final scalar arithmetic. The randomness input to
   `ossl_bn_gen_dsa_nonce_fixed_top` is defined; the private key is marked, so
   the nonce and `s` inherit the mark. Rejection/redraw of a nonce candidate is
   not exercised.
2. **Complete signing plus control.** The same population with
   `CTGRIND_CONTROL=1`, which adds an explicit branch over the marked key limbs.
3. **`_ex` final arithmetic only.** `ctgrind_ecdsa_sign_ex_taints_nonce_inverse`
   obtains `kinv`/`rp` from `ECDSA_sign_setup` *before* tainting, then marks
   `kinv` and the private scalar and calls `ECDSA_do_sign_ex`. It covers the
   final scalar arithmetic only: **not** nonce generation, **not** `kG`, **not**
   inversion. Randomness and rejection are not exercised.

### Control resolved (complete counts)

With `--error-limit=no`, `CTGRIND_CONTROL=1` adds exactly one context and one
`UninitCondition` (123 → 124), located directly in the test function's control
block (`src/ec/ecdsa_ossl.rs` L1270-1279, the `for &limb in &(*priv_key).d` loop
branching on `limb & 1 == 1`). The control-free run has 97 unique
`<stack><frame><fn>` signatures (first 12 frames); the control run has 98, and
the single control-only signature is that deliberate branch. The multiset of
per-context `<errorcounts>` counts differs by exactly one new context of
count 4 — the branch firing once per limb (4 limbs) at one deduplicated site —
which is also why the memcheck-core total rises by 4 (308 → 312) while the
context count rises by 1 (131 → 132). The negative control therefore **fires**.
The earlier "control added nothing" anomaly was an artefact of Valgrind's
default 100-error limit: both complete-sign logs were truncated to the same
error-limited view, hiding the one added context. No disassembly was needed:
the control does not add zero.

### Scope

These results apply to the **debug test binary** named above, not to the shipped
DSO `artifacts/phase2/install/lib/libcrypto.so.3` (`6188dbdc…`). They are not
evidence about the shipped artefact, and the three populations are not
interchangeable. The dudect raw population is **absent**: the FRC-3 dudect
harness (`courts/phase18/timing/ecdsa_dudect.c`) computes Welch t-statistics in
memory and prints only summary stats, so no raw per-measurement samples were
persisted in `evidence/` or `/tmp` (recorded in the raw manifest).
