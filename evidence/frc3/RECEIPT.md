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
