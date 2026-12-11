# Performance frontier — same-run ABBA A/B, 2026-12-11

**Status: two same-run candidate-vs-release A/B measurements, medians over an
ABBA schedule, timing only. Not a competitive verdict beyond the six operations
below; not a correctness, security or constant-time claim.**

This record supersedes the cross-run attribution in
`docs/PERFORMANCE-FRONTIER-RUN-497cad836.md` for speedup attribution: from
`cca756bad` the workflow benchmarks the candidate and the release asset **on the
same host in the same job**, so a candidate/release ratio no longer spans runs.

## Method

The harness (`forensics/bench/microbench.c`, workflow
`.github/workflows/perf-frontier.yml`, both changed at `cca756bad`) measures, in
candidate mode with an asset tag:

- **ABBA order across three rounds — six samples per subject.** The four
  orderings `A B B A` are interleaved, so a monotonic first-order drift (thermal,
  frequency, cache warm-up, noisy-neighbour) affects both subjects nearly
  equally instead of biasing whichever runs second. A fixed candidate-then-
  release order would fold that drift into the ratio; ABBA cancels it to first
  order.
- **Per-subject digest verification.** Each subject carries its own expected
  `libcrypto.so.3` sha256, and each result file is checked against the digest of
  the library that was actually loaded. A mismatch, or a `cpu_class`
  disagreement between the two result files, fails the job. A number without its
  loaded-DSO digest is not attributable.
- **Medians, not means**, so one interrupted sample cannot move a row.
- The RSA signature-length guard, the SHA-256 KAT, CPU affinity and the
  three-repetition median are unchanged.

`cpu_class` is derived by the harness from the recorded feature fields:
`avx512_vaes` (VAES + AVX-512F), `avx2_vaes`, `aesni`, `portable`. Both runs
below recorded `avx512_vaes`. The harness prints vendor, model, logical count and
explicit `vaes`, `vpclmulqdq`, `avx512f`, `avx512vl`, `avx2`, `aes`, `pclmulqdq`,
`sha_ni`, `bmi2` flags, and writes the same identity to `cpu-identity.json` and
the step summary.

## Run identity

| field | run `48723341829` | run `48727242261` |
|---|---|---|
| dispatched commit | `cca756bad` | `cc603bf31` |
| CPU | INTEL XEON PLATINUM 8573C | AMD EPYC 9V45 |
| `cpu_class` | `avx512_vaes` | `avx512_vaes` |
| candidate `libcrypto.so.3` | — | `f5f99035…` |
| release `libcrypto.so.3` | — | `c98ebb0a…` (v0.0.66 asset) |
| loaded-DSO digests | verified per subject | verified per subject |
| repetitions | 3 rounds × 6 samples (ABBA) | 3 rounds × 6 samples (ABBA) |
| units | ops/sec | ops/sec |

Run `48723341829` is the run that contained the **first** RSA attempt (see
below); it is included because it is the Intel-class A/B measurement, not
because it is the accepted RSA candidate.

## Results — candidate vs release

Ratio is candidate / release. SHA-256 is one 8 KiB digest; AES-256-GCM is one
seal **and** one open of 8 KiB; ECDSA/RSA rows are a single sign or verify.

### Run `48723341829` — Intel Xeon Platinum 8573C (`avx512_vaes`)

| operation | candidate | release | cand / rel |
|---|---:|---:|---:|
| `sha256_8k` | 155,862 | 156,005 | 0.999 |
| `aes256gcm_8k` | 224,463 | 156,583 | 1.434 |
| `ecdsa_p256_sign` | 4,207 | 4,202 | 1.001 |
| `ecdsa_p256_verify` | 1,605 | 1,017 | 1.578 |
| `rsa2048_sign` | 880 | 877 | 1.003 |
| `rsa2048_verify` | 5,737 | 15,282 | **0.375** |

The RSA-verify row is the first-attempt regression described below. System
OpenSSL AES-256-GCM was 648,702 ops/sec on this host, so candidate/system was
0.346.

### Run `48727242261` — AMD EPYC 9V45 (`avx512_vaes`)

| operation | candidate | release | cand / rel | system OpenSSL | cand / system |
|---|---:|---:|---:|---:|---:|
| `sha256_8k` | 180,254 | 180,782 | 0.997 | 244,267 | 0.738 |
| `aes256gcm_8k` | 236,371 | 200,107 | 1.181 | 1,018,874 | 0.232 |
| `ecdsa_p256_sign` | 5,781 | 6,336 | 0.912 | 66,207 | 0.087 |
| `ecdsa_p256_verify` | 2,156 | 1,393 | 1.548 | 23,843 | 0.090 |
| `rsa2048_sign` | 1,159 | 1,158 | 1.001 | 4,815 | 0.241 |
| `rsa2048_verify` | 30,361 | 21,433 | 1.417 | 71,272 | 0.426 |

RSA verify is now **1.417× the release** rather than the 0.375× of the first
attempt; the bit-granular core is the correction.

## AES-256-GCM: the ratio is CPU-class dependent

| host / run | candidate | system OpenSSL | cand / system |
|---|---:|---:|---:|
| earlier host, run `48674683599` (`497cad836`) | 163,765.78 | 216,881.00 | 0.755 |
| Intel Xeon Platinum 8573C, run `48723341829` | 224,463 | 648,702 | 0.346 |
| AMD EPYC 9V45, run `48727242261` | 236,371 | 1,018,874 | 0.232 |

The candidate/release ratio stayed between **1.18 and 1.43** across those runs,
so the change is not a candidate regression; it is that system OpenSSL scales far
harder on an AVX-512 VAES host than the no-assembly candidate does. The AVX-512
gap is real and is the next AES target. It is not simply a 256-bit-vs-512-bit
question: on that host BoringSSL's 256-bit kernel measured about 1.02M ops/sec
against OpenSSL's about 1.02M, so a 256-bit path is not the whole story there.

**Per-CPU-class sentence (canonical form):** the AES-256-GCM ratio against
system OpenSSL is CPU-class dependent: 0.755 on the earlier `497cad836` host
(candidate 163,765.78 vs system 216,881.00 ops/sec), 0.346 on the Intel Xeon
Platinum 8573C (candidate 224,463 vs system 648,702), and 0.232 on the AMD EPYC
9V45 (candidate 236,371 vs system 1,018,874), while the candidate/release ratio
stayed between 1.18 and 1.43 across those runs.

## RSA-2048 verify: a preserved negative result and its correction

**Diagnosis.** Verify was measured at 0.25× of OpenSSL while sign was 0.48×, even
though verify's exponent is the public 65537. The cause was mechanical: with no
`BN_FLG_CONSTTIME` flag, the unflagged dispatch took the variable-time
`mod_exp_core`, which for **each exponent bit** performs a schoolbook multiply of
up to 64 limbs, a full 2048-bit division and a fresh allocation. Signing never
touches that path; it uses CRT with two fixed-pattern Montgomery exponentiations.

**Attempt 1 — limb-granular ladder (`802c7f395`).** The unflagged dispatch was
routed through the constant-time arm's Montgomery ladder, with the width taken
from the exponent's whole-limb length. Being precise: the ladder is
limb-granular, so for `e = 65537` it still performed **64 squarings**, not 17.
What disappeared was the per-bit full-width division and its allocation. It
regressed verify to **5,737** ops/sec in run `48723341829` — **0.375× the
release's 15,282**, i.e. about 2.7× slower. It was reverted at **`958e0d8f0`**.
The negative result is preserved here, not hidden.

**Attempt 2 — bit-granular Montgomery core (`cc603bf31`).** This iterates the
exponent's bits: `e = 65537` costs **16 squarings + 1 in-loop multiply + 2
conversion multiplies = 19 Montgomery multiplies**, with no full-width division.
Measured locally before landing, over 20,000 iterations of a 2048-bit
public-exponent modexp on a fixed odd modulus:

| path | ns/op |
|---|---:|
| existing `mod_exp_core` | 35,770 |
| new bit-granular, unprepared | 21,380 (1.67×) |
| new bit-granular, prepared domain | 18,642 (**1.92×**) |

The change was kept only because it cleared the 1.3× bar set in advance. In CI it
now measures **30,361 vs 21,433 (1.417× the release)** in run `48727242261`. The
constant-time branch is untouched: any `BN_FLG_CONSTTIME` operand still takes the
existing fixed-width limb-granular ladder; the new path is variable-time and is
selected only by the existing public/secret dispatch predicate.

## ECDSA sign: a repeat-needed observation, not a regression

Candidate/release for `ecdsa_p256_sign` was **1.001** in run `48723341829` and
**0.912** in run `48727242261`. The sign path was not changed by any commit in
this interval, so the 9% difference is **not attributable** to a code change. It
is recorded as a repeat-needed observation, not a regression; a third A/B would
be needed before drawing any conclusion.

What *is* attributable and reproducible is ECDSA **verify**: 1.578 and 1.548 in
the two runs, a candidate improvement against the release. Verify and sign remain
far from system OpenSSL (0.087–0.090 and 0.090 for verify/sign on the EPYC); the
P-256 optimisation reduces an algorithmic cost and does not close the
field-arithmetic gap.

## What this does not establish

- **One or two hosts per CPU class.** Two runs on two `avx512_vaes` hosts do not
  characterise `avx2_vaes`, `aesni` or `portable` classes, and do not establish
  run-to-run variance. The ratios, not the absolute ops/sec, are the comparable
  quantity; absolute numbers move with the host.
- **No TLS-level comparison.** This is a primitive table. Handshake, record-layer
  and protocol costs are not measured, and nothing here speaks to TLS
  throughput.
- **rustls is not applicable as a column.** Its default crypto backend is
  `aws-lc-rs`, so a primitive-level “rustls” column would measure AWS-LC, not
  rustls. A rustls comparison must be a separate TLS-handshake measurement.
- **Timing only.** No correctness, security or constant-time result; no symbol is
  promoted, no `SAFE_COMPATIBLE` or `SAFETY_DISCHARGED` claim is made, and a
  faster row is not evidence of a sound implementation.
- The earlier AES-256-GCM and ECDSA-verify figures from run `48674683599`
  (`497cad836`) are cross-run and are cited only to show the CPU-class spread,
  not as a same-run attribution.

## Relationship to the ledger

- `CONS-03` remains **PARTIAL**: same-run A/B now exists, but rustls still needs a
  separate TLS-handshake measurement and the remaining CPU classes are
  unmeasured.
- `PERF-SPLIT` remains **PARTIAL** and gains these two same-run A/B measurements;
  its split-default parity scope is unchanged.
- `SESSION-TODO-2026-12-11.md` items 1–5 are closed by `cca756bad`,
  `802c7f395`/`958e0d8f0` and `cc603bf31`.

## How to reproduce

```sh
gh workflow run perf-frontier.yml --ref staging -f subject=candidate -f asset_tag=v0.0.66
```

Read the uploaded artifact `perf-frontier-<run_id>`: `results-*.txt` and
`cpu-identity.json` carry the load-time digests and the CPU class.
