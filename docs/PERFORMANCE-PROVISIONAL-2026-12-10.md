# Performance — PROVISIONAL openssl-rs vs authority (2026-12-10)

**Status: PROVISIONAL. Not a competitive result, not a frontier comparison, not a
cryptographic claim.**

This document records one same-session timing comparison of two specific
OpenSSL-3.6.4-compatible `libcrypto.so.3` builds on one machine. It exists so the
measurement is not lost, and so that the ledger entry `PERF-SPLIT` has a cited
result instead of an unmeasured gap. It does **not** establish where openssl-rs
stands against AWS-LC, BoringSSL or rustls.

## Harness

- `forensics/bench/microbench.c` — portable EVP-API microbenchmark. Public API
  only (`openssl/evp.h`, `openssl/rand.h`, `openssl/crypto.h`), one `clock_gettime(CLOCK_MONOTONIC)`
  window per operation, a 10% warm-up pass, keys/contexts/buffers created once
  outside the timed region, and return values checked so a broken build fails
  loudly instead of being timed.
- `forensics/bench/run.sh` — compiles the benchmark against a chosen
  `libdir`/`incdir` pair into a temporary directory, links the concrete
  versioned `.so` so the intended library is the recorded `DT_NEEDED`, sets an
  absolute `-Wl,-rpath`, and forwards optional per-operation iteration counts.
- Iteration counts are overridable; the counts used here are recorded below.
- Measured units: `sha256_8k` = one SHA-256 digest of 8 KiB; `aes256gcm_8k` =
  one AES-256-GCM seal + open of 8 KiB; `ecdsa_p256_sv` = one P-256 SHA-256
  sign + verify of a 64-byte message; `rsa2048_sv` = one RSA-2048 SHA-256
  sign + verify of a 64-byte message.

## Identities

| role | object | sha256 |
|---|---|---|
| openssl-rs install | `artifacts/phase2/install/lib/libcrypto.so.3` | `0ba5490f8e1a2d7b070714efd614b21fb7682a67f6e3a792091a3f37c2d7f3a9` |
| authority | `forensics/ct-rsa-crt/raw-tailsub/before/libcrypto.so.3` | `67371d7191787d1597ec40d22fa652be165fbbe2f3d18dbb7ef7732153117d57` |

- The authority object is a forensic **"before"** snapshot from
  `forensics/ct-rsa-crt/raw-tailsub/`. It is not a distribution build and it is
  not the maintained upstream artifact.
- It self-reports **OpenSSL 3.6.4** via `OpenSSL_version(OPENSSL_VERSION)`; the
  openssl-rs install is a 3.6.4-compatible build. Both objects were linked as
  3.6.4 (`DT_NEEDED` verified for each).
- The authority row was compiled against **OpenSSL 3.5.10 headers**, not 3.6.4
  headers. Both are the same 3.x ABI, so this is a like-for-like EVP measurement,
  but it is a deliberate detail of the comparison and not hidden: the header
  revision differs from the library revision on the authority side.

## Environment

- Linux `7.3.8-1-cachyos`
- GCC `16.2.1`
- Intel Core i9-13900K
- Both linked objects resolve `DT_NEEDED` `libcrypto.so.3` and self-report 3.6.4.

## Results (ops/sec)

| operation | iters | openssl-rs | authority | rs / authority |
|---|---:|---:|---:|---:|
| `sha256_8k` | 20000 | 285,414 | 285,524 | 0.9996 |
| `aes256gcm_8k` | 20000 | 276,492 | 275,667 | 1.0030 |
| `ecdsa_p256_sv` | 2000 | 1,473 | 1,484 | 0.9929 |
| `rsa2048_sv` | 500 | 1,462 | 1,479 | 0.9888 |

All four operations are within 1.2% of the authority, with the sign of the
difference mixed (two rows above, two below). This is what "parity" means here:
the two builds are indistinguishable at the granularity of this instrument.

Run-to-run variance was not characterised (single run per row); a difference of
this size is at or below the noise such an instrument can be expected to show
without repetition, calibration and a statistical treatment.

## Explicit scope and non-claims

- **PROVISIONAL** — one run, one session, one machine. Not a repeatable
  measurement protocol and not a claim of reproducibility.
- **Single-machine, same-session** comparison of two specific 3.6.4 builds.
  Nothing here transfers to another host, CPU, compiler or build configuration.
- The authority is a forensic "before" snapshot linked with 3.5.10 headers
  (same 3.x ABI), not the canonical distribution artifact.
- **Timing only.** No cryptographic-correctness claim is made or implied; the
  harness checks return codes so a broken build fails loudly rather than being
  timed, but it does not validate outputs against vectors.
- **Not** the AWS-LC / BoringSSL / rustls frontier. Those implementations were
  not built, not linked and not timed. This document says nothing about
  competitive position, and neither does `PERF-SPLIT`.
- A result this small does not distinguish "the conversion is performance-neutral"
  from "the selected operations do not exercise the converted paths". It is a
  data point, not an analysis.

## How to reproduce

openssl-rs row:

```sh
forensics/bench/run.sh artifacts/phase2/install/lib artifacts/phase2/install/include openssl-rs 20000 20000 2000 500
```

authority row (the `incdir` is the OpenSSL 3.5.10 header tree used for the
forensic snapshot; on this host `/usr/include` now holds 4.1.1 headers, so the
3.5.10 tree must be supplied explicitly):

```sh
forensics/bench/run.sh forensics/ct-rsa-crt/raw-tailsub/before "$AUTHORITY_31510_HEADERS" authority 20000 20000 2000 500
```

Each invocation prints `# libdir=`, `# incdir=`, `# cc=` and `# libfile=`
before the result rows, so the recorded run names the objects it used.

## Relationship to the ledger

- `PERF-SPLIT` (this result) is **PARTIAL**: a split-pair vs authority parity run
  exists and is cited here; the competitive frontier is still unmeasured.
- `CONS-03` (competitive performance vs OpenSSL, rustls, AWS-LC, BoringSSL)
  remains **BLOCKED**: it requires the frontier implementations and the full
  workload set, neither of which this run covers.

## Comparison to optimized OpenSSL 4.1.1 (context only)

This is a single-machine, same-session data point that contrasts the current
openssl-rs install against the host's **optimized system OpenSSL**, which ships
assembly fast paths for SHA, AES-GCM and the P-256/RSA bignum operations. It is
recorded to locate the performance frontier gap, not as a competitive result.

- openssl-rs: `artifacts/phase2/install/lib/libcrypto.so.3`,
  sha256 `0ba5490f8e1a2d7b070714efd614b21fb7682a67f6e3a792091a3f37c2d7f3a9`,
  self-reports **OpenSSL 3.6.4**.
- system: `/usr/lib/libcrypto.so.4`,
  sha256 `0948ce82b3096e9eaa070d02db18a306844c520e96f90d6d269bc9cf1d5c12df`,
  self-reports **OpenSSL 4.1.1**; headers `/usr/include` (4.1.1).

| operation | iters | openssl-rs (ops/s) | system 4.1.1 (ops/s) | rs / system |
|---|---:|---:|---:|---:|
| `sha256_8k` | 20000 | 286,962 | 317,737 | 0.9031 |
| `aes256gcm_8k` | 20000 | 278,964 | 470,873 | 0.5924 |
| `ecdsa_p256_sv` | 2000 | 1,488 | 17,506 | 0.0850 |
| `rsa2048_sv` | 500 | 1,487 | 17,495 | 0.0850 |

**Scope and non-claims.** openssl-rs is a **no-assembly build**; the system
library is not. A gap here therefore reflects missing assembly/bignum fast
paths (and, unavoidably, a 3.6.4-vs-4.1.1 version difference), and is exactly
the frontier the project must address. It is **not** a Rust-overhead
measurement and **not** a competitive claim: the two objects are different
versions and different optimizations, so the ratio cannot be attributed to
language choice. The symmetric measure of Rust overhead is the same-version
openssl-rs-vs-authority parity table above; this table only bounds the
distance to the optimized native implementation.
