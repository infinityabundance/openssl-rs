# Performance frontier run — openssl-rs vs AWS-LC (2026-12-10)

**Status: one run, approximate ratios, timing only. Not a competitive verdict
beyond the operations listed. Not a correctness claim.**

> **CORRECTION (2026-12-10): every `rsa2048_sv` figure and every RSA ratio in
> this document is WITHDRAWN.** A benchmark defect was found after these runs:
> the RSA loop reused a shared `EVP_MD_CTX`, so it silently executed the stale
> ECDSA path and produced ECDSA-sized signatures (`siglen` 70/72, not the
> RSA-2048 `siglen=256`). Every `rsa2048_sv` number here therefore measured
> ECDSA, not RSA — which is why the RSA figures tracked ECDSA to ~0.1%. The
> corrected harness uses a **fresh `EVP_MD_CTX` per benchmark**, **splits sign
> and verify**, and **enforces `siglen=256` for RSA**; corrected RSA numbers
> will replace the withdrawn ones. SHA-256, AES-256-GCM and ECDSA rows are
> unaffected and remain valid. **Do not cite any RSA figure or ratio below
> until it is replaced.**

This documents the first **competitive** (openssl-rs vs an external
implementation) measurement produced by the `perf-frontier` lane, GitHub Actions
run **48531211446** on `ubuntu-latest`, artifact
`perf-frontier-48531211446`. It supplements — and does not replace — the
same-version openssl-rs-vs-authority parity run in
`docs/PERFORMANCE-PROVISIONAL-2026-12-10.md`.

## What ran, and in what identity

| role | identity | tool |
|---|---|---|
| openssl-rs | v0.0.66 published `libcrypto` `c98ebb0a…` | `forensics/bench/microbench.c` |
| AWS-LC | commit `0438d589070365794b6e6c70a7f5fbc6c0fc8748` | its own `bssl speed -json` |
| BoringSSL | commit `e03ce00244c9e38f60a52245d3c8a4e4669780ea` | its own `bssl speed -json` |

- The openssl-rs column is the **minimum-optimisation (no-assembly) build**
  published in the v0.0.66 release assets, measured through the repo's own
  portable EVP microbenchmark.
- The competitor columns come from **their own** benchmark binaries. They are
  different programs from ours, with their own loop structure, filters and JSON
  schemas.
- One pinned upstream commit per competitor, one run per data point, one shared
  CI runner class. Run-to-run variance was not characterised.

## Results (approximate)

openssl-rs figures are ops/sec from the pinned run:

- `sha256_8k` **191,832 ops/s**
- `aes256gcm_8k` **214,180 ops/s** (unit = one seal **and** one open of 8 KiB)
- `ecdsa_p256_sv` **1,217 ops/s** (unit = one sign **and** verify pair)
- `rsa2048_sv` **WITHDRAWN** — recorded 1,224 ops/s, but this was an ECDSA
  measurement (shared-`EVP_MD_CTX` bug; see correction above), not RSA.

AWS-LC figures are derived from its reported call counts over ~1-second
windows:

| AWS-LC operation | calls / µs | ≈ ops/s |
|---|---:|---:|
| SHA-256 8192 B | 265,000 / 1,001,951 | 264,484 |
| EVP AES-256-GCM encrypt 8192 B | 2,443,250 / 1,000,013 | 2,443,218 |
| EVP AES-256-GCM decrypt 8192 B | 2,405,000 / 1,000,008 | 2,404,981 |
| RSA-2048 signing | 5,180 / 1,030,472 | 5,027 |
| RSA-2048 verify (same key) | 88,000 / 1,010,901 | 87,051 |
| ECDSA | — | no match (filter token selected nothing) |

### Ratios, with their units stated

| operation | openssl-rs | AWS-LC | rs / AWS-LC | AWS-LC ≈ |
|---|---:|---:|---:|---:|
| SHA-256, 8 KiB | 191,832 | 264,484 | **≈0.73** | **≈1.38×** |
| AES-256-GCM, 8 KiB, per single direction | ≈428,360¹ | 2,443,218 | **≈0.18** | **≈5–6×** |
| RSA-2048 signing — **WITHDRAWN** | 1,224² | 5,027 | ~~**≈0.24**~~ | ~~**≈4.1×**~~ |

¹ openssl-rs reports a **seal+open pair**; halving it gives a per-direction
figure of ≈428k/s. **This is not a directly comparable unit**: AWS-LC's number
is encrypt-only. The ≈5–6× figure is therefore an order-of-magnitude
description, not a measurement of the same operation count.

² openssl-rs reports a **sign+verify pair**; AWS-LC's 5,027 is signing only.
Because the pair rate overstates the number of signs per second by roughly a
factor of two at most, ≈0.24 would be an **upper bound** on openssl-rs's
relative sign throughput — the gap is *at least* ≈4.1×, not smaller. **But this
entire RSA comparison is withdrawn:** the openssl-rs RSA loop ran the ECDSA
path (shared-`EVP_MD_CTX` bug), so both 1,224 and ≈0.24 are ECDSA artefacts.

SHA-256 is the only row with matching units (one 8 KiB digest per operation) and
is the ratio to quote without a unit caveat.

## What is not measured

- **BoringSSL** — at commit `e03ce002…` its `bssl` binary exposes no `speed`
  subcommand (it printed a usage dump and produced no data). **MISS**, not a
  zero and not a result.
- **ECDSA** — AWS-LC's `-filter` token matched no test, so no AWS-LC ECDSA
  figure exists to compare against openssl-rs's 1,217/s pair.
- **rustls** — not attempted. No harness was built for it in this run.
- **OpenSSL 4.x as a competitor** — not part of this lane; the same-version
  authority comparison lives in `docs/PERFORMANCE-PROVISIONAL-2026-12-10.md`.

## Interpretation, bounded

The ≈1.4× SHA/gap and the larger AES-GCM and RSA-sign gaps are **consistent
with** openssl-rs being a no-assembly build: the SHA compression function,
AES-GCM (AES-NI / GHASH) and the bignum Montgomery/CRT paths in AWS-LC are
hand-optimised assembly, while this openssl-rs build compiles portable (or
Rust) implementations. That is a hypothesis that fits the data; this run does
not isolate the cause, and the two tools differ in structure as well as in
optimisation. **The RSA-sign part of this paragraph is withdrawn** — those
figures measured ECDSA (shared-`EVP_MD_CTX` bug); only the SHA and AES-GCM
gaps remain valid here.

Nothing here should be read as:

- a claim that openssl-rs is "N× slower" in general;
- a claim about any operation not listed;
- a correctness, security or constant-time result;
- a statement about rustls or BoringSSL performance, which were not measured.

## How to reproduce

```sh
gh workflow run perf-frontier.yml --ref staging
```

The workflow is **dispatch-only and non-gating**: it is not a required check and
never blocks a merge. Results are read from the uploaded artifact
`perf-frontier-<run_id>`; it does not compare or adjudicate for you.

## Relationship to the ledger

- `CONS-03` (competitive performance vs OpenSSL, rustls, AWS-LC, BoringSSL) moves
  **BLOCKED → PARTIAL**: a real AWS-LC comparison now exists at pinned
  identities, but BoringSSL (different harness required), rustls and run-to-run
  variance remain outstanding.
- `PERF-SPLIT` gains this comparison as additional evidence; its own scope
  (split-default build, same-version parity) is unchanged.

## Like-for-like three-column comparison (run 48542713996)

**Same harness, same runner, one run per point, timing only.** A later
`perf-frontier` run, GitHub Actions run **48542713996** on `ubuntu-latest`
(artifact `perf-frontier-48542713996`), measured all three libraries through the
repo's own `forensics/bench/microbench.c`. The three columns therefore share one
program, one loop structure and one unit definition — unlike the mixed-tool
comparison above. This run supersedes that run's BoringSSL `MISS` and its
missing AWS-LC ECDSA row.

| column | identity | build |
|---|---|---|
| openssl-rs | v0.0.66 `libcrypto` `c98ebb0a…` | repo microbenchmark |
| BoringSSL | commit `e03ce002…` | `-DMB_NO_OPENSSL3` |
| AWS-LC | commit `0438d589…` | `-DMB_NO_OPENSSL3` |

Units, identical for all three columns:

- `sha256_8k` — one 8 KiB digest per operation.
- `aes256gcm_8k` — one seal **and** one open of 8 KiB per operation.
- `ecdsa_p256_sv` — one sign **and** verify pair per operation.
- `rsa2048_sv` — **WITHDRAWN** (shared-`EVP_MD_CTX` bug: this loop measured ECDSA, not RSA).

Raw ops/sec (one run per point):

| operation | openssl-rs | BoringSSL | AWS-LC |
|---|---:|---:|---:|
| `sha256_8k` | 191,326 | 225,674 | 224,887 |
| `aes256gcm_8k` | 197,436 | 838,988 | 798,808 |
| `ecdsa_p256_sv` | 1,037 | 14,349 | 14,766 |
| `rsa2048_sv` — **WITHDRAWN** | 1,036 | 2,006 | 14,727 |

Derived ratios (openssl-rs relative to each peer), rounded to 2–3 significant
figures:

| operation | rs / BoringSSL | rs / AWS-LC |
|---|---:|---:|
| `sha256_8k` | ≈0.85 | ≈0.85 |
| `aes256gcm_8k` | ≈0.24 | ≈0.25 |
| `ecdsa_p256_sv` | ≈0.072 | ≈0.070 |
| `rsa2048_sv` — **WITHDRAWN** | ~~≈0.52~~ | ~~≈0.070~~ |

BoringSSL / AWS-LC for RSA-2048 was reported as ≈0.14, but this is
**withdrawn**: the RSA loop measured ECDSA (shared-`EVP_MD_CTX` bug), so this
comparison is not an RSA measurement. (For context only: BoringSSL's RSA is
deliberately conservative, AWS-LC's heavily optimized.)

Bounded interpretation:

- Same harness and units, same runner; one run per point, so run-to-run
  variance is not characterised.
- Timing only. This is **no correctness claim**, and **not a competitive verdict
  beyond these four operations**.
- The gaps — AES-GCM **~4×**, ECDSA-P256 **~14×** — are consistent with this
  no-asm build's missing assembly/bignum fast paths; SHA-256 is within **~15%**.
- rustls is a **TLS stack, not a libcrypto**, so a primitive-level column does
  not apply to it; a TLS-handshake comparison would be a separate measurement.

## Three-repetition medians (run 48549246960)

**Same harness, same runner class, three repetitions per column, timing only.**
GitHub Actions run **48549246960** on `ubuntu-latest` (artifact
`perf-frontier-48549246960`) measured all three libraries through the repo's own
`forensics/bench/microbench.c`, three repetitions per column. The table below is
the **median of the three loop runs** for each cell.

The within-run three repetitions vary by **<1% per column**, so the harness itself
is stable. Absolute ops/sec nonetheless vary **~20–30% BETWEEN dispatches**,
because each dispatch lands on a different runner CPU. Absolute figures are
therefore hardware-dependent and not defensible to better than roughly a factor
of ~1.3 on this runner class; the **ratios** are the reproducible quantity.

Identities (unchanged from the run above): openssl-rs v0.0.66 `libcrypto`
`c98ebb0a…`; BoringSSL `e03ce002…`; AWS-LC `0438d589…`.

Units, identical for all three columns: `sha256_8k` one 8 KiB digest;
`aes256gcm_8k` one seal **and** one open of 8 KiB; `ecdsa_p256_sv` one sign
**and** verify pair; `rsa2048_sv` **WITHDRAWN** (shared-`EVP_MD_CTX` bug: the
loop measured ECDSA, not RSA).

Median of three repetitions, ops/sec:

| operation | openssl-rs | BoringSSL | AWS-LC |
|---|---:|---:|---:|
| `sha256_8k` | 150,400 | 173,628 | 173,704 |
| `aes256gcm_8k` | 151,050 | 628,843 | 595,912 |
| `ecdsa_p256_sv` | 778 | 11,062 | 11,467 |
| `rsa2048_sv` — **WITHDRAWN** | 781 | 1,551 | 11,481 |

Derived ratios (openssl-rs relative to each peer), rounded to 2–3 significant
figures:

| operation | rs / BoringSSL | rs / AWS-LC |
|---|---:|---:|
| `sha256_8k` | ≈0.87 | ≈0.87 |
| `aes256gcm_8k` | ≈0.24 | ≈0.25 |
| `ecdsa_p256_sv` | ≈0.070 | ≈0.068 |
| `rsa2048_sv` — **WITHDRAWN** | ~~≈0.50~~ | ~~≈0.068~~ |

The ratios are **stable across dispatches** for the unaffected rows. Compare
run `48542713996` (one run per point, same pins): rs/BoringSSL sha≈0.85
aes≈0.24 ecdsa≈0.072, with `rsa≈0.52` **withdrawn** (shared-`EVP_MD_CTX` bug;
this was an ECDSA measurement) — the same qualitative frontier on the SHA/AES/
ECDSA rows, even though the absolute numbers differ with the runner CPU. The
frontier is therefore reproducible; only the hardware-dependent totals move.

BoringSSL / AWS-LC for RSA-2048 was reported as ≈0.14, but this is
**withdrawn**: the RSA loop measured ECDSA (shared-`EVP_MD_CTX` bug), so this
comparison is not an RSA measurement. (For context only: BoringSSL's RSA is
deliberately conservative, AWS-LC's heavily optimized.)

Bounded interpretation — non-claims:

- Timing only. This is **no correctness claim**, and **not a competitive verdict
  beyond these four operations**.
- SHA-256 is the closest at **≈0.87** of BoringSSL (and AWS-LC); AES-256-GCM is
  **≈4×** slower, ECDSA-P256 **≈14×** slower.
- RSA-2048 **WITHDRAWN**: the recorded "≈2× slower than BoringSSL / ≈15× slower
  than AWS-LC" was an ECDSA measurement (shared-`EVP_MD_CTX` bug), not RSA.
  (For context only: AWS-LC's RSA is heavily optimized; BoringSSL's is
  conservative.)
- The gaps are consistent with this no-asm build's missing assembly/bignum fast
  paths; this run does not isolate the cause.
- rustls is a **TLS stack, not a libcrypto**, so a primitive-level column does
  not apply to it; a TLS-handshake comparison would be a separate measurement.

## Four-column comparison with the system OpenSSL baseline (run 48555163201)

**Same harness, same units, same runner class, median of three repetitions per
column, timing only.** GitHub Actions run **48555163201** on `ubuntu-latest`
(artifact `perf-frontier-48555163201`) measured four libraries through the
repo's own `forensics/bench/microbench.c`.

The **system OpenSSL column is the most user-relevant baseline**: it is the
optimized OpenSSL the user already has installed (the distribution package),
not a from-source build. It is **OpenSSL 3.5.5**, the version shipped by this
runner's distribution; it is not necessarily the same version a given reader
has installed.

| column | identity |
|---|---|
| openssl-rs | v0.0.66 `libcrypto` `c98ebb0a…` (no-asm published build) |
| system OpenSSL | 3.5.5 (distro package, optimized) |
| BoringSSL | commit `e03ce002…` |
| AWS-LC | commit `0438d589…` |

Units, identical for all four columns: `sha256_8k` one 8 KiB digest;
`aes256gcm_8k` one seal **and** one open of 8 KiB; `ecdsa_p256_sv` one sign
**and** verify pair; `rsa2048_sv` **WITHDRAWN** (shared-`EVP_MD_CTX` bug: the
loop measured ECDSA, not RSA).

Median of three repetitions, ops/sec:

| operation | openssl-rs | system OpenSSL 3.5.5 | BoringSSL | AWS-LC |
|---|---:|---:|---:|---:|
| `sha256_8k` | 192,702 | 219,081 | 225,699 | 225,758 |
| `aes256gcm_8k` | 197,831 | 784,322 | 825,831 | 785,060 |
| `ecdsa_p256_sv` | 1,038 | 12,384 | 14,337 | 14,874 |
| `rsa2048_sv` — **WITHDRAWN** | 1,031 | 12,381 | 2,010 | 14,869 |

Derived ratios (openssl-rs relative to each column), rounded:

| operation | rs / system OpenSSL | rs / BoringSSL | rs / AWS-LC |
|---|---:|---:|---:|
| `sha256_8k` | ≈0.88 | ≈0.85 | ≈0.85 |
| `aes256gcm_8k` | ≈0.25 | ≈0.24 | ≈0.25 |
| `ecdsa_p256_sv` | ≈0.084 | ≈0.072 | ≈0.070 |
| `rsa2048_sv` — **WITHDRAWN** | ~~≈0.083~~ | ~~≈0.51~~ | ~~≈0.069~~ |

Bounded interpretation — non-claims:

- The within-run three repetitions vary by **<1% per column**; the **absolute**
  ops/sec nonetheless vary **across dispatches** with the runner CPU. The
  **ratios** are the stable, reproducible quantity.
- Timing only. This is **no correctness claim**, and **not a competitive
  verdict** beyond these four operations.
- The concrete frontier against the optimized system baseline: openssl-rs is
  **≈88%** of optimized OpenSSL on SHA-256, **≈25%** on AES-256-GCM, and
  **≈8%** on ECDSA-P256 — the missing assembly fast paths. The RSA-2048 figure
  (**≈8%**) is **WITHDRAWN** (shared-`EVP_MD_CTX` bug; that loop measured ECDSA).
- The system column here is **OpenSSL 3.5.5** (the runner's distro), not
  necessarily the same version a reader has.
