# Performance frontier run — corrected results (2026-12-10)

> **Identity note (2026-12-10):** the numbers in this document were measured on the
> **`v0.0.66` release assets**, not on the checkout at the commit named here. The
> candidate-mode record
> [`PERFORMANCE-FRONTIER-RUN-497cad836.md`](PERFORMANCE-FRONTIER-RUN-497cad836.md)
> (run `48674683599`, headSha `497cad836`, loaded `libcrypto` `a54b69a4…`)
> supersedes them for identity purposes. The body below is retained unchanged as
> the asset-measurement record.

**Status: one guard-passing run, medians of three repetitions, timing only. Not a
competitive verdict beyond the operations listed. Not a correctness claim.**

> **CORRECTION (2026-12-10): the earlier `rsa2048_sv` figures were bogus.** A
> benchmark defect was found: the RSA loop reused a shared `EVP_MD_CTX`, so it
> silently executed the stale ECDSA path and produced ECDSA-sized signatures
> (`siglen` 70/72, not the RSA-2048 `siglen=256`). Every earlier RSA figure was
> therefore an ECDSA measurement, which is why RSA tracked ECDSA almost exactly.
> The corrected harness now uses a **fresh `EVP_MD_CTX` per benchmark**,
> **splits sign and verify into separate rows**, runs a **SHA-256 known-answer
> test (KAT)**, and prints `keytype`, `siglen` and `# loaded=` for each row. The
> workflow **refuses any RSA row whose `siglen != 256`** and **verifies the
> SHA-256 digest of each loaded DSO** against its expected identity. This
> document now reports the **primary corrected run 48607187105**, which passed
> those guards and the harness self-consistency check (`PASS`). The earlier
> figures are superseded and should not be cited; the prior corrected run
> `48601554772` is retained below only as the second point of a two-run variance
> range.

## What ran, and in what identity

GitHub Actions `perf-frontier` run **48607187105** on `ubuntu-latest`, using the
repo's own `forensics/bench/microbench.c`.

| column | identity |
|---|---|
| openssl-rs | v0.0.66 `libcrypto` `c98ebb0a…` (exact v0.0.66 release asset; no-assembly published build) |
| system OpenSSL | 3.5.5 (distro package, optimized) |
| BoringSSL | pinned BoringSSL column |
| AWS-LC | pinned AWS-LC column |

Guards and environment observed in-process for this run:

- openssl-rs loaded DSO SHA-256 `c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b`
  — the exact v0.0.66 asset.
- CPU affinity pinned: `# affinity=cpu0`.
- CPU features exposed to the runner:
  `# cpu_features aes=1 pclmul=1 sha=1 avx2=1 bmi2=1`.
- Peak resident set: `rss_max` ≈ **9,504 KB**.
- SHA-256 KAT, RSA `siglen=256`, ECDSA `siglen` 70–72, and the loaded-DSO
  digest guard all pass; harness self-consistency check: **PASS**.

## Results — medians of three repetitions, ops/sec

Sign and verify are split; each cell is the median of three loop runs.

| operation | openssl-rs | system OpenSSL 3.5.5 | BoringSSL | AWS-LC |
|---|---:|---:|---:|---:|
| `sha256_8k` | 182,325 | 238,731 | 246,865 | 252,092 |
| `aes256gcm_8k` | 203,519 | 971,675 | 1,015,925 | 985,184 |
| `ecdsa_p256_sign` | 6,404 | 65,185 | 77,705 | 91,030 |
| `ecdsa_p256_verify` | 1,357 | 23,062 | 28,920 | 29,659 |
| `rsa2048_sign` | 1,158 | 4,623 | 2,286 | 4,879 |
| `rsa2048_verify` | 21,692 | 70,651 | 84,254 | 86,725 |

Units: `sha256_8k` is one 8 KiB digest; `aes256gcm_8k` is one seal **and** one
open of 8 KiB; the ECDSA and RSA rows are single sign or verify operations.

## Derived ratios (openssl-rs relative to each column)

Rounded to 2 significant figures.

| operation | rs / system OpenSSL | rs / BoringSSL | rs / AWS-LC |
|---|---:|---:|---:|
| `sha256_8k` | 0.76 | 0.74 | 0.72 |
| `aes256gcm_8k` | 0.21 | 0.20 | 0.21 |
| `ecdsa_p256_sign` | 0.098 | 0.082 | 0.070 |
| `ecdsa_p256_verify` | 0.059 | 0.047 | 0.046 |
| `rsa2048_sign` | 0.25 | 0.51 | 0.24 |
| `rsa2048_verify` | 0.31 | 0.26 | 0.25 |

## Two-run variance range

The prior corrected run `48601554772` and this run `48607187105` used the same
harness and identities but ran on **different runner CPUs**. Absolute numbers
and the ratios both moved, so the defensible statement is a **range** over the
two runs, not a single point:

| operation | ratio range across the two corrected runs |
|---|---|
| `sha256_8k` | 0.76–0.80 |
| `aes256gcm_8k` | 0.21–0.57 |
| `ecdsa_p256_sign` | 0.070–0.098 |
| `ecdsa_p256_verify` | ~0.059 |
| `rsa2048_sign` | 0.24–0.48 vs optimized OpenSSL/AWS-LC; 0.46–0.51 vs BoringSSL |
| `rsa2048_verify` | 0.25–0.31 |

Within a run the three repetitions are tight; the cross-run spread is a
property of the runner CPU, not of the implementation. The ratios are the
comparable quantity, and they too shift with runner CPU.

## Interpretation, bounded

- **The runner exposes hardware acceleration.** `# cpu_features aes=1 pclmul=1
  sha=1 avx2=1 bmi2=1` confirms AES-NI, PCLMUL, SHA-NI, AVX2 and BMI2 are
  available. The AES-GCM (~5×) and SHA-256 gaps are therefore attributable to
  **openssl-rs's no-assembly build**, not to a runner that lacks acceleration.
- **ECDSA (P-256) is the largest gap**, at roughly **10–20×** depending on the
  runner and peer column; both sign and verify show it.
- **RSA private-key operations** are ~**2–4×** slower than optimized
  OpenSSL/AWS-LC and ~**2×** slower than BoringSSL (whose RSA is deliberately
  conservative). The old ~0.08 RSA ratio is gone; it was the ECDSA artefact.
- **SHA-256 is the closest** operation (0.72–0.80 across the two runs), and
  **RSA verify** is 0.25–0.31.
- Across-run variance is **material** because the runners differ in CPU; the
  within-run repetitions are tight. The ratios are the comparable quantity, but
  they too move with the runner.

### Across-run caveat

The two corrected runs are not like-for-like in absolute terms: for example,
system AES-256-GCM was 217k in `48601554772` but 972k here, and RSA sign 1.5k
versus 4.6k. Only ratios within a run — bounded by the ranges above — should be
compared across runs.

## Non-claims

Nothing here should be read as:

- a claim that openssl-rs is "N× slower" in general;
- a claim about any operation not listed;
- a correctness, security or constant-time result;
- a statement about rustls or any TLS stack, which was not measured;
- a competitive verdict beyond these six operation rows.

Timing only. The run does not isolate the cause of the gaps and does not
adjudicate competitiveness.

## How to reproduce

```sh
gh workflow run perf-frontier.yml --ref staging
```

The workflow is **dispatch-only and non-gating**: it is not a required check and
never blocks a merge. Results are read from the uploaded artifact
`perf-frontier-<run_id>`.

## Relationship to the ledger

- `CONS-03` (competitive performance vs OpenSSL, rustls, AWS-LC, BoringSSL)
  remains **PARTIAL**: a guard-passing four-column comparison now exists, but
  rustls remains outstanding and run-to-run variance is characterised only by
  the two-run range above.
- `PERF-SPLIT` gains this corrected, guard-passing comparison as evidence; its
  own scope (split-default build, same-version parity) is unchanged.
