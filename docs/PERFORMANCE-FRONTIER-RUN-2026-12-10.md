# Performance frontier run — corrected results (2026-12-10)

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
> document reports the corrected run **48601554772**, which passed those guards
> and the harness self-consistency check (`PASS`). The earlier figures are
> superseded and should not be cited.

## What ran, and in what identity

GitHub Actions `perf-frontier` run **48601554772** on `ubuntu-latest`, using the
repo's own `forensics/bench/microbench.c`.

| column | identity |
|---|---|
| openssl-rs | v0.0.66 `libcrypto` `c98ebb0a…` (exact v0.0.66 release asset; no-assembly published build) |
| system OpenSSL | 3.5.5 (distro package, optimized), loaded DSO `688cc367…` |
| BoringSSL | commit `e03ce002…`, loaded DSO `2d7f1805…` |
| AWS-LC | commit `0438d589…`, loaded DSO `85b0d252…` |

Guards observed in-process for this run:

- openssl-rs loaded DSO SHA-256 `c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b`
  — the exact v0.0.66 asset.
- SHA-256 KAT **passed**.
- RSA `siglen` enforced at **256**; ECDSA `siglen` observed **70–72**.
- Harness self-consistency check: **PASS**.

## Results — medians of three repetitions, ops/sec

Sign and verify are split; each cell is the median of three loop runs.

| operation | openssl-rs | system OpenSSL 3.5.5 | BoringSSL | AWS-LC |
|---|---:|---:|---:|---:|
| `sha256_8k` | 147,613 | 184,438 | 191,973 | 192,454 |
| `aes256gcm_8k` | 123,567 | 216,734 | 385,001 | 219,363 |
| `ecdsa_p256_sign` | 2,898 | 41,335 | 49,722 | 57,379 |
| `ecdsa_p256_verify` | 853 | 14,362 | 17,790 | 17,695 |
| `rsa2048_sign` | 720 | 1,505 | 1,552 | 1,520 |
| `rsa2048_verify` | 12,197 | 48,027 | 57,968 | 57,324 |

Units: `sha256_8k` is one 8 KiB digest; `aes256gcm_8k` is one seal **and** one
open of 8 KiB; the ECDSA and RSA rows are single sign or verify operations.

## Derived ratios (openssl-rs relative to each column)

Rounded to 2 significant figures.

| operation | rs / system OpenSSL | rs / BoringSSL | rs / AWS-LC |
|---|---:|---:|---:|
| `sha256_8k` | 0.80 | 0.77 | 0.77 |
| `aes256gcm_8k` | 0.57 | 0.32 | 0.56 |
| `ecdsa_p256_sign` | 0.070 | 0.058 | 0.051 |
| `ecdsa_p256_verify` | 0.059 | 0.048 | 0.048 |
| `rsa2048_sign` | 0.48 | 0.46 | 0.47 |
| `rsa2048_verify` | 0.25 | 0.21 | 0.21 |

## Interpretation, bounded

- **RSA signing is ~0.46–0.48** of the peers — not the earlier ~0.08. The
  corrected measurement confirms the earlier RSA row was an ECDSA artefact.
- **The largest gap is ECDSA** at ~0.05–0.07, i.e. roughly **14–20×** slower.
  Both sign and verify show it.
- **SHA-256 is the closest** at ~0.77–0.80.
- **AES-256-GCM is ~0.32–0.57**, depending on the peer column.
- **RSA verify is ~0.21–0.25.**
- These track the internal profile: ECDSA sign was ~10× internally and is now
  measured at ~14–20× once verify is included; RSA private-key operations were
  ~2–4× internally, consistent with the ~0.46–0.48 sign ratio.

### Across-run variance caveat

This runner was slower than the earlier runner used for some prior dispatches
(for example, system AES-256-GCM measured 217k here versus ~1.03M earlier, and
RSA sign 1.5k versus ~4.9k). Absolute numbers — and even some ratios — are
therefore **runner-CPU dependent**. Only the ratios **within this run** are the
comparable figures; cross-run absolute comparisons are not like-for-like.

## Non-claims

Nothing here should be read as:

- a claim that openssl-rs is "N× slower" in general;
- a claim about any operation not listed;
- a correctness, security or constant-time result;
- a statement about rustls or any TLS stack, which was not measured;
- a competitive verdict beyond these six operation rows.

Timing only. The run does not isolate the cause of the gaps, does not characterise
run-to-run variance, and does not adjudicate competitiveness.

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
  rustls and run-to-run variance remain outstanding.
- `PERF-SPLIT` gains this corrected, guard-passing comparison as evidence; its
  own scope (split-default build, same-version parity) is unchanged.
