# Performance frontier — candidate-mode run 497cad836 (2026-12-10)

**Status: one candidate-mode run, medians of three repetitions, timing only. Not a
competitive verdict beyond the six operations below; not a correctness,
security or constant-time claim.**

This is the first `perf-frontier` run whose openssl-rs column was **built from the
dispatched commit** rather than downloaded from the `v0.0.66` release assets. It
supersedes `docs/PERFORMANCE-FRONTIER-RUN-2026-12-10.md` for identity purposes:
that record measured the release asset, not the checkout.

## Identity

| field | value |
|---|---|
| workflow run | `48674683599` |
| dispatched commit (`headSha`) | `497cad836` |
| subject | `candidate` — split pair built through the canonical path and loaded from that build |
| loaded `libcrypto.so.3` sha256 | `a54b69a4106aaae71c3274face1abb8664a8a232426ad9dab3373817fe524324` |
| loaded-DSO digest check | digest passed in as the expected digest and verified in-process |
| harness self-consistency | **PASS** (48 signature lines) |
| `cpu_features` | `aes=1 pclmul=1 sha=1 avx2=1 bmi2=1` |
| runner | `ubuntu-latest` — one runner class |
| repetitions | median of 3 per operation |
| units | ops/sec; `sha256_8k` one 8 KiB digest; `aes256gcm_8k` one seal **and** one open of 8 KiB; ECDSA/RSA rows are single sign or verify |

## Why the identity matters

The workflow previously downloaded the `v0.0.66` release assets and benchmarked
those. Two runs dispatched at newer commits (`48664212767`, `48666740834`)
therefore measured the **same old binary**, and their differences were runner
variance, not the commits under test. The workflow now has a `subject` input:
`candidate` (default) builds the split pair from the dispatched commit through
the canonical path and loads it, with the loaded-DSO digest passed in as the
expected digest; `release` keeps the old behaviour and takes `asset_tag`. Run
`48674683599` is the first `candidate` run.

## Results — medians of 3 reps, ops/sec

Ratio is openssl-rs relative to the system OpenSSL column.

| operation | openssl-rs | OpenSSL 3.5.5 | BoringSSL | AWS-LC | rs / OpenSSL |
|---|---:|---:|---:|---:|---:|
| `sha256_8k` | 147,883.91 | 184,711.65 | 192,029.61 | 192,372.71 | 0.801 |
| `aes256gcm_8k` | 163,765.78 | 216,881.00 | 382,291.23 | 218,694.28 | 0.755 |
| `ecdsa_p256_sign` | 2,890.53 | 41,390.95 | 49,756.16 | 57,845.52 | 0.070 |
| `ecdsa_p256_verify` | 1,164.16 | 14,316.47 | 17,784.37 | 17,822.68 | 0.081 |
| `rsa2048_sign` | 717.20 | 1,505.52 | 1,546.26 | 1,523.91 | 0.476 |
| `rsa2048_verify` | 12,130.82 | 48,306.88 | 57,707.29 | 57,420.10 | 0.251 |

## Before/after attribution vs the `v0.0.66` asset

The previous run on the `v0.0.66` asset (`c98ebb0a`, run `48666740834`) measured
sign 2,879.59, verify 863.74, SHA-256 147,640.33, AES-256-GCM 125,164.09, RSA
sign 716.06, RSA verify 12,028.47; its system-OpenSSL baseline was 41,207.45 /
14,347.36 / 184,716.61 / 216,922.03 / 1,511.72 / 48,091.29. The system baseline
is **stable between the two runs** (AES 216,922 vs 216,881; verify 14,347 vs
14,316), so the candidate-vs-asset deltas are attributable: **AES-256-GCM
+30.8%**, **ECDSA P-256 verify +34.8%**, and everything else within noise.
Elsewhere cross-run variance is recorded at 20–30%; this is the one comparison
where the baseline was stable enough to attribute, and a repeat run would
strengthen it.

## Honest limit

The RSA and P-256 numbers are still far from parity (ratios 0.070–0.251). The
P-256 optimisations reduce an algorithmic cost; they do **not** close the
field-arithmetic gap.

## What this does not establish

- It is **one runner class** (`ubuntu-latest`) and one run. No cross-runner or
  run-to-run variance claim; the ratios, not the absolute numbers, are the
  comparable quantity.
- It is **not a TLS-level comparison.** This is a primitive table; handshake,
  record-layer and protocol costs are not measured.
- **rustls is not applicable as a column here.** Its default crypto backend is
  `aws-lc-rs`, so a primitive-level "rustls" column would measure AWS-LC, not
  rustls. A rustls comparison would have to be a separate TLS-handshake
  measurement.
- It is not a correctness, security or constant-time result, and it does not
  promote any symbol.

## How to reproduce

```sh
gh workflow run perf-frontier.yml --ref staging -f subject=candidate
```

The workflow is dispatch-only and non-gating. Results are read from the uploaded
artifact `perf-frontier-<run_id>`.

## Relationship to the ledger

- `CONS-03` remains **PARTIAL**: a candidate-bound four-column comparison now
  exists, but rustls still needs a separate TLS-handshake measurement and
  run-to-run variance is not yet characterised in candidate mode.
- `PERF-SPLIT` gains this candidate-bound comparison; its own split-default
  parity scope is unchanged.
