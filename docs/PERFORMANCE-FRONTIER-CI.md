# Performance-frontier CI lane

`.github/workflows/perf-frontier.yml` is an **experimental, dispatch-only,
non-gating** lane that measures openssl-rs against BoringSSL and AWS-LC on one
runner class. It publishes no claim and is not a required check; it exists so
the frontier the project has never measured becomes reproducible on a venue that
is not the maintainer's workstation.

## What it runs

| column | subject | tool |
|---|---|---|
| openssl-rs | published `v0.0.66` `libcrypto.so.3` (`c98ebb0a…`), verified against `SHA256SUMS` | `forensics/bench/microbench.c` (public EVP) |
| BoringSSL | pinned commit `e03ce00244c9e38f60a52245d3c8a4e4669780ea` (2026-12-09) | its own `bssl speed` |
| AWS-LC | pinned commit `0438d589070365794b6e6c70a7f5fbc6c0fc8748` (2026-12-09) | its own `bssl speed` |

Operations of interest: SHA-256, AES-256-GCM, ECDSA P-256 sign+verify,
RSA-2048 sign+verify.

## What it produces, and what it does not

The workflow uploads the **raw** measurement files
(`results-openssl-rs.txt`, `results-boringssl.json`, `results-aws-lc.json`) as
an artifact named `perf-frontier-<run_id>`. The artifact is the authority for
what ran; a `MISS` line in the Summary step means that implementation did not
build or run in that environment, and it is reported rather than hidden. The
lane requires at least two of the three result sets to exist, so a mostly-failed
run is red rather than a false green.

It is **not** a competitive claim, not a like-for-like same-binary comparison
(the competitors use their own tools), and not run on every push. Reading the
frontier requires comparing the uploaded files at their recorded pins.

## Why pinned commits, not tags

Upstream BoringSSL and AWS-LC move continuously and do not promise stable
releases. Pinning an exact commit makes a run reproducible and makes a later
difference attributable to openssl-rs rather than to a moving competitor. Update
the pins deliberately, with the previous run's artifact retained for comparison.

## Status

The lane is written but **has not yet been dispatched**. Its first dispatch will
reveal any per-project build specifics (for example a `bssl speed` flag or a Go
toolchain requirement); until a run exists, the frontier remains `NOT_RUN` in the
ledger (`CONS-03`). This document and the workflow do not move that status.
