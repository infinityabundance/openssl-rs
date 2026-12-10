# Performance-frontier CI lane

`.github/workflows/perf-frontier.yml` is an **experimental, dispatch-only,
non-gating** lane that measures openssl-rs against BoringSSL and AWS-LC on one
runner class. It publishes no claim and is not a required check; it exists so
the frontier the project has never measured becomes reproducible on a venue that
is not the maintainer's workstation.

## What it runs

All three columns use the **same harness** (`forensics/bench/microbench.c`) so
units are identical (sign+verify pair, seal+open, one digest of 8 KiB):

| column | subject | harness |
|---|---|---|
| openssl-rs | published `v0.0.66` `libcrypto.so.3` (`c98ebb0a…`), verified against `SHA256SUMS` | `microbench.c` (OpenSSL-3 path) |
| BoringSSL | pinned commit `e03ce00244c9e38f60a52245d3c8a4e4669780ea` (2026-12-09) | `microbench.c -DMB_NO_OPENSSL3` |
| AWS-LC | pinned commit `0438d589070365794b6e6c70a7f5fbc6c0fc8748` (2026-12-09) | `microbench.c -DMB_NO_OPENSSL3` |

The `MB_NO_OPENSSL3` build path supplies a generic `EVP_PKEY_CTX_new_id` keygen
and omits `OpenSSL_version`, which the BoringSSL/AWS-LC lineage does not provide;
the OpenSSL-3 path used for the openssl-rs column is unchanged.

Operations: SHA-256, AES-256-GCM, ECDSA P-256 sign+verify, RSA-2048 sign+verify.

## What it produces, and what it does not

The workflow uploads the **raw** measurement files
(`results-openssl-rs.txt`, `results-boringssl.txt`, `results-aws-lc.txt`) as an
artifact named `perf-frontier-<run_id>`. The artifact is the authority for what
ran; a `MISS` line in the Summary step means that implementation did not build
or run in that environment, and it is reported rather than hidden. The lane
requires at least two of the three result sets to exist, so a mostly-failed run
is red rather than a false green.

It is **not** a competitive claim and not run on every push. Reading the
frontier requires comparing the uploaded files at their recorded pins.

## Why pinned commits, not tags

Upstream BoringSSL and AWS-LC move continuously and do not promise stable
releases. Pinning an exact commit makes a run reproducible and makes a later
difference attributable to openssl-rs rather than to a moving competitor. Update
the pins deliberately, with the previous run's artifact retained for comparison.

## Status

The lane was first dispatched as run `48522841409` on 2026-12-10 and failed at the
asset-download step: `SHA256SUMS` also lists the split-pair identity JSON, which
the initial download pattern omitted, so `sha256sum -c` reported one unreadable
file and exited non-zero. The pattern was corrected to also fetch
`split-pair-identity-*`. No measurement was produced by that run; the frontier
remains `NOT_RUN` in the ledger (`CONS-03`) until a run uploads result files.

A later dispatch will reveal any further per-project build specifics (for
example a `bssl speed` flag or a Go toolchain requirement). This document and the
workflow do not move `CONS-03`; only a run artifact with real numbers does.
