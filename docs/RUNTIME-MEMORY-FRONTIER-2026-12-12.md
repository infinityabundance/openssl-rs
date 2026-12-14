# Runtime-memory frontier — benchmark process high-water RSS (2026-12-12)

## What was measured

The performance-frontier workflow now records per-operation peak RSS from the
benchmark process (`VmHWM`), alongside the throughputs. On the ECDSA P-256
operation, run **48989897717** (Intel Xeon Platinum 8573C, `avx512-vaes`):

| library | peak RSS |
|---|---:|
| OpenSSL-RS candidate (`012886e87`) | **9.89 MiB** |
| OpenSSL-RS 0.0.66 (release) | 9.55 MiB |
| system OpenSSL 3.5.5 | 7.64 MiB |
| BoringSSL (`e03ce002…`) | 5.50 MiB |
| AWS-LC (`0438d589…`) | 5.13 MiB |

## What this is and is not

- It is the **process high-water RSS of a short microbenchmark**, measured once
  per library on one host. It includes the harness, the loaded DSO and the
  benchmark driver.
- It is **not** incremental allocation cost, not steady-state server memory, and
  not a claim about any real application's footprint.
- The candidate's higher figure is consistent with a statically linked Rust
  runtime plus the larger resident DSO, not with a demonstrated leak. No
  attribution is claimed.

## Why it is recorded

The project's verification infrastructure has become very memory-efficient
(bounded-memory closure analysis, streaming evidence). The **library process**
has not been optimised for memory and now measures above every competitor here.
That is a frontier with a number attached, not a defect and not a claim:

- **Open:** reduce resident/DSo size or startup allocation if a consumer needs
  it. Any change must keep the ABI surface and the evidence identity unchanged
  and be measured in the same-run harness.
- **Not claimed:** that OpenSSL-RS uses less memory than anything. It does not,
  on this measurement.

## Identity

- candidate source `012886e87`, libcrypto
  `3ebd9303615b8a49e150151df7f397355f5fa84a5b90adb3282843e708bc85dc`;
- release libcrypto
  `c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b`;
- run `48989897717`, workflow `perf-frontier.yml`, 3 ABBA rounds / 6 samples.
