# Performance frontier after the public-only P-256 restriction (2026-12-13)

Run **49052904935**, head `b2457098d`, workflow `perf-frontier.yml`, same-host
palindromic A/B (3 rounds, 6 samples per library), CPU class `avx512-vaes`,
4 logical CPUs, affinity pinned.

| operation | candidate | v0.0.66 | cand/rel | system OpenSSL | BoringSSL | AWS-LC |
|---|---:|---:|---:|---:|---:|---:|
| sha256_8k | 146,528 | 147,101 | **0.996** | 211,790 | 218,411 | 219,916 |
| aes256gcm_8k | 198,789 | 149,536 | **1.329** | 528,582 | 568,638 | 527,436 |
| ecdsa_p256_sign | 4,272 | 4,270 | **1.001** | 48,916 | 57,187 | 66,142 |
| ecdsa_p256_verify | 2,087 | 1,055 | **1.978** | 16,524 | 20,536 | 20,566 |
| rsa2048_sign | 830 | 830 | **1.000** | 4,087 | 1,772 | 4,178 |
| rsa2048_verify | 22,378 | 13,784 | **1.623** | 56,384 | 66,935 | 66,249 |

AES-256-GCM by CPU class: only `avx512-vaes` measured, `cand/release = 1.329`.

Peak RSS per operation (KiB, VmHWM): candidate 9,568–9,788; release 9,632–9,788;
system OpenSSL 7,304–7,836; BoringSSL 5,504–5,636; AWS-LC 4,352–5,264. This is a
benchmark-process high-water mark, not incremental allocation (see
`docs/RUNTIME-MEMORY-FRONTIER-2026-12-12.md`).

## What changed and what did not

- **ECDSA signing is back to parity (1.001).** It was 1.155 in the earlier
  measurement, when the fused CIOS arm still served the secret `k·G` path. The
  public-only policy (`753430324`, provenance fixed at `3ae9effea`) moved
  signing, keygen and ECDH onto the generic arm, so the fixed-base gain no longer
  applies there. This is the intended trade-off, not a regression to fix.
- **ECDSA verification is 1.978× the release.** That is where the fused arm is
  used, and where the gain belongs.
- **RSA verify 1.623×, AES-GCM 1.329×** are unchanged in nature from the earlier
  measurement; they remain whole-candidate-vs-release ratios, not isolated
  attributions to one kernel.
- SHA-256 and RSA signing are at parity with the release.

## Scope

One host, one run, one release profile. These are ratios against **v0.0.66**, not
absolute performance claims and not a comparison of the fused kernel in
isolation. The pre-restriction figures in
`docs/PERFORMANCE-FRONTIER-2026-12-12.md` must not be carried forward for
signing, keygen or ECDH.
