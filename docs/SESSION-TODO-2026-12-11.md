# Session TODO — 2026-12-11

Branch `staging`, HEAD `982af8bb6`. Status: `TODO` / `DONE` / `IN PROGRESS` / `BLOCKED`.
One line per item. Evidence is a commit or a run where landed.

## PERFORMANCE MEASUREMENT

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 1 | Record CPU model and `vaes`, `vpclmulqdq`, `avx512f` flags on every perf run (current `cpu_features` cannot separate AVX-512 from AVX2 host) | TODO | `ad53c88d9` records generic CPU features; the three flags are absent from `evidence/` |
| 2 | Report AES-256-GCM ratios by CPU class (AVX-512 vs AVX2 vs BoringSSL 382k) | TODO | — |
| 3 | Add same-run candidate-vs-release A/B so speedup attribution no longer spans runs | TODO | `497cad836` only fixes which candidate is benchmarked |

## RSA

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 4 | Diagnose why `rsa2048_verify` is 0.25 of OpenSSL while sign is 0.48; identify kernel and exponent width, report code path | TODO | Diagnosis produced this session (see Part C), not yet landed |
| 5 | Fix verify path to a small-exponent fast path if diagnosis supports it, with tests | TODO | — |

## P-256 / ECDSA

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 6 | Investigate specialized complete doubling schedule; establish completeness and constant-time before adopting | TODO | `06969ddc8` adds the two-scalar verify path only |
| 7 | Fresh generated-code inspection of optimised P-256 paths and differential vs exact binary identity | TODO | — |
| 8 | ECDSA sign 0.070 / verify 0.081 largest measured gap (field arithmetic) | TODO | — |

## AES

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 9 | Evaluate 256-bit VAES+VPCLMULQDQ AES-GCM kernel (~1.8x on non-AVX-512 hosts) | TODO | — |

## CONSTANT TIME

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 10 | Re-execute constant-time gate against optimised candidate binary, not old release asset | TODO | — |
| 11 | Fresh CT evidence bound to new libcrypto digest | TODO | — |

## CLOSURE

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 12 | Adjudicate Contract A+B closure run (`48720837625` at `982af8bb6` or successor) and record real `exclusions_failing` | IN PROGRESS | `48720837625` pending, no jobs yet |
| 13 | Resolve indirect-call residuals: 2 struct-field sites in `OSSL_STORE_open_ex`, 3 analysis-limit rows, 1 coverage-truncation row (2391/2591 unrecorded) | IN PROGRESS | `d74cd537d` allocator-hook slot contract (up to 114 rows); `e13ee6ecd`; `0047b30e8` |
| 14 | curl closure execution against the split pair | TODO | — |

## CENSUS / CONTRACTS

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 15 | Fresh compiler-backed census before publishing a definitive percentage reduction (scanner baseline changed; 48 remaining by its method) | TODO | `a919f7e64` reconciled instruments; fresh compiler-backed census not run |
| 16 | Enforce hierarchy: contract documented < validated < obligation discharged < consumer safety established | TODO | `f31ce8228` finished the unsafe-fn contract backlog; hierarchy not enforced |

## RELEASE / INTEGRATION

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 17 | Bring task ledger up to date with this session's work | IN PROGRESS | `0cf096a32` recorded state; later commits (`d74cd537d`) not yet in ledger |
| 18 | Promote staging to main (currently ahead) through a PR | TODO | staging is 20 commits ahead of `origin/main` |
