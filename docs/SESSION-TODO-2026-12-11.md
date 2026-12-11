# Session TODO — 2026-12-11

Branch `staging`, HEAD `5dea0d177`. Status: `TODO` / `DONE` / `IN PROGRESS` / `BLOCKED`.
One line per item. Evidence is a commit or a run where landed.

## PERFORMANCE MEASUREMENT

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 1 | Record CPU model and `vaes`, `vpclmulqdq`, `avx512f` flags on every perf run (current `cpu_features` cannot separate AVX-512 from AVX2 host) | DONE | `cca756bad` adds CPU model/vendor/logical count and explicit `vaes`, `vpclmulqdq`, `avx512f`, `avx512vl`, `avx2`, `aes`, `pclmulqdq`, `sha_ni`, `bmi2` flags, a derived `cpu_class`, and `cpu-identity.json`; exercised by runs `48723341829` (INTEL XEON PLATINUM 8573C, `avx512_vaes`) and `48727242261` (AMD EPYC 9V45, `avx512_vaes`) |
| 2 | Report AES-256-GCM ratios by CPU class (AVX-512 vs AVX2 vs BoringSSL 382k) | DONE | Runs `48723341829` / `48727242261`; per-class AES-256-GCM candidate/system = 0.346 (Intel 8573C), 0.232 (EPYC 9V45), against 0.755 on the earlier `497cad836` host; candidate/release stayed 1.18–1.43. See `docs/PERFORMANCE-FRONTIER-AB-2026-12-11.md` |
| 3 | Add same-run candidate-vs-release A/B so speedup attribution no longer spans runs | DONE | `cca756bad`: ABBA across 3 rounds × 6 samples per subject, per-subject loaded-DSO digest verification, medians; runs `48723341829` (Intel 8573C) and `48727242261` (EPYC 9V45) |

## RSA

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 4 | Diagnose why `rsa2048_verify` is 0.25 of OpenSSL while sign is 0.48; identify kernel and exponent width, report code path | DONE | `802c7f395` records the diagnosis: unflagged dispatch took variable-time `mod_exp_core` (per-bit 64-limb multiply + full 2048-bit division + allocation); sign uses CRT. See `docs/PERFORMANCE-FRONTIER-AB-2026-12-11.md` |
| 5 | Fix verify path to a small-exponent fast path if diagnosis supports it, with tests | DONE | `802c7f395` (attempt 1, limb-granular, 64 squarings) regressed verify to 0.375× and was reverted at `958e0d8f0`; `cc603bf31` (attempt 2, bit-granular Montgomery, 19 Montgomery multiplies for e=65537; 1.92× locally, CI 30,361 vs 21,433 = 1.417× release) lands with differential + KAT tests |

## P-256 / ECDSA

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 6 | Investigate specialized complete doubling schedule; establish completeness and constant-time before adopting | TODO | `06969ddc8` adds the two-scalar verify path only |
| 7 | Fresh generated-code inspection of optimised P-256 paths and differential vs exact binary identity | TODO | — |
| 8 | ECDSA sign 0.070 / verify 0.081 largest measured gap (field arithmetic) | TODO | — |

## AES

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 9 | Evaluate 256-bit VAES+VPCLMULQDQ AES-GCM kernel (~1.8x on non-AVX-512 hosts) | TODO | Per-CPU-class evidence now recorded (`docs/PERFORMANCE-FRONTIER-AB-2026-12-11.md`): AES-256-GCM candidate/system 0.346 (Intel 8573C), 0.232 (EPYC 9V45), 0.755 (earlier host); AVX-512 gap is the next AES target, and BoringSSL's 256-bit kernel ≈1.02M vs OpenSSL ≈1.02M on the AVX-512 host means a 256-bit path is not the whole story |

## CONSTANT TIME

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 10 | Re-execute constant-time gate against optimised candidate binary, not old release asset | DONE | Run `48738555165` at `5dea0d177` (workflow_dispatch, ~7 min): conclusion success, `verdict=PASS`, exit 0, `required_entries=13`; libcrypto `f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff`. Predecessor run `48737563669` at `01eb45aa` failed closed with 16 unclassified (witness table lacked the digest); the table was committed and the gate re-run. See `docs/CT-CERTIFICATION-2026-12-11.md` |
| 11 | Fresh CT evidence bound to new libcrypto digest | DONE | Same run `48738555165`: subject libcrypto `f5f99035…` / libssl `f52a3528…`, canary `3e9e2868…`, artifact `16498651347`; 13/13 entries PASS; controls constant-time comparison PASS, naive comparison FIRED, length-taint PASS, recombination SILENT (expected, `BN_sub`/`BN_mul` absent from that context), canary B FIRED; 0 unclassified. A certified matrix at that identity, not a whole-library proof |

## CLOSURE

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 12 | Adjudicate Contract A+B closure run (`48720837625` at `982af8bb6` or successor) and record real `exclusions_failing` | DONE | Run `48720837625` (`982af8bb6`) completed **success**: total **2h34m56s**, `consumer_closure.py` step **2h11m47s**. `verdict.state=ACCEPTED`, `reason` "no refusal condition fired", `refusals=[]`, production obligations **5/5 DISCHARGED** (0 BLOCKED, 0 UNKNOWN). `closure_discipline.exclusions_failing` fell **143 → 20 of 246 rows** (a drop of 123). The run **result is adjudicated**, but the derived `safe_compatible` remains **false** because `no_failing_exclusions` still fails at 20; at HEAD ~10 are predicted (a **prediction, not a result**). See `docs/CLOSURE-OPENSSH-RUN-48720837625.md` |
| 13 | Resolve indirect-call residuals: 2 struct-field sites in `OSSL_STORE_open_ex`, 3 analysis-limit rows, 1 coverage-truncation row (2391/2591 unrecorded) | IN PROGRESS | Slot contracts `d74cd537d` (allocator hook, up to 114 rows), `e13ee6ecd` (sibling-export dispatch, 18 rows), `0047b30e8`; store `p_close` dispatch contract and one recorded refusal (`closefn`) at `280ab8581`. Run `48720837625` (`982af8bb6`) left **20** failing: 11 materialised (9 allocator shapes + 2 struct-field loads), 5 field, 3 analysis-limit, 1 coverage truncation. The **9 compile-shape misses** (four register-copy after `cmov`, five hoisted fallback across a `jmp`) are **fixed at `2054c8e57`**; recomputation against the same DSO (`7164db01…`) shows 9/9 accept, 114/114 fallback shapes, 18/18 load shapes, no regression, residual indirect failures **16 → 6**. Roughly **10 expected at HEAD** (**prediction, not a result**): 5 field, 3 analysis-limit, 1 coverage truncation, 1 refused `closefn` |
| 14 | curl closure execution against the split pair | TODO | — |

## CENSUS / CONTRACTS

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 15 | Fresh compiler-backed census before publishing a definitive percentage reduction (scanner baseline changed; 48 remaining by its method) | TODO | `a919f7e64` reconciled instruments; fresh compiler-backed census not run |
| 16 | Enforce hierarchy: contract documented < validated < obligation discharged < consumer safety established | TODO | `f31ce8228` finished the unsafe-fn contract backlog; hierarchy not enforced |

## RELEASE / INTEGRATION

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 17 | Bring task ledger up to date with this session's work | DONE | `CI-PR133-DEV-ADMISSION` added; this session's commits (`d74cd537d`, `280ab8581`, `d476e9477`) recorded; summary recounted from the JSON (177 items: DONE 125 / OPEN 30 / PARTIAL 10 / CLOSED 5 / NOT_RUN 3 / BLOCKED 4) |
| 18 | Promote staging to main (currently ahead) through a PR | DONE | PR #133 (`https://github.com/infinityabundance/openssl-rs/pull/133`) merged as `9332ecc48`; development admission recorded as `CI-PR133-DEV-ADMISSION`, not a green release |
