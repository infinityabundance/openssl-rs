# Session TODO — 2026-12-11

Branch `staging`; the table below was written at HEAD `a41668e5e`, the remaining-assessment checklist at `8e70e18d1`. Status: `TODO` / `DONE` / `DONE-NEGATIVE` / `IN PROGRESS` / `BLOCKED`; `RECORDED` marks a fact that needs no action.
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
| 6 | Investigate specialized complete doubling schedule; establish completeness and constant-time before adopting | DONE-NEGATIVE | Reverted, tree unchanged. Dedicated complete `a=-3` doubling (RCB Algorithm 6, 10M+3S) vs current `rcb_add(P,P)` (14M, 0S): differential passed (identity, G, -G, Z=2, y=0, 2G, random scalar; `table_mul` unchanged for 64 scalars), but fixed-base `table_mul` 109,976 -> 115,771 ns (0.95x) and doubling-only 578.3 -> 611.8 ns (0.945x), reproduced across three runs. Cause: Mont squaring is `wide_mul_into(a,a)`, so four fewer multiplications did not become time and the schedule has a worse serial dependency chain. See `docs/P256-OPTIMISATION-ATTEMPTS-2026-12-11.md` |
| 7 | Fresh generated-code inspection of optimised P-256 paths and differential vs exact binary identity | TODO | — |
| 8 | ECDSA sign 0.070 / verify 0.081 largest measured gap (field arithmetic) | IN PROGRESS | The lever is the field kernel's per-operation cost, not the formula or the inversion: ~21 ns per 4-limb multiplication against OpenSSL's `nistz256` assembly. A **fourth negative (2026-12-12)** closes the separated-REDC direction: a P-256-specialised REDC (`n0 = 1`, 20 -> 0 reduction products, 36 -> 16 per multiply) was bit-identical over 8,208 comparisons but **multiply 27.07 -> 34.71 ns (1.28x slower)**, squaring 23.88 -> 30.00, fixed-base `kG` 119.4 -> 137.6 us, sign/verify ~1.12x slower; reverted. Cause: `MODULUS`/`N0` are `const`, so LLVM already constant-folds the generic REDC (one `imul` per constant limb), and twelve shift/add micro-ops per step raise front-end pressure. The remaining path is a fused CIOS kernel, which needs `mulx`/`adcx` and therefore assembly or intrinsics. Directions: ADX/MULX scheduling of the multiply chain and a dedicated squaring. Caveat: a dedicated-squaring change is only worthwhile if the reduction becomes cheaper — in isolation it measured 1.05x on squaring but 0.98x fixed-base `kG` and 1.004x sign, and was reverted. Constant-time binary extended-GCD inversion also lost (0.70x inversion, 0.64x affine export, 0.983x verify). See `docs/P256-OPTIMISATION-ATTEMPTS-2026-12-11.md` and `docs/P256-REDUCTION-NEGATIVE-2026-12-12.md` |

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
| 12 | Adjudicate Contract A+B closure run (`48720837625` at `982af8bb6` or successor) and record real `exclusions_failing` | DONE | Run `48720837625` (`982af8bb6`) completed **success**: total **2h34m56s**, `consumer_closure.py` step **2h11m47s**. `verdict.state=ACCEPTED`, `refusals=[]`, production obligations **5/5 DISCHARGED** (0 BLOCKED, 0 UNKNOWN); `exclusions_failing` **143 → 20 of 246**. Successor runs adjudicated the same way: `48748026235` (`c13c3fce5`, 11 of 246) and **`48891495261` (`526ba13ec`, 5 of 246, step 3,682 s — 39.7% shorter than the 6,109 s of `48748026235`, one measured pair)**, both ACCEPTED with `refusals=[]` and 5/5 DISCHARGED. Run `48908178554` (`f7082dac9`, 3 of 246 — the first run emitting declared non-claims — step 4,649 s) is ACCEPTED the same way, with `safe_compatible` still false solely on `no_failing_exclusions`. `safe_compatible` remains **false** solely on `no_failing_exclusions`. See `docs/CLOSURE-OPENSSH-RUN-48720837625.md`, `docs/CLOSURE-OPENSSH-RUN-48748026235.md` and `docs/CLOSURE-OPENSSH-RUN-48891495261.md` |
| 13 | Resolve indirect-call residuals: refused `closefn`, 3 analysis-limit rows, coverage-truncation row | IN PROGRESS | Run `48908178554` (`f7082dac9`; the first production run emitting declared non-claims) left **3** failing of 246 (243 passing): production 5/5, documented-enrolment 37/37, unresolved-indirect-sites 200 pass / 1 fail, analysis-limit 1 pass / 2 fail (the two declared rows are non-failing, which the 246 total and 3 failures require). Composition: **`COV-0001`** (coverage truncation; this run predates the streamed index), **`LIMIT-0001`** (inlining), **`LIMIT-0004`** (input completeness). `RESID-0114` (refused `closefn`, observed offset `0x50`) and `LIMIT-0003` (residual may-bound) are the declared non-claims: `verdict.declared_non_claims` is exactly `[LIMIT-0003, RESID-0114]` and both are named in `verdict.reason`; a declared non-claim is part of the claim, not an exemption. The sidecar index (`7c27c315d`) makes `COV-0001` checkable. **A verification run at `867ccdf2c` is in flight; it is expected to report 2 (`COV-0001` passing on the index, `LIMIT-0001` and `LIMIT-0004` remaining) — a prediction, not a result.** **Update (2026-12-11):** the read-set witness for `LIMIT-0004` landed at `6dec56de8`; `LIMIT-0001` is **BLOCKED-ON-BUILD-PROFILE** — the candidate carries no crate debug info, so the row cannot be closed for the current candidate; see `docs/LIMIT-0001-DWARF-2026-12-11.md`. See `docs/CLOSURE-OPENSSH-RUN-48908178554.md` and `docs/CLOSURE-OPENSSH-EXCLUSION-BAR.md` |
| 14 | curl closure execution against the split pair | IN PROGRESS | curl build landed; closure run not yet executed |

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

## REMAINING ASSESSMENT — 2026-12-11

Checklist added at `8e70e18d1`. Items above retain the `a41668e5e` identity at
which their evidence was measured.

### P0 — closure residuals

- [x] Stream the 1.43 GB edge provenance into independently verifiable per-site receipts instead of raising `RESIDUAL_SITE_RECORD_LIMIT`. **Status: DONE (`7c27c315d`).** The sidecar writer emits residual sites into fixed-size shards, records each shard digest and count and a domain-separated chain root, and the discipline re-derives the root by streaming the shards (total equals the reachable count; shard lines sum to it) before the coverage row passes with a checkable result; receipt field `edge_provenance.residual_site_index`; peak RSS 34,980 -> 35,456 KB (+1.4%). **Caveat:** the CI upload glob `court/tmp/v4-consumer-closure/edge-records.*.jsonl` retains the shards only if the producer writes them into that directory, and `if-no-files-found: warn` is silent, so a verification step must confirm the shards are in the artifact. Raising the limit would instead turn one coverage row into ~2,391 failing rows. **Strengthened at `5a07dc541` (2026-12-11):** the verifier now requires well-formedness, uniqueness, exact set equality against the sidecar's independently reported unresolved identities (first omitted and first unexpected named, plus count-drift refusal) and candidate binding, using a temporary on-disk SQLite index with the journal off and temp store on file; peak memory flat at 25,600 KB for 2,545 records and 26,624 KB for 100,000; five mutation controls plus the unmodified shards; 101 tests. See `docs/CLOSURE-OPENSSH-EXCLUSION-BAR.md` §10.
- [ ] DWARF inlined-subroutine attribution for `LIMIT-0001`, reusing what `PFP-54` already built (detached debug info, abstract-origin ranges for inlined carriers) rather than rebuilding it. **Status: BLOCKED-ON-BUILD-PROFILE.** The candidate DSO carries DWARF v4, but all 644 CUs are std/core/alloc/compiler-builtins/hashbrown/libc/memchr and none is a crate CU, so no inlined range for a crate file exists to attribute. **The row cannot be closed for the current candidate.** Next step: build the closure candidate with crate debug info (`CARGO_PROFILE_RELEASE_DEBUG=1`) and detached debug info as PFP-54 does, then reuse PFP-54's DIE/range parsers plus `.debug_line` file-table resolution (`DW_AT_decl_file`/`DW_AT_call_file` → per-file address-range side table). See `docs/LIMIT-0001-DWARF-2026-12-11.md`.
- [x] A complete analysis read-set witness for `LIMIT-0004` against `analysis_identity.included_sections`. **Status: DONE (`6dec56de8`).** Reads are recorded at the existing read paths (whole-file DSO identity covering hashing/nm/readelf/objdump; section byte ranges for the section and chunked readers and therefore the digests; the eight-byte sub-ranges of the static-slot lookup), storing identities only. Receipt field `precision.analysis_read_set`; the discipline passes the row only when the set is non-empty, every observed input is declared, and the declaration covers everything observed, otherwise it names the first undeclared input. Peak memory 28,520 → 28,516 KiB on a small subject, outputs byte-identical, 97 tests. **Scope:** proves the executed derivation's read-set is within the declaration, not that the declaration is exhaustive over future code. See `docs/LIMIT-0001-DWARF-2026-12-11.md`.
- [ ] Write the claim-impact statement for `LIMIT-0003` (a may-bound admits more targets and cannot remove a reachable one) and resolve the double-counting design question by deriving the failing row from the same declared non-claim, so the limitation appears once and is listed prominently in any graduation report. **Status: TODO.**
- [ ] Keep the `closefn` refusal as an explicit external trust boundary (`OsslStoreLoader::closefn`, application-supplied). **Status: DONE — standing.** Must not be reclassified to green without a proven contract.

### P0 — contracts

- [ ] Validate documented contracts at call sites rather than counting `# Safety` sections; the fresh compiler-backed census is still outstanding. **Status: PARTIAL-DONE** — the ownership-adoption constructors are audited (93 definitions, 941 call sites: 428 established-visible, 19 comment-only, 493 delegated, 0 unproven after inspection; the flagged `src/x509/pcy_tree.rs:339` is owner-derived and covered by the `SAFETY:` at `:311`), recorded in `docs/CONTRACT-VALIDATION-ADOPTION-2026-12-11.md`. **Delegated audit (2026-12-12):** the 493 were traced to their C-ABI landings — 927 raw constructor sites, 532 inside `unsafe fn`/`extern "C"`/`unsafe impl` (the gap is test-only `CtxDestroy` probes), 390 distinct file-qualified functions. Verdicts: 14 verified at the exact implementation (2.6%), 58 through a shared mechanism (10.9%), **1 defect (0.2%)**, **459 unverified (86.3%)**; `X509_free`, `EVP_MD_CTX_free`, `BIO_free`, `EVP_PKEY_free` (ownership only), provider `freectx`/`dupctx`, `CtxDestroy::destroy_body`, `ASN1_STRING_dup`, `ec_gen_cleanup`, `OSSL_STORE_close` HONOURED. The defect — `ASN1_item_dup` leaking the duplicate on a `DUP_POST` callback veto (a leak, not UB, reachable only by a C caller installing `ASN1_AUX.asn1_cb`; upstream frees there, so a divergence) — is **fixed at `74fb44b80`** with a child-process allocator-seam test whose negative control fails without the fix. **Caveat:** family representatives do not prove every member (178 `*_free` sites span ~293 functions, four read); this validates specific contract implementations, not the system's memory-safety property. Recorded in `docs/CONTRACT-VALIDATION-DELEGATED-2026-12-12.md`. **Next:** read the 459 unverified landings and confirm the 19 comment-only provenances (`src/bn/blinding.rs:380`, `src/runtime/conf/conf_ssl.rs:205-209`, `src/ssl/record/rec_layer_s3.rs:286`); prefer allocator-direct construction over `adopt`/`take` where provenance is known in-function to shrink the delegation surface. The fresh compiler-backed census remains outstanding, and this audit is not a safety claim.

### P1

- [ ] First curl closure run (curl build and lane landed at `2f7fee3ff`; closure not executed). **Status: TODO.**
- [x] Specialised complete P-256 doubling schedule (demonstrate completeness and constant-time before adopting). **Status: DONE-NEGATIVE** — differential passed but fixed-base `table_mul` 109,976 -> 115,771 ns (0.95x) and doubling-only 578.3 -> 611.8 ns (0.945x); reverted, tree unchanged. See `docs/P256-OPTIMISATION-ATTEMPTS-2026-12-11.md`.
- [ ] Fixed-width field-arithmetic optimisation for the ECDSA gap. **Status: IN PROGRESS.** The lever is the field kernel's ~21 ns per 4-limb multiplication, not the formula or inversion: pursue ADX/MULX scheduling and a dedicated squaring, and only adopt a squaring change if the reduction becomes cheaper (an isolated dedicated squaring was 1.05x on squaring but 0.98x fixed-base `kG` and 1.004x sign, and was reverted). **Fourth negative (2026-12-12):** a P-256-specialised separated REDC was bit-identical over 8,208 comparisons but 1.28x slower on multiply and ~1.12x slower end-to-end, because `MODULUS`/`N0` are `const` and LLVM already constant-folds the generic REDC; reverted. This closes the pure-Rust separated-REDC direction. The remaining path is a fused CIOS kernel requiring `mulx`/`adcx` (assembly or intrinsics). See `docs/P256-REDUCTION-NEGATIVE-2026-12-12.md`.
- [ ] Fused VAES/VPCLMULQDQ GHASH, with its own constant-time gate entry, witnesses, and forced-off fallback tests **before it ships** — it handles key material. **Status: TODO.**
- [ ] Statistical constant-time and generated-code verification alongside the valgrind matrix, plus independent adjudication of newly admitted witnesses. **Status: TODO.**

### P2

- [ ] TLS-level comparison against rustls. **Status: TODO.**
- [ ] Complete strict release qualification. **Status: TODO.** The latest green CI is green under development scope only: evidence determinism, the regression guard and the full active-stratum courts were skipped.

### Instrument baseline (recorded)

- [x] The instrument baseline holds **2,012 accepted-known receipt-overshoot findings** in release-candidate scope; zero new is not zero total. **Status: RECORDED.**
