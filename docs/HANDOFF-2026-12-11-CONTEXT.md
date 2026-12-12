# Handoff — 2026-12-11 (context-ceiling rotation)

Written because a subagent dispatch failed with a context-length error (§25.1).
That is a rotation trigger, not a code fault. Everything below is pushed.

## State

- `staging` = `17a483ff6` (pushed). `main` = `9332ecc48` (PR #133, recorded
  development admission); staging is ~14 commits ahead.
- Working tree clean at the time of writing. **This document is a new commit, so
  the etp6 manifest is stale by exactly that commit.** Run the refreeze chain
  first; `docs_consistency` and `instrument_controls` will be red until you do.

## Landed this session (all pushed)

Performance, measured in-run (ABBA, both subjects' loaded-DSO digests verified,
CPU model + `vaes`/`vpclmulqdq`/`avx512f`/`avx512vl` and `cpu_class` recorded):

| change | commit | evidence |
|---|---|---|
| AES-GCM: one CTR call per update, direct SIMD GHASH loads | `23d33324a` | 1.18–1.43x over the v0.0.66 release, same run |
| P-256 two-scalar verify path (fail-closed, differential test) | `06969ddc8` | ECDSA verify 1.55x over release |
| RSA verify: bit-granular Montgomery public-exponent modexp | `cc603bf31` | RSA verify 30,361 vs 21,433 (1.42x); locally 35,770 -> 18,642 ns/op |
| perf harness: CPU class + same-run A/B | `cca756bad` | run `48723341829`, `48727242261` |

The first RSA attempt (`802c7f395`) routed public exponents through the
limb-granular ladder, ran 64 squarings for a 17-bit exponent, and **regressed
verify 2.7x**; it was reverted at `958e0d8f0` and the negative result is recorded
in `docs/PERFORMANCE-FRONTIER-AB-2026-12-11.md`. Do not re-apply the limb-granular
shortcut.

Constant time: gate certified against the optimised binary at `5dea0d177` — run
`48738555165`, 13/13, controls PASS/FIRED/PASS/SILENT/FIRED, bound to libcrypto
`f5f99035`, libssl `f52a3528`, canary `3e9e2868`. Witnesses for that digest were
derived from the preceding fail-closed run and committed in `ct_release_gate.py`.
`docs/CT-CERTIFICATION-2026-12-11.md`.

Memory safety: 333 production `unsafe fn` contracts (all previously undocumented),
doc-only, zero refusals. ABI surface fingerprint regenerated (38 members, one
digest moved, symbol set unchanged).

Closure (OpenSSH): producer memory fixed (retained per-call logs, byte-identical
output), upload made fail-closed, `safe_compatible` changed from a **hardcoded
literal False** to five recorded conditions. `exclusions_failing` **143 -> 20** in
run `48720837625`; Contract B 18/18, Contract A 105/114. The nine misses were
compile shapes (four register-copy, five hoisted fallback) and are fixed at
`2054c8e57`; the five `field` rows are covered by a provider hw-table contract at
`c4a99153b`. Expected remaining failing rows at HEAD: **about five** (three
analysis-limit, one coverage truncation, one refused legacy `closefn`). That is a
prediction until a run reports it.

Curl closure: `build_curl_closure.sh` (pinned curl 8.10.1, digest verified,
build record with artifact sha256/DT_NEEDED/RUNPATH) and a `closure_family` input
at `2f7fee3ff`. Not yet executed.

Evidence hygiene: the instrument-control baseline is now **regenerated** with the
tool's own writer rather than hand-maintained (`d6e2ec8a9`); development and
release-candidate modes both report 0 new and 0 stale. The A13 producer now
derives its commit from the checkout (`585e2e4b7`), closing
`EVID-A13-PIN-IDENTITY`.

## Open, recorded, not hidden

1. **Closure confirmation.** Run `48748026235` (at `c13c3fce5`, compile-shape fix
   + `p_close`, not the field contract) was still in `consumer_closure.py` when
   this was written; expect ~10 failing. Run `48759946933` (curl, at
   `17a483ff6`) is queued behind it on the same concurrency group.
2. **Coverage truncation is a real limit, not a cap to raise.**
   `RESIDUAL_SITE_RECORD_LIMIT = 200` in `consumer_closure.py`; the other 2,391
   sites exist in the 1.43 GB sidecar but not in the receipt. Removing the cap
   turns one coverage row into ~2,391 failing residual rows. Clearing it needs
   per-site bounds.
3. **Three analysis-limit rows** (inlining, residual-may-bound,
   input-completeness) are unaddressed.
4. **ECDSA sign** read 1.001 then 0.912 across two A/B runs with no sign-path
   change in between — repeat-needed observation, not a regression claim.
5. **P-256 complete-doubling specialisation** (the assessment's suggestion) was
   analysed but **not implemented**: the host is at ~16 GiB available with swap
   ~61/62 GiB used, so no build may start (§24). The analysis is: the comb
   doubles via `rcb_add(P,P)`; the ladder uses its own Montgomery-ladder
   doubling; there is no dedicated complete `a=-3` doubling in the tree.
6. **AES on AVX-512 hosts** is 0.232 of system OpenSSL (vs 0.755 on the earlier
   host) — the AVX-512 fused kernel is the next AES target.
7. **PR #133's admission** is recorded, but `main` still trails staging.

## Next actions, in order

1. Let `48748026235` finish; ingest `exclusions_failing` and the per-class
   remainder. If it is ~5, record it; if higher, read which contract did not
   accept its population.
2. Let `48759946933` run; the first curl closure either produces a record or
   fails in the build, and both are informative.
3. Refreeze (the chain is in `docs/CHECKPOINT.json` and earlier handoffs):
   `etp6_package.py --refreeze --commit <HEAD>`, update t9/t12 digests from disk,
   A13 overlay sequence (historical DSO `fd25cc9e`, restore `0ba5490f`), then
   `pin_resolvability.py --advance A13=<HEAD>`.
4. When the host recovers memory, do the P-256 doubling experiment with the
   local-release-measurement rule: keep only if >= 1.15x, otherwise preserve the
   negative result.
5. Promote staging to main with the same recorded-admission discipline.

## Process rules that cost time here

- **Refreeze before baseline classification.** The reverse order adds keys the
  refreeze immediately makes stale.
- **Regenerate the baseline with the tool's writer**; do not hand-prune. A hand
  prune passed the development check while release-candidate failed with 32 new.
- **Never re-serialise a generator's JSON with sorted keys** — it produced a
  30k-line diff for a one-value change.
- **Measure before landing.** The RSA regression was caught only because the A/B
  ran in one job; the local ns/op gate is what allowed attempt 2.
- **A perf result must name the DSO digest it loaded**, and its CPU class.
- **Docs pinned by frc3/frc4 or the ABI fingerprint** create baseline/fingerprint
  drift; prove documentation-only or regenerate the fingerprint, and never
  rewrite the historical build-input records.
