# Session TODO — 2026-12-10 (evening)

A working checklist capturing every discrete item from the standing review
correspondence and maintainer directives, with disposition. This is a planning
document, **not** a claim document: the authoritative requirement ledger remains
`docs/TODO-LEDGER.{json,md}`, and no measurement here is a new result.

## 1. Release and integration

- [x] Publish `0.0.66` to crates.io (checksum `82bffd93…`, source `8433fd45d`).
- [x] GitHub release `v0.0.66` with digest-named split assets
      (`libcrypto-c98ebb0a…`, `libssl-ac675ab3…`, `split-pair-identity-…json`,
      `SHA256SUMS`).
- [x] Advance `main` (PR #110; `main` = `f44daeba6`), staging fast-forwarded to match.
- [x] Retire the stale `release/0.0.55` branch, preserving its unique historical
      record (`docs/RELEASE-0.0.55-PUBLISHED.md`) on `staging`/`main`.
- [x] Refresh `README.md` against the `0.0.66` recorded identities.
- [x] Re-check `README.md` for staleness (pass 1).
- [ ] Re-check `README.md` for staleness (pass 2).
- [x] Rewrite `docs/RELEASE-0.0.66.md` as the **split-pair milestone** record:
      libssl no longer carries a crypto copy and imports from libcrypto; link the
      ABI-parity, runtime-witness and L4/L7 results.
- [ ] Audit remaining docs for stale version/identity references.

## 2. Verification infrastructure

- [x] Freeze-time records A16/A11 skipped outside release-candidate mode.
- [x] Constant-time gate re-executed in CI against the published libcrypto
      (`c98ebb0a…`, run `48481868765`, 13/13, canary B fired).
- [x] Split pair is the default build (`OPENSSL_RS_MONOLITHIC=1` rollback).
- [ ] Give each red promotion gate an explicit exit condition in the ledger:
      evidence-determinism, docs-consistency, regression-guard.
- [x] Build a memory-safety **census delta generator** and re-derive the
      file-class partition (ZERO_UNSAFE / BOUNDARY_COVERED / PARTIAL / TEST_ONLY);
      published 941 (118/15/786/22) at HEAD.
- [ ] Regenerate the tracked `artifacts/split/libssl.so.3` (still pre-flip
      `3dbc6e45…`).
- [ ] Retire the `dso_shared` bridges — **deferred** until 1–2 split releases have
      shipped as a control (recorded, not done now).

## 3. SAFE_COMPATIBLE consumers

- [ ] OpenSSH: close the 63 FRC-5 sites, the 41 closure obligations, and execute
      the FRC-6 reachability witness (`DS-SAFECOMPAT-OPENSSH`, `CONS-02`).
      [investigated 2026-12-10: blocked as recorded in ledger DS-SAFECOMPAT-*;
      consumer artifact absent, 0.0.66 pair unbound, FRC-6 0 EXECUTED]
- [ ] curl: build its closure against the split pair (`DS-SAFECOMPAT-CURL`).
      [investigated 2026-12-10: blocked as recorded in ledger DS-SAFECOMPAT-*;
      consumer artifact absent, 0.0.66 pair unbound, FRC-6 0 EXECUTED]

## 4. Performance

- [x] Performance-frontier harness (OpenSSL vs AWS-LC vs BoringSSL vs rustls vs
      openssl-rs) under equal workload/instrumentation (`PERF-SPLIT`, `CONS-03`).
      [harness exists: `forensics/bench/microbench.c` + `run.sh` (public EVP API,
      `clock_gettime` MONOTONIC, overridable iterations). A PROVISIONAL
      openssl-rs-vs-authority parity run was recorded in
      `docs/PERFORMANCE-PROVISIONAL-2026-12-10.md` (four EVP operations, all
      within 1.2%, timing only, one machine, one run). The AWS-LC / BoringSSL /
      rustls frontier is still **untested**, and the full workload set was not
      run, so `PERF-SPLIT` is PARTIAL and `CONS-03` stays BLOCKED.]
- [ ] Record the split-pair performance measurement.
      [PROVISIONAL only: the parity run above is the split-pair libcrypto vs the
      authority on four operations; no full-workload-set split-pair measurement
      and no run-to-run variance characterisation.]

## 5. Release gates

- [x] Record an exit condition for each standing release-gate refusal, so the
      next promotion can be green rather than authorised.
      [done: `docs/RELEASE-GATE-EXIT-CONDITIONS.md` groups all 42 refusals at
      `59f552b56` (19 uncertifiable + 11 historical claim-evidence, 6 freeze-time
      A1x not current, threshold, policy, package, IQ version, authorisation,
      audit identity) with a concrete exit condition each; no discharge claimed.]

## 6. 10 Dec 06:49 assessment follow-ups

- [x] Record `DT_RUNPATH=$ORIGIN` as a known, scoped ABI divergence in the release
      notes, with the secure-execution behaviour stated. [done: `docs/RELEASE-0.0.66.md`
      "Known, scoped ABI divergence" — drop-in install inert; setuid glibc fallback
      fails cleanly at the `OPENSSL_RS_INTERNAL_1.0` version node.]
- [x] Publish the refreshed memory-safety census. [done earlier this session: 941
      files (118/15/786/22) rendered by `render_docs` from a deterministic
      `post-census-delta.json`; the 3 receipt-backed reclassifications are recorded.]
- [x] Confirm the 0.0.55 publication record landed on `main`. [confirmed: commit
      `6a372aed0` is on `main` via PR #110, not #109.]
- [x] Resolve the main/staging divergence. [done: `main` = `staging`; `git
      rev-list --left-right --count` = 0 0 after PRs #110–#114.]
- [ ] Measure performance against AWS-LC and BoringSSL on one runner class.
      [scaffolded: `.github/workflows/perf-frontier.yml` (dispatch-only,
      non-gating) + `docs/PERFORMANCE-FRONTIER-CI.md`, pinned BoringSSL
      `e03ce002…` and AWS-LC `0438d589…`; NOT yet dispatched, so `CONS-03` stays
      BLOCKED until a run artifact exists.]
- [ ] Re-measure nginx, HAProxy and Redis at the 0.0.66 pair.
      [blocked: none of the three consumer artifacts exist in this environment;
      requires a build venue, as with OpenSSH/curl.]
- [ ] Remove the remaining permissive `--allow-multiple-definition` linker flag
      (`SPLIT-LINK-NO-MULTIPLE-DEFINITION`); the flag masks no duplication
      (0 duplicates proven) but remains. [P2, not attempted.]
- [ ] Retire the `dso_shared` bridge machinery. [P2, deliberately deferred until
      1–2 split releases ship with the monolithic rollback kept as a control.]
