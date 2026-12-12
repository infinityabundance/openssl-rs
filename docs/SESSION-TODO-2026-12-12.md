# Session TODO — 2026-12-12

Derived from every item in the 10–12 December assessments. Work is executed one
subagent at a time (AGENTS.md §6, §25); the orchestrator only commits/pushes.
Each item states its acceptance evidence. `PASS`/`DONE` is never recorded from a
prediction.

## A. OpenSSH SAFE_COMPATIBLE (P0 — highest-value milestone)

- [ ] **A1 DWARF inline attribution — fix `DW_AT_specification` traversal.**
      `consumer_closure.py` (~656–690) refuses an instance whose abstract origin
      has no `DW_AT_decl_file` instead of following the one
      `DW_AT_specification` hop to the file. Expected: 75,060 unattributed →
      0; ~13,354 of them crate `src/…`. Rename the incorrect
      `unresolvable_file_index` label. Negative control: a spec chain with no
      file anywhere must still refuse. Accept: unit test + real-binary rerun.
- [ ] **A2 Ingest debug-split closure run 48946062340** (dispatched at
      `49c70660c`). Confirm install gates (sha256 + build-id), no identity
      drift, and the crate-CU attribution count. Re-dispatch if displaced.
- [ ] **A3 LIMIT-0001 passes by attribution** (not by admission) once A1 lands;
      re-run closure and record the row.
- [ ] **A4 Analysis read-set witness** — establish completeness of the closure
      input set (the "analysis input completeness" row).
- [ ] **A5 Coverage verifier: exact set equality, not digest+count.**
      Mutation controls: duplicate site identities, omitted-and-replaced
      records, malformed records, other-candidate records. Bounded memory via
      on-disk uniqueness index / external sort.
- [ ] **A6 Claim-impact statement for the residual may-bound non-claim**, and
      resolve non-claim / failing-row double counting by deriving one from the
      other (limitation appears once, once only, as a named non-claim).
- [ ] **A7 Adjudicate: re-run OpenSSH closure to a final measured
      `exclusions_failing` and record `SAFE_COMPATIBLE` honestly** (only when
      all five recorded conditions hold).

## B. Contracts / memory safety (P0–P1)

- [ ] **B1 Finish the delegated-contract audit** — 459 of 532 delegated sites
      remain unverified. Prefer structurally eliminating adoption.
- [ ] **B2 Publish the refreshed census** (941 files; post-census delta
      re-derived) and reconcile ZERO_UNSAFE vs closure-zero-production.
- [ ] **B3 Fresh compiler-backed census at the freeze point**; confirm the
      undocumented-unsafe-function count is 0.

## C. Performance frontier (P1)

- [ ] **C1 Re-confirm the P-256-specialised reduction negative** (1.28× slower,
      8,208 comparisons) is on record; REDC closed as a direction.
- [ ] **C2 Fused CIOS / `mulx`+`adcx` carry-chain evaluation** — the only
      remaining field-arithmetic lever; pre-set bar, revert if not met.
- [ ] **C3 Record CPU model + `vaes`/`vpclmulqdq`/`avx512f` on every benchmark
      run; report AES ratios per CPU class.**
- [ ] **C4 AVX-512 / AVX2+VAES AES-GCM kernel**: own CT gate entry + witnesses +
      forced-off fallback tests before any shipping claim.
- [ ] **C5 RSA verify kernel/width probe** (done — bit-granular, 17-bit assert);
      record it as the standing regression guard for that bug class.
- [ ] **C6 Re-run same-run A/B after any crypto change** (ECDSA-sign 0.912
      needs a repeat, not a regression verdict).

## D. Downstream consumers (P1–P2)

- [ ] **D1 curl closure — first successful run** (`closure_family=curl`).
- [ ] **D2 Re-measure nginx, HAProxy, Redis** against the canonical split pair.
- [ ] **D3 Rustls TLS-level benchmark** (separate column; aws-lc-rs is not the
      primitive library column).

## E. Release engineering (P0–P1)

- [ ] **E1 Record the `DT_RUNPATH=$ORIGIN` divergence** in release notes with
      the secure-execution behaviour stated.
- [ ] **E2 Close the standing release-gate refusals** honestly (independent
      trust domains, release authorisation, external-reproduction packaging,
      instrument identity, branch-audit identity).
- [ ] **E3 Evidence-determinism + full active-stratum courts** un-skipped in CI.
- [ ] **E4 Remove the "narrow checks when red" handoff instruction**; replace
      with a documented development-admission policy.
- [ ] **E5 Promote staging → main with a genuinely green PR** (no override).
- [ ] **E6 Retire cross-DSO bridge machinery** (after a release or two of the
      split pair; monolithic recipe stays as the control).

## F. Methodology

- [ ] **F1 Full-population peak-memory measurement is a mandatory acceptance
      criterion** for closure-instrument optimisations (the 6,000-function
      slice did not reveal the OOM).
- [ ] **F2 Every new code path that handles key material gets a CT gate entry,
      witnesses, and a forced-off fallback test.**
