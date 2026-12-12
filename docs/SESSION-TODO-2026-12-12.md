# Session TODO — 2026-12-12

Derived from every item in the 10–12 December assessments. Work is executed one
subagent at a time (AGENTS.md §6, §25); the orchestrator only commits/pushes.
Each item states its acceptance evidence. `PASS`/`DONE` is never recorded from a
prediction.

## A. OpenSSH SAFE_COMPATIBLE (P0 — highest-value milestone)

- [x] **A1 DWARF inline attribution — fix `DW_AT_specification` traversal.**
      DONE `95b23deb6`: bounded, cycle-guarded spec walk; 408,775/408,775
      attributed on the retained sidecar (was 333,715), 13,354 crate instances
      recovered; 5 new controls; receipt `docs/LIMIT-0001-DWARF-SPEC-CHAIN-2026-12-12.md`.
      `consumer_closure.py` (~656–690) refuses an instance whose abstract origin
      has no `DW_AT_decl_file` instead of following the one
      `DW_AT_specification` hop to the file. Expected: 75,060 unattributed →
      0; ~13,354 of them crate `src/…`. Rename the incorrect
      `unresolvable_file_index` label. Negative control: a spec chain with no
      file anywhere must still refuse. Accept: unit test + real-binary rerun.
- [x] **A2 Ingest debug-split closure run** — 48946062340 cancelled as
      superseded (it predated the A1 fix); re-dispatched at `82031234c` as
      **48947609141**. Awaiting result.
- [x] **A3 LIMIT-0001 passes by attribution** (not by admission) once A1 lands;
      re-run closure and record the row.
      DONE: run **48962491254** (`58a66d890`) — `EX-OPENSSH-LIMIT-0001` is
      absent from `closure_discipline.failing_ids`; `analysis-limit-omissions`
      is 3 rows / 2 passing / 0 failing / 1 non-claim (`LIMIT-0003`); inlined
      attribution is **398,757/398,757** with **0 unattributed**. Recorded in
      `docs/CLOSURE-OPENSSH-RUN-48962491254.md`.
- [x] **A4 Analysis read-set witness** — DONE `71ab24627`: `ReadSetRecorder`
      streams `{path,size,sha256}` per input, domain-separated root, candidate
      binding against installed+inventory digests; incomplete/extra/unbound
      refuses; 14 targeted controls, 137 tests OK. Real-run confirmation
      pending (curl closure dispatched).
- [x] **A5 Coverage verifier: exact set equality, not digest+count.**
      ALREADY PRESENT (`5a07dc541`, refined `8fcdacafd`): on-disk SQLite
      distinct-identity index, two-way `EXCEPT` against an independently
      derived population (edge sidecar filtered by the digest-checked reachable
      ledger), candidate binding, malformed refusal; 4 mutation controls +
      positive; 123 tests OK. Honest residual: the expected set is independent
      of the shards but not of the producer (same `EdgeRecordStream` pass).
      Mutation controls: duplicate site identities, omitted-and-replaced
      records, malformed records, other-candidate records. Bounded memory via
      on-disk uniqueness index / external sort.
- [x] **A6 Claim-impact statement for the residual may-bound non-claim**, and
      DONE `c75c78efe`: `_partition_failing` enforces exactly-one-account
      (overlap/omission/duplicate refuse); `exclusions_explained_by_declaration`
      is reported separately; `material_limit` non-claims block graduation;
      `docs/OPENSSH-CLAIM-IMPACT-2026-12-12.md`.
      resolve non-claim / failing-row double counting by deriving one from the
      other (limitation appears once, once only, as a named non-claim).
- [x] **A7 Adjudicate: re-run OpenSSH closure to a final measured
      `exclusions_failing` and record `SAFE_COMPATIBLE` honestly** (only when
      all five recorded conditions hold).
      *DONE at run **48970797497*** (split-build, head `734ab3827`,
      `closure=true`, `closure_debug=split`, `l4_l7=false`): `verdict.state`
      **ACCEPTED**, `safe_compatible` **true**, `refusals []`,
      5/5 production obligations `DISCHARGED`, `BLOCKED`/`UNKNOWN` 0/0,
      `exclusions_failing` **0 of 246** (`failing_ids []`), attribution
      405,073/405,073 (0 unattributed), read-set complete (`all_match: true`).
      All five recorded conditions hold; the seven `reg-top`
      `EX-OPENSSH-RESID-*` rows that failed in `48962491254` are resolved by the
      resolver rules at `734ab3827`. Graduated **`SAFE_COMPATIBLE`** with the one
      named non-material non-claim `LIMIT-0003`; identity `libcrypto
      f334726806e5…` / `libssl ee88148ca1e3…` / `ssh 952a4a421734…`. Receipt
      cited, not committed: `docs/CLOSURE-OPENSSH-RUN-48970797497.md`.
      *Superseded earlier measurement (preserved):* run 48962491254 (head
      `58a66d890`) was ACCEPTED with `safe_compatible` **false**,
      `exclusions_failing` 7 of 246 (all `EX-OPENSSH-RESID-*`, `reg-top`
      unresolved indirect sites); its single failing condition was
      `no_failing_exclusions` (`observed: 7`). Superseded `MemoryError` run:
      48955190539, fixed by streaming (`58a66d890`).

## B. Contracts / memory safety (P0–P1)

- [ ] **B1 Finish the delegated-contract audit** — 459 of 532 delegated sites
      remain unverified. Prefer structurally eliminating adoption.
- [ ] **B2 Publish the refreshed census** (941 files; post-census delta
      re-derived) and reconcile ZERO_UNSAFE vs closure-zero-production.
- [ ] **B3 Fresh compiler-backed census at the freeze point**; confirm the
      undocumented-unsafe-function count is 0.

## C. Performance frontier (P1)

- [x] **C1 Re-confirm the P-256-specialised reduction negative** (1.28× slower,
      8,208 comparisons) is on record; REDC closed as a direction.
      Confirmed on record (`docs/P256-REDUCTION-NEGATIVE-2026-12-12.md`).
- [x] **C2 Fused CIOS / `mulx`+`adcx` carry-chain evaluation** — DONE
      `3e071f8d8`: multiply 23.949→16.354 ns (**−31.7%**), fixed-base `k·G`
      **−17.1%**, 100k-pair differential + KAT + forced-fallback controls;
      `docs/P256-FUSED-CIOS-2026-12-12.md`. Retained obligation: all-ones-limb
      inputs are outside the kernel domain (as the generic kernel).
- [x] **C3 Record CPU model + `vaes`/`vpclmulqdq`/`avx512f` on every benchmark
      run; report AES ratios per CPU class.** DONE `92a859100`: `cpu_identity`
      block (model, vendor, 10 flags, `cpu_class`, nproc), per-CPU-class AES
      with no averaging across classes, per-op peak RSS, seeded order,
      allowed-CPU affinity (honest `null`).
- [x] **C4 AVX-512 / AVX2+VAES AES-GCM kernel**: own CT gate entry + witnesses +
      forced-off fallback tests before any shipping claim.
      *Partly done:* the P-256 fused path now has declared CT subjects
      (`p256-fused-mul`, `p256-fused-mul-generic`) that fail closed until
      witnessed (`ab4469779`). No AES kernel was added; no claim made.
- [ ] **C5 RSA verify kernel/width probe** (done — bit-granular, 17-bit assert);
      record it as the standing regression guard for that bug class.
- [ ] **C6 Re-run same-run A/B after any crypto change** (ECDSA-sign 0.912
      needs a repeat, not a regression verdict).

## D. Downstream consumers (P1–P2)

- [x] **D1 curl closure — first successful run** (`closure_family=curl`).
      Dispatched at `92a859100` as run **48949598201** (cancelled by a newer
      queued run). curl L4/L7 re-measured in run **48956792363** (success).
      The curl *closure* still has no completed run — queued after the OpenSSH
      closure re-run on `ci/closure`.
- [x] **D2 Re-measure nginx, HAProxy, Redis** against the canonical split pair.
      DONE in run **48956792363** (`families=curl,openssh,nginx,haproxy,redis`,
      success; L7-functional rows for all five). **Structural finding:** the
      split-build L4/L7 lane writes `forensics/downstream/*-atlas.json`, but the
      courts read `forensics/atlas/downstream-corpus.json` and
      `courts/phase17/downstream/*/result.json`, which only
      `run_all.sh` produces — and no workflow runs it. Witnesses remain at
      `0.0.54`; retention was patched (`eaff6e55a`) but refresh needs that lane.
      The lane now exists: `.github/workflows/downstream-corpus.yml`
      (dispatch-only; uploads `downstream-corpus-<run_id>`, 14-day retention,
      never commits). Remaining: dispatch it and ingest the registers in a
      reviewed step. Caveat: the driver measures the frozen prefix
      `artifacts/install-2ec587d7-adc238f3` while `record.py` stamps
      `candidate` from `Cargo.toml`, so the run refreshes the freshness key but
      does not rebind the measured binaries to the canonical pair.
- [ ] **D3 Rustls TLS-level benchmark** (separate column; aws-lc-rs is not the
      primitive library column).

## E. Release engineering (P0–P1)

- [x] **E1 Record the `DT_RUNPATH=$ORIGIN` divergence** — DONE (already):
      `docs/RELEASE-0.0.66.md` §"Known, scoped ABI divergence" and
      `docs/ABI_POLICY.md` §8, including the secure-execution fallback and the
      `OPENSSL_RS_INTERNAL_1.0` version-node guard.
- [x] **E2 Close the standing release-gate refusals** honestly (independent
      trust domains, release authorisation, external-reproduction packaging,
      instrument identity, branch-audit identity).
      *Partial:* 52 → **44** live refusals. Closed: 6 freeze-time records
      (A11/A16 refrozen at identity) and both claim-digest refusals (EV-04
      re-measured, A19 pin advanced deterministically). Remaining 44 are
      rebuild/refreeze (33) or structurally impossible solo (3).
- [ ] **E3 Evidence-determinism + full active-stratum courts** un-skipped in CI.
- [x] **E4 Remove the "narrow checks when red" handoff instruction** — DONE
      (already): replaced by the development-admission policy in
      `docs/HANDOFF-2026-12-10-EVENING.md` §4 (named, recorded admission;
      `enforce_admins` stays true; never described as a green release).
- [ ] **E5 Promote staging → main with a genuinely green PR** (no override).
- [ ] **E6 Retire cross-DSO bridge machinery** (after a release or two of the
      split pair; monolithic recipe stays as the control).

## F. Methodology

- [ ] **F1 Full-population peak-memory measurement is a mandatory acceptance
      criterion** for closure-instrument optimisations (the 6,000-function
      slice did not reveal the OOM).
- [ ] **F2 Every new code path that handles key material gets a CT gate entry,
      witnesses, and a forced-off fallback test.**
